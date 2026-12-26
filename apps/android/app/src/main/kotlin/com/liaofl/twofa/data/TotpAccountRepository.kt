package com.liaofl.twofa.data

import com.liaofl.twofa.core.rust.RustOtpCore
import com.liaofl.twofa.core.rust.RustOtpImportPlan
import com.liaofl.twofa.core.totp.TotpAccount
import com.liaofl.twofa.core.totp.TotpAlgorithm
import com.liaofl.twofa.core.totp.OtpType
import androidx.room.withTransaction
import java.security.MessageDigest
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

class TotpAccountRepository(
    private val dao: TotpAccountDao,
    private val secretCipher: SecretCipher,
    private val syncDao: WebDavSyncDao? = null,
    private val database: TwoFaDatabase,
) {
    fun observeAccounts(): Flow<List<TotpAccount>> =
        dao.observeAll().map { entities ->
            entities.map { entity -> entity.toDomain() }
        }.flowOn(Dispatchers.IO)

    fun observeDeletedAccounts(): Flow<List<TotpAccount>> =
        dao.observeDeleted().map { entities ->
            entities.map { entity -> entity.toDomain() }
        }.flowOn(Dispatchers.IO)

    suspend fun add(account: TotpAccount) = writeTransaction {
        addInternal(account)
        enqueueSyncChange("OTP_UPSERT")
    }

    private suspend fun addInternal(account: TotpAccount) {
        val encrypted = secretCipher.encrypt(account.secret)
        dao.upsert(
            account.toEntity(
                encryptedSecret = encrypted.ciphertext,
                secretIv = encrypted.iv,
                sortIndex = dao.count(),
            ),
        )
    }

    suspend fun update(account: TotpAccount) = writeTransaction {
        // 普通编辑不能通过 upsert 复活已被同步删除的验证码。
        require(dao.isActive(account.id)) { "验证码已删除，请重新选择。" }
        updateInternal(account)
        enqueueSyncChange("OTP_UPSERT")
    }

    private suspend fun updateInternal(account: TotpAccount) {
        val encrypted = secretCipher.encrypt(account.secret)
        dao.upsert(
            account.toEntity(
                encryptedSecret = encrypted.ciphertext,
                secretIv = encrypted.iv,
                sortIndex = account.sortIndex,
            ),
        )
    }

    suspend fun delete(account: TotpAccount) = writeTransaction {
        val deletedAt = currentEpochSeconds()
        dao.moveToTrash(
            id = account.id,
            deletedAtEpochSeconds = deletedAt,
        )
        syncDao?.upsertDeletedOtpTombstone(
            DeletedOtpTombstoneEntity(
                accountId = account.id,
                secretHash = account.secretHashKey(),
                deletedAtEpochSeconds = deletedAt,
            ),
        )
        enqueueSyncChange("OTP_DELETE")
    }

    suspend fun restore(account: TotpAccount) = writeTransaction {
        dao.restoreById(
            id = account.id,
            updatedAtEpochSeconds = currentEpochSeconds(),
        )
        syncDao?.deleteDeletedOtpTombstone(account.id)
        enqueueSyncChange("OTP_RESTORE")
    }

    suspend fun permanentlyDelete(account: TotpAccount) = writeTransaction {
        require(dao.deleteById(account.id) == 1) { "验证码已恢复或不存在，请刷新回收站。" }
        database.vaultDao().clearLoginLinksForOtp(account.id)
        enqueueSyncChange("OTP_PERMANENT_DELETE")
    }

    suspend fun purgeExpiredDeletedAccounts() = writeTransaction {
        val now = currentEpochSeconds()
        // 关联表没有外键级联，过期清理也要同步移除失效关联。
        val cutoff = RustOtpCore.trashCutoffEpochSecondsOrNull(now) ?: (now - TRASH_RETENTION_SECONDS)
        dao.deleteExpiredOtpLinks(cutoff)
        dao.deleteDeletedBefore(cutoff)
        syncDao?.deleteTombstonesBefore(
            RustOtpCore.tombstoneCutoffEpochSecondsOrNull(now) ?: (now - TOMBSTONE_RETENTION_SECONDS),
        )
    }

    suspend fun incrementHotpCounter(account: TotpAccount) = writeTransaction {
        require(account.type == OtpType.HOTP) { "只有 HOTP 账号可以递增计数器。" }
        // 用数据库当前值递增，仅更新计数器，避免连续点击丢增量或覆盖账号编辑。
        require(dao.incrementHotpCounter(account.id, currentEpochSeconds()) == 1) {
            "HOTP 账号不存在、已删除或计数器已达到上限。"
        }
        enqueueSyncChange("HOTP_COUNTER")
    }

    suspend fun updateOrder(accounts: List<TotpAccount>) = writeTransaction {
        val now = currentEpochSeconds()
        accounts.forEachIndexed { index, account ->
            dao.updateSortIndex(
                id = account.id,
                sortIndex = index,
                updatedAtEpochSeconds = now,
            )
        }
        enqueueSyncChange("OTP_REORDER")
    }

    suspend fun exportEncryptedBackup(password: String, appVersion: String): String = withContext(Dispatchers.IO) {
        EncryptedBackupCodec.encrypt(
            accounts = dao.getAll().map { entity -> entity.toDomain() },
            password = password,
            appVersion = appVersion,
        )
    }

    suspend fun exportPlaintextBackup(appVersion: String): String = withContext(Dispatchers.IO) {
        PlaintextBackupCodec.exportJson(
            accounts = dao.getAll().map { entity -> entity.toDomain() },
            appVersion = appVersion,
        )
    }

    fun detectBackupFormat(text: String): BackupImportFormat =
        PlaintextBackupCodec.detect(text)

    fun previewDetectedBackupCount(text: String, password: String? = null): Int =
        when (PlaintextBackupCodec.detect(text)) {
            BackupImportFormat.EncryptedJson -> {
                val backupPassword = requireNotNull(password) { "加密备份需要输入密码。" }
                EncryptedBackupCodec.decrypt(json = text, password = backupPassword).size
            }

            BackupImportFormat.PlaintextJson -> PlaintextBackupCodec.decodePlaintextJson(text).size
            BackupImportFormat.OtpAuthText -> PlaintextBackupCodec.decodeOtpAuthText(text).size
            BackupImportFormat.TwoFasJson -> PlaintextBackupCodec.decodeTwoFasJson(text).size
            BackupImportFormat.FullEncryptedJson,
            BackupImportFormat.FullPlaintextJson -> throw IllegalArgumentException("完整备份请通过应用备份导入。")
        }

    suspend fun importDetectedBackup(
        text: String,
        password: String? = null,
        overwriteExisting: Boolean = false,
    ): Int = writeTransaction {
        val importedAccounts = when (PlaintextBackupCodec.detect(text)) {
            BackupImportFormat.EncryptedJson -> {
                val backupPassword = requireNotNull(password) { "加密备份需要输入密码。" }
                EncryptedBackupCodec.decrypt(json = text, password = backupPassword)
            }

            BackupImportFormat.PlaintextJson -> PlaintextBackupCodec.decodePlaintextJson(text)
            BackupImportFormat.FullEncryptedJson,
            BackupImportFormat.FullPlaintextJson -> throw IllegalArgumentException("完整备份请通过应用备份导入。")
            BackupImportFormat.OtpAuthText -> PlaintextBackupCodec.decodeOtpAuthText(text)
            BackupImportFormat.TwoFasJson -> PlaintextBackupCodec.decodeTwoFasJson(text)
        }
        importAccountsInternal(
            importedAccounts = importedAccounts,
            overwriteExisting = overwriteExisting,
            enqueueSync = true,
        )
    }

    suspend fun importAccounts(
        importedAccounts: List<TotpAccount>,
        overwriteExisting: Boolean = false,
        enqueueSync: Boolean = true,
    ): Int = writeTransaction {
        importAccountsInternal(
            importedAccounts = importedAccounts,
            overwriteExisting = overwriteExisting,
            enqueueSync = enqueueSync,
        )
    }

    suspend fun findActiveAccountBySecret(secret: ByteArray): TotpAccount? = withContext(Dispatchers.IO) {
        dao.getAll()
            .map { entity -> entity.toDomain() }
            .firstOrNull { account -> account.secret.contentEquals(secret) }
    }

    // 本地恢复需要识别回收站里的原 id，避免恢复时制造重复记录。
    suspend fun exportLocalImportAccounts(): List<TotpAccount> = withContext(Dispatchers.IO) {
        dao.getAllIncludingDeleted().map { entity -> entity.toDomain() }
    }

    suspend fun exportSyncAccounts(): List<TotpAccount> = withContext(Dispatchers.IO) {
        dao.getAll().map { entity -> entity.toDomain() }
    }

    suspend fun exportSyncTombstones(): List<DeletedOtpTombstone> = withContext(Dispatchers.IO) {
        syncDao?.getDeletedOtpTombstones()
            ?.map { entity -> entity.toDomain() }
            .orEmpty()
    }

    suspend fun importSyncSnapshot(
        importedAccounts: List<TotpAccount>,
        remoteTombstones: List<DeletedOtpTombstone>,
        skippedRemoteAccountIds: Set<String> = emptySet(),
        forcedRemoteAccountIds: Set<String> = emptySet(),
    ): Int = withContext(Dispatchers.IO) {
        remoteTombstones.forEach { tombstone ->
            syncDao?.upsertDeletedOtpTombstone(tombstone.toEntity())
        }

        val allTombstones = buildList {
            addAll(remoteTombstones)
            addAll(syncDao?.getDeletedOtpTombstones()?.map { entity -> entity.toDomain() }.orEmpty())
        }
        val tombstoneByAccountId = allTombstones
            .groupBy { tombstone -> tombstone.accountId }
            .mapValues { entry -> entry.value.maxBy { tombstone -> tombstone.deletedAtEpochSeconds } }
        val tombstoneBySecret = allTombstones
            .groupBy { tombstone -> tombstone.secretHash }
            .mapValues { entry -> entry.value.maxBy { tombstone -> tombstone.deletedAtEpochSeconds } }

        val existingAccounts = dao.getAllIncludingDeleted().map { entity -> entity.toDomain() }
        val existingById = existingAccounts.associateBy { account -> account.id }
        val existingBySecret = existingAccounts.associateBy { account -> account.secretHashKey() }
        existingAccounts.forEach { account ->
            val tombstone = tombstoneByAccountId[account.id] ?: tombstoneBySecret[account.secretHashKey()]
            if (tombstone != null && tombstone.deletedAtEpochSeconds >= account.updatedAtEpochSeconds) {
                dao.moveToTrash(
                    id = account.id,
                    deletedAtEpochSeconds = tombstone.deletedAtEpochSeconds,
                )
            }
        }

        val accountsToImport = importedAccounts.filter { account ->
            if (account.id in skippedRemoteAccountIds) {
                return@filter false
            }
            val tombstone = tombstoneByAccountId[account.id] ?: tombstoneBySecret[account.secretHashKey()]
            if (tombstone != null && account.updatedAtEpochSeconds <= tombstone.deletedAtEpochSeconds) {
                return@filter false
            }

            val existing = existingById[account.id] ?: existingBySecret[account.secretHashKey()]
            val forced = account.id in forcedRemoteAccountIds
            existing == null ||
                forced ||
                account.updatedAtEpochSeconds >= existing.updatedAtEpochSeconds ||
                shouldAdvanceHotpCounter(existing = existing, imported = account)
        }

        importAccountsInternal(
            importedAccounts = accountsToImport,
            overwriteExisting = true,
            enqueueSync = false,
            preserveImportedState = true,
        )
    }

    suspend fun replaceSyncSnapshot(
        importedAccounts: List<TotpAccount>,
        remoteTombstones: List<DeletedOtpTombstone>,
    ): Int = withContext(Dispatchers.IO) {
        val tombstoneEntities = remoteTombstones.map { tombstone -> tombstone.toEntity() }
        val accountEntities = importedAccounts.map { account ->
            val encrypted = secretCipher.encrypt(account.secret)
            account.toEntity(
                encryptedSecret = encrypted.ciphertext,
                secretIv = encrypted.iv,
                sortIndex = account.sortIndex,
            )
        }
        replaceSyncSnapshotInTransaction(
            accountEntities = accountEntities,
            tombstoneEntities = tombstoneEntities,
        )
        importedAccounts.size
    }

    private suspend fun replaceSyncSnapshotInTransaction(
        accountEntities: List<TotpAccountEntity>,
        tombstoneEntities: List<DeletedOtpTombstoneEntity>,
    ) {
        val replaceBlock: suspend () -> Unit = {
            dao.clearAll()
            syncDao?.clearDeletedOtpTombstones()
            tombstoneEntities.forEach { tombstone ->
                syncDao?.upsertDeletedOtpTombstone(tombstone)
            }
            accountEntities.forEach { account ->
                dao.upsert(account)
            }
        }
        database.withTransaction { replaceBlock() }
    }

    private suspend fun importAccountsInternal(
        importedAccounts: List<TotpAccount>,
        overwriteExisting: Boolean,
        enqueueSync: Boolean,
        preserveImportedState: Boolean = false,
    ): Int {
        val existingAccounts = dao.getAllIncludingDeleted().map { entity -> entity.toDomain() }
        val existingById = existingAccounts.associateBy { account -> account.id }
        val now = currentEpochSeconds()
        RustOtpCore.planOtpImportOrNull(
            existingAccounts = existingAccounts,
            importedAccounts = importedAccounts,
            overwriteExisting = overwriteExisting,
            preserveImportedState = preserveImportedState,
            nowEpochSeconds = now,
        )?.let { plan ->
            when (plan) {
                is RustOtpImportPlan.DuplicateSecret -> throw DuplicateOtpSecretException(
                    importedAccounts = plan.importedAccounts,
                    duplicateCount = plan.duplicateCount,
                )

                is RustOtpImportPlan.Ready -> {
                    plan.accountsToUpsert.forEach { account ->
                        if (account.id in existingById) {
                            updateInternal(account)
                        } else {
                            addInternal(account)
                        }
                    }
                    if (plan.importedCount > 0 && enqueueSync) {
                        enqueueSyncChange("OTP_IMPORT")
                    }
                    return plan.importedCount
                }
            }
        }

        val existingBySecret = existingAccounts.associateBy { account -> account.secretHashKey() }
        val duplicateSecrets = importedAccounts
            .map { account -> account.secretHashKey() }
            .filter { secretHash -> secretHash in existingBySecret }
            .toSet()
        if (duplicateSecrets.isNotEmpty() && !overwriteExisting) {
            throw DuplicateOtpSecretException(
                importedAccounts = importedAccounts,
                duplicateCount = duplicateSecrets.size,
            )
        }

        val existingKeys = existingAccounts.map { account -> account.deduplicationKey() }.toMutableSet()
        val existingIds = existingAccounts.map { account -> account.id }.toMutableSet()
        val processedSecretHashes = mutableSetOf<String>()
        var importedCount = 0

        importedAccounts.forEach { imported ->
            val secretHash = imported.secretHashKey()
            if (!processedSecretHashes.add(secretHash)) {
                return@forEach
            }
            (existingBySecret[secretHash] ?: existingById[imported.id])?.let { existing ->
                val replacement = if (preserveImportedState) {
                    imported.copy(id = existing.id)
                } else {
                    imported.copy(
                        id = existing.id,
                        counter = if (shouldAdvanceHotpCounter(existing, imported)) {
                            imported.counter
                        } else if (existing.type == OtpType.HOTP && imported.type == OtpType.HOTP) {
                            existing.counter
                        } else {
                            imported.counter
                        },
                        favorite = existing.favorite,
                        sortIndex = existing.sortIndex,
                        createdAtEpochSeconds = existing.createdAtEpochSeconds,
                        updatedAtEpochSeconds = now,
                    )
                }
                updateInternal(replacement)
                importedCount += 1
                return@forEach
            }

            val key = imported.deduplicationKey()
            if (existingKeys.add(key)) {
                val account = if (existingIds.add(imported.id)) {
                    imported
                } else {
                    imported.copy(id = UUID.randomUUID().toString())
                }
                addInternal(account)
                importedCount += 1
            }
        }

        if (importedCount > 0 && enqueueSync) {
            enqueueSyncChange("OTP_IMPORT")
        }
        return importedCount
    }

    private fun TotpAccountEntity.toDomain(): TotpAccount =
        TotpAccount(
            id = id,
            issuer = issuer,
            accountName = accountName,
            secret = secretCipher.decrypt(
                EncryptedSecret(
                    ciphertext = encryptedSecret,
                    iv = secretIv,
                ),
            ),
            type = OtpType.valueOf(tokenType.uppercase()),
            algorithm = TotpAlgorithm.valueOf(algorithm.uppercase()),
            digits = digits,
            periodSeconds = periodSeconds,
            counter = counter,
            favorite = favorite,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
        )

    private fun TotpAccount.toEntity(
        encryptedSecret: ByteArray,
        secretIv: ByteArray,
        sortIndex: Int,
    ): TotpAccountEntity =
        TotpAccountEntity(
            id = id,
            issuer = issuer,
            accountName = accountName,
            encryptedSecret = encryptedSecret,
            secretIv = secretIv,
            tokenType = type.name,
            algorithm = algorithm.name,
            digits = digits,
            periodSeconds = periodSeconds,
            counter = counter,
            favorite = favorite,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
        )

    private fun TotpAccount.deduplicationKey(): String =
        listOf(
            issuer.trim().lowercase(),
            accountName.trim().lowercase(),
            type.name,
            secretHashKey(),
        ).joinToString(separator = "\u001f")

    private fun TotpAccount.secretHashKey(): String =
        secret.sha256Hex()

    private fun shouldAdvanceHotpCounter(existing: TotpAccount, imported: TotpAccount): Boolean =
        existing.type == OtpType.HOTP &&
            imported.type == OtpType.HOTP &&
            imported.counter > existing.counter

    private fun DeletedOtpTombstoneEntity.toDomain(): DeletedOtpTombstone =
        DeletedOtpTombstone(
            accountId = accountId,
            secretHash = secretHash,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
        )

    private fun DeletedOtpTombstone.toEntity(): DeletedOtpTombstoneEntity =
        DeletedOtpTombstoneEntity(
            accountId = accountId,
            secretHash = secretHash,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
        )

    // 业务数据、关联关系和 outbox 必须一起提交；嵌套写入沿用同一个 Room 事务。
    private suspend fun <T> writeTransaction(block: suspend () -> T): T = withContext(Dispatchers.IO) {
        database.withTransaction(block)
    }

    private suspend fun enqueueSyncChange(operation: String) {
        val now = currentEpochSeconds()
        syncDao?.insertOutbox(
            SyncOutboxEntity(
                id = UUID.randomUUID().toString(),
                operation = operation,
                operationLabel = operation.toSyncOperationLabel(),
                status = SyncOutboxStatus.PENDING.name,
                createdAtEpochSeconds = now,
                updatedAtEpochSeconds = now,
                attempts = 0,
                lastError = null,
            ),
        )
    }

    private fun String.toSyncOperationLabel(): String =
        RustOtpCore.syncOperationLabelOrNull(this) ?: when (this) {
            "OTP_UPSERT" -> "保存 2FA 账号"
            "OTP_DELETE" -> "删除 2FA 账号"
            "OTP_RESTORE" -> "恢复 2FA 账号"
            "OTP_PERMANENT_DELETE" -> "彻底删除 2FA 账号"
            "HOTP_COUNTER" -> "更新 HOTP 计数器"
            "OTP_REORDER" -> "调整 2FA 顺序"
            "OTP_IMPORT" -> "导入 2FA 账号"
            else -> this
        }

    private fun ByteArray.sha256Hex(): String =
        MessageDigest.getInstance("SHA-256")
            .digest(this)
            .joinToString(separator = "") { byte -> "%02x".format(byte) }

    private fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000

    private companion object {
        const val TRASH_RETENTION_SECONDS = 30L * 24L * 60L * 60L
        const val TOMBSTONE_RETENTION_SECONDS = 90L * 24L * 60L * 60L
    }
}

class DuplicateOtpSecretException(
    val importedAccounts: List<TotpAccount>,
    val duplicateCount: Int,
) : IllegalArgumentException("此密钥已存在，是否覆盖？")
