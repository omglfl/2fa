package com.liaofl.twofa.data

import androidx.room.withTransaction
import com.liaofl.twofa.core.rust.RustOtpCore
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

class VaultRepository(
    private val dao: VaultDao,
    private val secretCipher: SecretCipher,
    private val syncDao: WebDavSyncDao? = null,
    private val database: TwoFaDatabase? = null,
) {
    private companion object {
        private const val TRASH_RETENTION_SECONDS = 30L * 24 * 60 * 60
        private const val TOMBSTONE_RETENTION_SECONDS = 90L * 24L * 60L * 60L
    }

    fun observeGroups(): Flow<List<VaultGroup>> =
        dao.observeGroups().map { rows ->
            rows.map { row -> row.toDomain() }
        }.flowOn(Dispatchers.IO)

    fun observeDeletedGroups(): Flow<List<VaultGroup>> =
        dao.observeDeletedGroups().map { rows ->
            rows.map { row -> row.toDomain() }
        }.flowOn(Dispatchers.IO)

    fun observeUrls(groupId: String): Flow<List<VaultGroupUrl>> =
        dao.observeUrls(groupId).map { rows ->
            rows.map { row -> row.toDomain() }
        }.flowOn(Dispatchers.IO)

    fun observeAllUrls(): Flow<List<VaultGroupUrl>> =
        dao.observeAllUrls().map { rows ->
            rows.map { row -> row.toDomain() }
        }.flowOn(Dispatchers.IO)

    fun observeLogins(groupId: String): Flow<List<VaultLogin>> =
        dao.observeLogins(groupId).map { rows ->
            rows.map { row -> row.toDomain() }
        }.flowOn(Dispatchers.IO)

    fun observeAllLogins(): Flow<List<VaultLogin>> =
        dao.observeAllLogins().map { rows ->
            rows.map { row -> row.toDomain() }
        }.flowOn(Dispatchers.IO)

    fun observeDeletedLogins(): Flow<List<VaultLogin>> =
        dao.observeDeletedLogins().map { rows ->
            rows.map { row -> row.toDomain() }
        }.flowOn(Dispatchers.IO)

    suspend fun addGroup(name: String, firstUrl: String?): String = withContext(Dispatchers.IO) {
        val trimmedName = name.trim()
        require(trimmedName.isNotEmpty()) { "分组名称不能为空。" }

        val now = currentEpochSeconds()
        val groupId = UUID.randomUUID().toString()
        dao.upsertGroup(
            VaultGroupEntity(
                id = groupId,
                name = trimmedName,
                sortIndex = dao.countGroups(),
                createdAtEpochSeconds = now,
                updatedAtEpochSeconds = now,
                deletedAtEpochSeconds = null,
            ),
        )
        firstUrl?.takeIf { value -> value.trim().isNotEmpty() }?.let { url ->
            addUrl(groupId = groupId, label = trimmedName, url = url, enqueueSync = false)
        }
        enqueueSyncChange("VAULT_GROUP_UPSERT")
        groupId
    }

    suspend fun addUrl(
        groupId: String,
        label: String,
        url: String,
        enqueueSync: Boolean = true,
    ) = withContext(Dispatchers.IO) {
        val trimmedUrl = url.trim()
        require(trimmedUrl.isNotEmpty()) { "网站地址不能为空。" }
        val trimmedLabel = label.trim().ifBlank { trimmedUrl }
        dao.upsertUrl(
            VaultGroupUrlEntity(
                id = UUID.randomUUID().toString(),
                groupId = groupId,
                label = trimmedLabel,
                url = trimmedUrl,
                sortIndex = dao.countUrls(groupId),
            ),
        )
        if (enqueueSync) {
            enqueueSyncChange("VAULT_URL_UPSERT")
        }
    }

    suspend fun addLogin(
        groupId: String,
        title: String,
        username: String,
        password: String,
        notes: String,
        linkedOtpAccountIds: List<String>,
    ): String = withContext(Dispatchers.IO) {
        val trimmedTitle = title.trim()
        val trimmedUsername = username.trim()
        require(trimmedTitle.isNotEmpty()) { "账号名称不能为空。" }
        require(trimmedUsername.isNotEmpty()) { "用户名不能为空。" }
        require(password.isNotEmpty()) { "密码不能为空。" }

        val now = currentEpochSeconds()
        val encrypted = secretCipher.encrypt(password.toByteArray(Charsets.UTF_8))
        val loginId = UUID.randomUUID().toString()
        dao.upsertLogin(
            VaultLoginEntity(
                id = loginId,
                groupId = groupId,
                title = trimmedTitle,
                username = trimmedUsername,
                encryptedPassword = encrypted.ciphertext,
                passwordIv = encrypted.iv,
                notes = notes.trim(),
                sortIndex = dao.countLogins(groupId),
                createdAtEpochSeconds = now,
                updatedAtEpochSeconds = now,
                deletedAtEpochSeconds = null,
            ),
        )
        linkedOtpAccountIds.firstOrNull { value -> value.isNotBlank() }?.let { otpId ->
            linkOtp(loginId = loginId, totpAccountId = otpId, enqueueSync = false)
        }
        enqueueSyncChange("VAULT_LOGIN_UPSERT")
        loginId
    }

    suspend fun updateLogin(
        login: VaultLogin,
        title: String,
        username: String,
        password: String,
        notes: String,
        linkedOtpAccountIds: List<String>,
    ) = withContext(Dispatchers.IO) {
        val trimmedTitle = title.trim()
        val trimmedUsername = username.trim()
        require(trimmedTitle.isNotEmpty()) { "账号名称不能为空。" }
        require(trimmedUsername.isNotEmpty()) { "用户名不能为空。" }
        require(password.isNotEmpty()) { "密码不能为空。" }

        val encrypted = secretCipher.encrypt(password.toByteArray(Charsets.UTF_8))
        dao.upsertLogin(
            VaultLoginEntity(
                id = login.id,
                groupId = login.groupId,
                title = trimmedTitle,
                username = trimmedUsername,
                encryptedPassword = encrypted.ciphertext,
                passwordIv = encrypted.iv,
                notes = notes.trim(),
                sortIndex = login.sortIndex,
                createdAtEpochSeconds = login.createdAtEpochSeconds,
                updatedAtEpochSeconds = currentEpochSeconds(),
                deletedAtEpochSeconds = login.deletedAtEpochSeconds,
            ),
        )
        dao.clearOtpLinks(login.id)
        linkedOtpAccountIds.firstOrNull { value -> value.isNotBlank() }?.let { otpId ->
            linkOtp(loginId = login.id, totpAccountId = otpId, enqueueSync = false)
        }
        enqueueSyncChange("VAULT_LOGIN_UPSERT")
    }

    suspend fun deleteLogin(login: VaultLogin) = withContext(Dispatchers.IO) {
        val deletedAt = currentEpochSeconds()
        dao.moveLoginToTrash(
            loginId = login.id,
            deletedAtEpochSeconds = deletedAt,
        )
        upsertVaultTombstone(VaultTombstoneType.LOGIN, login.id, deletedAt)
        enqueueSyncChange("VAULT_LOGIN_DELETE")
    }

    suspend fun restoreLogin(login: VaultLogin) = withContext(Dispatchers.IO) {
        dao.restoreLoginById(
            loginId = login.id,
            updatedAtEpochSeconds = currentEpochSeconds(),
        )
        deleteVaultTombstone(VaultTombstoneType.LOGIN, login.id)
        enqueueSyncChange("VAULT_LOGIN_RESTORE")
    }

    suspend fun permanentlyDeleteLogin(login: VaultLogin) = withContext(Dispatchers.IO) {
        val deletedAt = currentEpochSeconds()
        dao.clearOtpLinks(login.id)
        dao.deleteLogin(login.id)
        upsertVaultTombstone(
            entityType = VaultTombstoneType.LOGIN,
            entityId = login.id,
            deletedAtEpochSeconds = deletedAt,
        )
        enqueueSyncChange("VAULT_LOGIN_PERMANENT_DELETE")
    }

    suspend fun purgeExpiredDeletedLogins() = withContext(Dispatchers.IO) {
        val now = currentEpochSeconds()
        val cutoff = RustOtpCore.trashCutoffEpochSecondsOrNull(now) ?: (now - TRASH_RETENTION_SECONDS)
        dao.deleteOtpLinksForExpiredTrash(cutoff)
        dao.deleteDeletedLoginsBefore(cutoff)
        dao.deleteUrlsForDeletedGroupsBefore(cutoff)
        dao.deleteLoginsForDeletedGroupsBefore(cutoff)
        dao.deleteDeletedGroupsBefore(cutoff)
        syncDao?.deleteVaultTombstonesBefore(
            RustOtpCore.tombstoneCutoffEpochSecondsOrNull(now) ?: (now - TOMBSTONE_RETENTION_SECONDS),
        )
    }

    suspend fun deleteGroup(group: VaultGroup) = withContext(Dispatchers.IO) {
        val deletedAt = currentEpochSeconds()
        dao.moveGroupToTrash(groupId = group.id, deletedAtEpochSeconds = deletedAt)
        upsertVaultTombstone(
            entityType = VaultTombstoneType.GROUP,
            entityId = group.id,
            deletedAtEpochSeconds = deletedAt,
        )
        enqueueSyncChange(
            operation = if (group.loginCount == 0) "VAULT_GROUP_DELETE" else "VAULT_GROUP_DELETE_WITH_LOGINS",
            entityType = VaultTombstoneType.GROUP.name,
            entityId = group.id,
        )
    }

    suspend fun restoreGroup(group: VaultGroup) = withContext(Dispatchers.IO) {
        dao.restoreGroupById(
            groupId = group.id,
            updatedAtEpochSeconds = currentEpochSeconds(),
        )
        deleteVaultTombstone(entityType = VaultTombstoneType.GROUP, entityId = group.id)
        enqueueSyncChange(
            operation = "VAULT_GROUP_RESTORE",
            entityType = VaultTombstoneType.GROUP.name,
            entityId = group.id,
        )
    }

    suspend fun permanentlyDeleteGroup(group: VaultGroup) = withContext(Dispatchers.IO) {
        val deletedAt = currentEpochSeconds()
        val urls = dao.getUrlsByGroupId(group.id)
        val logins = dao.getLoginRowsByGroupId(group.id)

        upsertVaultTombstone(
            entityType = VaultTombstoneType.GROUP,
            entityId = group.id,
            deletedAtEpochSeconds = deletedAt,
        )
        urls.forEach { url ->
            upsertVaultTombstone(
                entityType = VaultTombstoneType.URL,
                entityId = url.id,
                deletedAtEpochSeconds = deletedAt,
            )
        }
        logins.forEach { login ->
            upsertVaultTombstone(
                entityType = VaultTombstoneType.LOGIN,
                entityId = login.id,
                deletedAtEpochSeconds = deletedAt,
            )
        }

        dao.clearOtpLinksForGroup(group.id)
        dao.deleteLoginsByGroupId(group.id)
        dao.deleteUrlsByGroupId(group.id)
        dao.deleteGroupById(group.id)
        enqueueSyncChange(
            operation = if (logins.isEmpty()) "VAULT_GROUP_PERMANENT_DELETE" else "VAULT_GROUP_PERMANENT_DELETE_WITH_LOGINS",
            entityType = VaultTombstoneType.GROUP.name,
            entityId = group.id,
        )
    }

    suspend fun linkOtp(
        loginId: String,
        totpAccountId: String,
        enqueueSync: Boolean = true,
    ) = withContext(Dispatchers.IO) {
        dao.clearOtpLinks(loginId)
        dao.clearLoginLinksForOtp(totpAccountId)
        dao.insertOtpLink(
            VaultLoginOtpLinkEntity(
                loginId = loginId,
                totpAccountId = totpAccountId,
            ),
        )
        if (enqueueSync) {
            enqueueSyncChange("VAULT_OTP_LINK_UPSERT")
        }
    }

    suspend fun unlinkOtp(totpAccountId: String) = withContext(Dispatchers.IO) {
        dao.clearLoginLinksForOtp(totpAccountId)
        enqueueSyncChange("VAULT_OTP_LINK_DELETE")
    }

    suspend fun unlinkOtp(loginId: String, totpAccountId: String) = withContext(Dispatchers.IO) {
        dao.deleteOtpLink(loginId = loginId, totpAccountId = totpAccountId)
        enqueueSyncChange("VAULT_OTP_LINK_DELETE")
    }

    suspend fun exportSyncSnapshot(): VaultSyncSnapshot = withContext(Dispatchers.IO) {
        VaultSyncSnapshot(
            groups = dao.getAllGroupEntities().map { entity -> entity.toDomain() },
            urls = dao.getAllUrlEntities().map { entity -> entity.toDomain() },
            logins = dao.getAllLoginRows().map { row -> row.toDomain() },
            deletedTombstones = syncDao?.getDeletedVaultTombstones()
                ?.map { entity -> entity.toDomain() }
                .orEmpty(),
        )
    }

    suspend fun importSyncSnapshot(
        snapshot: VaultSyncSnapshot,
        enqueueSync: Boolean = false,
        skippedRemoteGroupIds: Set<String> = emptySet(),
        skippedRemoteUrlIds: Set<String> = emptySet(),
        skippedRemoteLoginIds: Set<String> = emptySet(),
        forcedRemoteGroupIds: Set<String> = emptySet(),
        forcedRemoteLoginIds: Set<String> = emptySet(),
    ) = withContext(Dispatchers.IO) {
        // 删除墓碑先落库并应用，避免离线删除的分组或账号被旧远端快照复活。
        snapshot.deletedTombstones.forEach { tombstone ->
            upsertVaultTombstone(tombstone)
            when (tombstone.entityType) {
                VaultTombstoneType.GROUP -> {
                    dao.moveGroupToTrash(
                        groupId = tombstone.entityId,
                        deletedAtEpochSeconds = tombstone.deletedAtEpochSeconds,
                    )
                }

                VaultTombstoneType.URL -> {
                    dao.deleteUrlById(tombstone.entityId)
                }

                VaultTombstoneType.LOGIN -> {
                    dao.clearOtpLinks(tombstone.entityId)
                    dao.deleteLogin(tombstone.entityId)
                }
            }
        }

        val tombstonesByType = syncDao?.getDeletedVaultTombstones()
            ?.map { entity -> entity.toDomain() }
            ?.groupBy { tombstone -> tombstone.entityType }
            .orEmpty()
        val deletedGroupIds = tombstonesByType[VaultTombstoneType.GROUP]?.map { tombstone -> tombstone.entityId }?.toSet().orEmpty()
        val deletedUrlIds = tombstonesByType[VaultTombstoneType.URL]?.map { tombstone -> tombstone.entityId }?.toSet().orEmpty()
        val deletedLoginIds = tombstonesByType[VaultTombstoneType.LOGIN]?.map { tombstone -> tombstone.entityId }?.toSet().orEmpty()
        val existingGroupsById = dao.getAllGroupEntities().associateBy { group -> group.id }
        val existingLoginsById = dao.getAllLoginRows().associateBy { login -> login.id }

        snapshot.groups.filter { group ->
            val existing = existingGroupsById[group.id]
            group.id !in deletedGroupIds &&
                group.id !in skippedRemoteGroupIds &&
                (
                    group.id in forcedRemoteGroupIds ||
                        existing == null ||
                        group.updatedAtEpochSeconds >= existing.updatedAtEpochSeconds
                )
        }.forEach { group ->
            dao.upsertGroup(
                VaultGroupEntity(
                    id = group.id,
                    name = group.name,
                    sortIndex = group.sortIndex,
                    createdAtEpochSeconds = group.createdAtEpochSeconds,
                    updatedAtEpochSeconds = group.updatedAtEpochSeconds,
                ),
            )
        }
        snapshot.urls.filter { url ->
            url.id !in deletedUrlIds &&
                url.id !in skippedRemoteUrlIds &&
                url.groupId !in deletedGroupIds &&
                url.groupId !in skippedRemoteGroupIds
        }.forEach { url ->
            dao.upsertUrl(
                VaultGroupUrlEntity(
                    id = url.id,
                    groupId = url.groupId,
                    label = url.label,
                    url = url.url,
                    sortIndex = url.sortIndex,
                ),
            )
        }
        snapshot.logins.filter { login ->
            val existing = existingLoginsById[login.id]
            login.id !in deletedLoginIds &&
                login.id !in skippedRemoteLoginIds &&
                login.groupId !in deletedGroupIds &&
                login.groupId !in skippedRemoteGroupIds &&
                (
                    login.id in forcedRemoteLoginIds ||
                        existing == null ||
                        login.updatedAtEpochSeconds >= existing.updatedAtEpochSeconds
                )
        }.forEach { login ->
            val encrypted = secretCipher.encrypt(login.password.toByteArray(Charsets.UTF_8))
            dao.upsertLogin(
                VaultLoginEntity(
                    id = login.id,
                    groupId = login.groupId,
                    title = login.title,
                    username = login.username,
                    encryptedPassword = encrypted.ciphertext,
                    passwordIv = encrypted.iv,
                    notes = login.notes,
                    sortIndex = login.sortIndex,
                    createdAtEpochSeconds = login.createdAtEpochSeconds,
                    updatedAtEpochSeconds = login.updatedAtEpochSeconds,
                    deletedAtEpochSeconds = login.deletedAtEpochSeconds,
                ),
            )
            dao.clearOtpLinks(login.id)
            login.linkedOtpAccountIds.firstOrNull { otpId -> otpId.isNotBlank() }?.let { otpId ->
                dao.clearLoginLinksForOtp(otpId)
                dao.insertOtpLink(VaultLoginOtpLinkEntity(loginId = login.id, totpAccountId = otpId))
            }
        }
        if (enqueueSync) {
            enqueueSyncChange("VAULT_SYNC_IMPORT")
        }
    }

    suspend fun replaceSyncSnapshot(snapshot: VaultSyncSnapshot): Int = withContext(Dispatchers.IO) {
        val tombstoneEntities = snapshot.deletedTombstones.map { tombstone -> tombstone.toEntity() }
        val groupEntities = snapshot.groups.map { group ->
            VaultGroupEntity(
                id = group.id,
                name = group.name,
                sortIndex = group.sortIndex,
                createdAtEpochSeconds = group.createdAtEpochSeconds,
                updatedAtEpochSeconds = group.updatedAtEpochSeconds,
                deletedAtEpochSeconds = group.deletedAtEpochSeconds,
            )
        }
        val urlEntities = snapshot.urls.map { url ->
            VaultGroupUrlEntity(
                id = url.id,
                groupId = url.groupId,
                label = url.label,
                url = url.url,
                sortIndex = url.sortIndex,
            )
        }
        val loginEntities = snapshot.logins.map { login ->
            val encrypted = secretCipher.encrypt(login.password.toByteArray(Charsets.UTF_8))
            VaultLoginEntity(
                id = login.id,
                groupId = login.groupId,
                title = login.title,
                username = login.username,
                encryptedPassword = encrypted.ciphertext,
                passwordIv = encrypted.iv,
                notes = login.notes,
                sortIndex = login.sortIndex,
                createdAtEpochSeconds = login.createdAtEpochSeconds,
                updatedAtEpochSeconds = login.updatedAtEpochSeconds,
                deletedAtEpochSeconds = login.deletedAtEpochSeconds,
            )
        }
        val linkEntities = snapshot.logins.mapNotNull { login ->
            login.linkedOtpAccountIds.firstOrNull { otpId -> otpId.isNotBlank() }?.let { otpId ->
                VaultLoginOtpLinkEntity(loginId = login.id, totpAccountId = otpId)
            }
        }
        replaceSyncSnapshotInTransaction(
            tombstoneEntities = tombstoneEntities,
            groupEntities = groupEntities,
            urlEntities = urlEntities,
            loginEntities = loginEntities,
            linkEntities = linkEntities,
        )
        snapshot.logins.size
    }

    private suspend fun replaceSyncSnapshotInTransaction(
        tombstoneEntities: List<DeletedVaultTombstoneEntity>,
        groupEntities: List<VaultGroupEntity>,
        urlEntities: List<VaultGroupUrlEntity>,
        loginEntities: List<VaultLoginEntity>,
        linkEntities: List<VaultLoginOtpLinkEntity>,
    ) {
        val replaceBlock: suspend () -> Unit = {
            dao.clearAllOtpLinks()
            dao.clearAllLogins()
            dao.clearAllUrls()
            dao.clearAllGroups()
            syncDao?.clearDeletedVaultTombstones()
            tombstoneEntities.forEach { tombstone ->
                syncDao?.upsertDeletedVaultTombstone(tombstone)
            }
            groupEntities.forEach { group ->
                dao.upsertGroup(group)
            }
            urlEntities.forEach { url ->
                dao.upsertUrl(url)
            }
            loginEntities.forEach { login ->
                dao.upsertLogin(login)
            }
            linkEntities.forEach { link ->
                dao.insertOtpLink(link)
            }
        }
        val db = database
        if (db != null) {
            db.withTransaction {
                replaceBlock()
            }
        } else {
            replaceBlock()
        }
    }

    private fun VaultGroupRow.toDomain(): VaultGroup =
        VaultGroup(
            id = id,
            name = name,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
            urlCount = urlCount,
            loginCount = loginCount,
            otpCount = otpCount,
        )

    private fun VaultGroupEntity.toDomain(): VaultGroup =
        VaultGroup(
            id = id,
            name = name,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
            urlCount = 0,
            loginCount = 0,
            otpCount = 0,
        )

    private fun VaultGroupUrlEntity.toDomain(): VaultGroupUrl =
        VaultGroupUrl(
            id = id,
            groupId = groupId,
            label = label,
            url = url,
            sortIndex = sortIndex,
        )

    private fun VaultLoginRow.toDomain(): VaultLogin =
        VaultLogin(
            id = id,
            groupId = groupId,
            title = title,
            username = username,
            password = secretCipher.decrypt(
                EncryptedSecret(
                    ciphertext = encryptedPassword,
                    iv = passwordIv,
                ),
            ).toString(Charsets.UTF_8),
            notes = notes,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
            linkedOtpAccountIds = linkedOtpAccountIds
                ?.split(",")
                ?.filter { value -> value.isNotBlank() }
                .orEmpty(),
        )

    private fun DeletedVaultTombstoneEntity.toDomain(): DeletedVaultTombstone =
        DeletedVaultTombstone(
            entityType = VaultTombstoneType.valueOf(entityType),
            entityId = entityId,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
        )

    private fun DeletedVaultTombstone.toEntity(): DeletedVaultTombstoneEntity =
        DeletedVaultTombstoneEntity(
            entityType = entityType.name,
            entityId = entityId,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
        )

    private suspend fun upsertVaultTombstone(
        entityType: VaultTombstoneType,
        entityId: String,
        deletedAtEpochSeconds: Long,
    ) {
        upsertVaultTombstone(
            DeletedVaultTombstone(
                entityType = entityType,
                entityId = entityId,
                deletedAtEpochSeconds = deletedAtEpochSeconds,
            ),
        )
    }

    private suspend fun upsertVaultTombstone(tombstone: DeletedVaultTombstone) {
        syncDao?.upsertDeletedVaultTombstone(tombstone.toEntity())
    }

    private suspend fun deleteVaultTombstone(entityType: VaultTombstoneType, entityId: String) {
        syncDao?.deleteDeletedVaultTombstone(entityType = entityType.name, entityId = entityId)
    }

    private suspend fun enqueueSyncChange(
        operation: String,
        entityType: String? = null,
        entityId: String? = null,
    ) {
        val now = currentEpochSeconds()
        syncDao?.insertOutbox(
            SyncOutboxEntity(
                id = UUID.randomUUID().toString(),
                operation = operation,
                entityType = entityType,
                entityId = entityId,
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
            "VAULT_GROUP_UPSERT" -> "保存密码库分组"
            "VAULT_GROUP_DELETE" -> "删除密码库分组"
            "VAULT_GROUP_DELETE_WITH_LOGINS" -> "删除密码库分组和组内账号"
            "VAULT_GROUP_RESTORE" -> "恢复密码库分组"
            "VAULT_GROUP_PERMANENT_DELETE" -> "彻底删除密码库分组"
            "VAULT_GROUP_PERMANENT_DELETE_WITH_LOGINS" -> "彻底删除密码库分组和组内账号"
            "VAULT_URL_UPSERT" -> "保存网站地址"
            "VAULT_LOGIN_UPSERT" -> "保存账号密码"
            "VAULT_LOGIN_DELETE" -> "删除账号密码"
            "VAULT_LOGIN_RESTORE" -> "恢复账号密码"
            "VAULT_LOGIN_PERMANENT_DELETE" -> "彻底删除账号密码"
            "VAULT_OTP_LINK_UPSERT" -> "关联 2FA"
            "VAULT_OTP_LINK_DELETE" -> "取消 2FA 关联"
            "VAULT_SYNC_IMPORT" -> "导入密码库同步数据"
            else -> this
        }

    private fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000
}
