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
    private val database: TwoFaDatabase,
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

    suspend fun addGroup(name: String, firstUrl: String?): String = writeTransaction {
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
            saveUrl(groupId = groupId, label = trimmedName, url = url, enqueueSync = false)
        }
        enqueueSyncChange("VAULT_GROUP_UPSERT")
        groupId
    }

    suspend fun saveUrl(
        groupId: String,
        label: String,
        url: String,
        original: VaultGroupUrl? = null,
        enqueueSync: Boolean = true,
    ) = writeTransaction {
        val trimmedUrl = url.trim()
        require(trimmedUrl.isNotEmpty()) { "网站地址不能为空。" }
        val group = requireNotNull(dao.getActiveGroup(groupId)) { "分组已不存在。" }
        // 防止过期的编辑表单覆盖同步变更或重新插入已删除的网站。
        if (original != null) {
            require(original.groupId == groupId && dao.getUrl(original.id)?.toDomain() == original) {
                "网站已变更或删除，请重新打开。"
            }
        }
        val entity = VaultGroupUrlEntity(
            id = original?.id ?: UUID.randomUUID().toString(),
            groupId = groupId,
            label = label.trim().ifBlank { group.name },
            url = trimmedUrl,
            sortIndex = original?.sortIndex ?: dao.nextUrlIndex(groupId),
        )
        if (entity.toDomain() == original) return@writeTransaction
        dao.upsertUrl(entity)
        if (enqueueSync) {
            enqueueSyncChange("VAULT_URL_UPSERT", "VAULT_URL", entity.id)
        }
    }

    suspend fun deleteUrl(original: VaultGroupUrl) = writeTransaction {
        require(dao.getActiveGroup(original.groupId) != null && dao.getUrl(original.id)?.toDomain() == original) {
            "网站已变更或删除，请重新打开。"
        }
        upsertVaultTombstone(VaultTombstoneType.URL, original.id, currentEpochSeconds())
        dao.deleteUrlById(original.id)
        enqueueSyncChange("VAULT_URL_DELETE", "VAULT_URL", original.id)
    }

    suspend fun addLogin(
        groupId: String,
        title: String,
        username: String,
        password: String,
        notes: String,
        linkedOtpAccountIds: List<String>,
    ): String = writeTransaction {
        require(dao.getActiveGroup(groupId) != null) { "分组已移入回收站或不存在。" }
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
        require(linkedOtpAccountIds.size <= 1) { "每个账号只能关联一个验证码。" }
        linkedOtpAccountIds.singleOrNull()?.takeIf { it.isNotBlank() }?.let { otpId ->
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
    ) = writeTransaction {
        require(dao.isLoginActive(login.id)) { "账号已删除或所属分组已移入回收站。" }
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
        require(linkedOtpAccountIds.size <= 1) { "每个账号只能关联一个验证码。" }
        val otpId = linkedOtpAccountIds.singleOrNull()
        if (otpId.isNullOrBlank()) {
            dao.clearOtpLinks(login.id)
        } else {
            linkOtp(loginId = login.id, totpAccountId = otpId, enqueueSync = false)
        }
        enqueueSyncChange("VAULT_LOGIN_UPSERT")
    }

    suspend fun deleteLogin(login: VaultLogin) = writeTransaction {
        val deletedAt = currentEpochSeconds()
        dao.moveLoginToTrash(
            loginId = login.id,
            deletedAtEpochSeconds = deletedAt,
        )
        upsertVaultTombstone(VaultTombstoneType.LOGIN, login.id, deletedAt)
        enqueueSyncChange("VAULT_LOGIN_DELETE")
    }

    suspend fun restoreLogin(login: VaultLogin) = writeTransaction {
        dao.restoreLoginById(
            loginId = login.id,
            updatedAtEpochSeconds = currentEpochSeconds(),
        )
        deleteVaultTombstone(VaultTombstoneType.LOGIN, login.id)
        enqueueSyncChange("VAULT_LOGIN_RESTORE")
    }

    suspend fun permanentlyDeleteLogin(login: VaultLogin) = writeTransaction {
        val deletedAt = currentEpochSeconds()
        require(dao.deleteLogin(login.id) == 1) { "账号已恢复或不存在，请刷新回收站。" }
        dao.clearOtpLinks(login.id)
        upsertVaultTombstone(
            entityType = VaultTombstoneType.LOGIN,
            entityId = login.id,
            deletedAtEpochSeconds = deletedAt,
        )
        enqueueSyncChange("VAULT_LOGIN_PERMANENT_DELETE")
    }

    suspend fun purgeExpiredDeletedLogins() = writeTransaction {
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

    suspend fun deleteGroup(group: VaultGroup) = writeTransaction {
        val deletedAt = currentEpochSeconds()
        // 对话框打开后同步可能新增密码，空组的免验证入口不能继续执行。
        require(dao.getActiveGroup(group.id) != null && (group.totalLoginCount > 0 || !dao.hasAnyLogin(group.id))) {
            "分组内容已变化，请重新确认删除。"
        }
        dao.moveGroupToTrash(groupId = group.id, deletedAtEpochSeconds = deletedAt)
        upsertVaultTombstone(
            entityType = VaultTombstoneType.GROUP,
            entityId = group.id,
            deletedAtEpochSeconds = deletedAt,
        )
        enqueueSyncChange(
            operation = if (group.totalLoginCount == 0) "VAULT_GROUP_DELETE" else "VAULT_GROUP_DELETE_WITH_LOGINS",
            entityType = VaultTombstoneType.GROUP.name,
            entityId = group.id,
        )
    }

    suspend fun restoreGroup(group: VaultGroup) = writeTransaction {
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

    suspend fun permanentlyDeleteGroup(group: VaultGroup) = writeTransaction {
        val deletedAt = currentEpochSeconds()
        require(group.deletedAtEpochSeconds != null && dao.groupDeletionTime(group.id) == group.deletedAtEpochSeconds) {
            "分组已变化，请刷新回收站。"
        }
        val urls = dao.getUrlsByGroupId(group.id)
        val logins = dao.getLoginRowsByGroupId(group.id)
        require(group.totalLoginCount > 0 || logins.isEmpty()) { "分组内容已变化，请重新确认删除。" }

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
    ) = writeTransaction {
        // 软删除仍保留原关联。扫码、手动选择和过期表单都不能替其他账号解绑。
        require(dao.isLoginActive(loginId)) { "账号已删除或所属分组已移入回收站。" }
        val owner = dao.otpOwner(totpAccountId)
        require(owner == null || owner == loginId) { "此验证码已关联其他账号，请先解除原关联或检查回收站。" }
        // 只改密码时保留原有软删除关联，新建关联则必须重新核实验证码仍有效。
        if (owner == loginId) return@writeTransaction
        require(database.totpAccountDao().isActive(totpAccountId)) { "验证码已删除，请重新选择。" }
        dao.clearOtpLinks(loginId)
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

    suspend fun unlinkOtp(totpAccountId: String) = writeTransaction {
        dao.clearLoginLinksForOtp(totpAccountId)
        enqueueSyncChange("VAULT_OTP_LINK_DELETE")
    }

    suspend fun unlinkOtp(loginId: String, totpAccountId: String) = writeTransaction {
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
    ) = writeTransaction {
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
                    // 远端删除只隐藏记录。同步自己的删除标记时也必须保留可恢复的密码及关联。
                    dao.moveLoginToTrash(tombstone.entityId, tombstone.deletedAtEpochSeconds)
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
        // URL 没有独立更新时间，拉取旧快照时不能覆盖尚未上传的本地编辑。
        val pendingUrlIds = syncDao?.getPendingOutbox().orEmpty()
            .filter { it.operation == "VAULT_URL_UPSERT" }.mapNotNull { it.entityId }.toSet()
        snapshot.urls.filter { url ->
            url.id !in deletedUrlIds &&
                url.id !in pendingUrlIds &&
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
        val incomingLogins = snapshot.logins.filter { login ->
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
        }
        // 允许同一批更新互换关联，未参加本次写入的账号仍拥有原验证码。
        incomingLogins.forEach { dao.clearOtpLinks(it.id) }
        incomingLogins.forEach { login ->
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
            login.linkedOtpAccountIds.singleOrNull()?.takeIf { it.isNotBlank() }?.let { otpId ->
                require(dao.otpOwner(otpId) == null) { "验证码关联与本地账号冲突，请检查原关联和回收站。" }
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
            login.linkedOtpAccountIds.singleOrNull()?.let { otpId ->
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
        database.withTransaction { replaceBlock() }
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
            totalLoginCount = totalLoginCount,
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

    // 业务数据、关联关系和 outbox 必须一起提交；嵌套写入沿用同一个 Room 事务。
    private suspend fun <T> writeTransaction(block: suspend () -> T): T = withContext(Dispatchers.IO) {
        database.withTransaction(block)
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
            "VAULT_URL_DELETE" -> "删除网站地址"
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
