package com.liaofl.twofa.data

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
) {
    private companion object {
        private const val TRASH_RETENTION_SECONDS = 30L * 24 * 60 * 60
    }

    fun observeGroups(): Flow<List<VaultGroup>> =
        dao.observeGroups().map { rows ->
            rows.map { row -> row.toDomain() }
        }.flowOn(Dispatchers.IO)

    fun observeUrls(groupId: String): Flow<List<VaultGroupUrl>> =
        dao.observeUrls(groupId).map { rows ->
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
        dao.moveLoginToTrash(
            loginId = login.id,
            deletedAtEpochSeconds = currentEpochSeconds(),
        )
        enqueueSyncChange("VAULT_LOGIN_DELETE")
    }

    suspend fun restoreLogin(login: VaultLogin) = withContext(Dispatchers.IO) {
        dao.restoreLoginById(
            loginId = login.id,
            updatedAtEpochSeconds = currentEpochSeconds(),
        )
        enqueueSyncChange("VAULT_LOGIN_RESTORE")
    }

    suspend fun permanentlyDeleteLogin(login: VaultLogin) = withContext(Dispatchers.IO) {
        dao.clearOtpLinks(login.id)
        dao.deleteLogin(login.id)
        enqueueSyncChange("VAULT_LOGIN_PERMANENT_DELETE")
    }

    suspend fun purgeExpiredDeletedLogins() = withContext(Dispatchers.IO) {
        dao.deleteDeletedLoginsBefore(currentEpochSeconds() - TRASH_RETENTION_SECONDS)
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
        )
    }

    suspend fun importSyncSnapshot(snapshot: VaultSyncSnapshot, enqueueSync: Boolean = false) = withContext(Dispatchers.IO) {
        snapshot.groups.forEach { group ->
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
        snapshot.urls.forEach { url ->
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
        snapshot.logins.forEach { login ->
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

    private fun VaultGroupRow.toDomain(): VaultGroup =
        VaultGroup(
            id = id,
            name = name,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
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

    private suspend fun enqueueSyncChange(operation: String) {
        val now = currentEpochSeconds()
        syncDao?.insertOutbox(
            SyncOutboxEntity(
                id = UUID.randomUUID().toString(),
                operation = operation,
                status = SyncOutboxStatus.PENDING.name,
                createdAtEpochSeconds = now,
                updatedAtEpochSeconds = now,
                attempts = 0,
                lastError = null,
            ),
        )
    }

    private fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000
}
