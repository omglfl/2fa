package com.liaofl.twofa.data

import java.io.IOException
import java.time.Instant
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import org.json.JSONObject

class WebDavSyncRepository(
    private val dao: WebDavSyncDao,
    private val totpRepository: TotpAccountRepository,
    private val vaultRepository: VaultRepository,
    private val secretCipher: SecretCipher,
) {
    fun observeConfig(): Flow<WebDavSyncConfig?> =
        dao.observeConfig()
            .map { entity -> entity?.toSummary() }
            .flowOn(Dispatchers.IO)

    fun observeStatus(): Flow<WebDavSyncState> =
        combine(
            dao.observeState(),
            dao.observePendingOutbox(),
            dao.observeExpiredOutbox(),
        ) { state, pending, expired ->
            WebDavSyncState(
                lastSuccessAtEpochSeconds = state?.lastSuccessAtEpochSeconds,
                lastError = state?.lastError,
                lastEndpointUrl = state?.lastEndpointUrl,
                pendingCount = pending.size,
                expiredCount = expired.size,
            )
        }.flowOn(Dispatchers.IO)

    suspend fun saveConfig(
        externalUrl: String,
        internalUrl: String,
        username: String,
        password: String,
        syncPassword: String,
        allowUntrustedHttps: Boolean,
    ) = withContext(Dispatchers.IO) {
        val normalizedExternalUrl = externalUrl.trim().takeIf { value -> value.isNotEmpty() }?.let(::normalizeWebDavRootUrl).orEmpty()
        val normalizedInternalUrl = internalUrl.trim().takeIf { value -> value.isNotEmpty() }?.let(::normalizeWebDavRootUrl).orEmpty()
        require(normalizedExternalUrl.isNotBlank() || normalizedInternalUrl.isNotBlank()) {
            "WebDAV 外网地址和内网地址至少填写一个。"
        }
        val trimmedUsername = username.trim()
        require(trimmedUsername.isNotEmpty()) { "WebDAV 用户名不能为空。" }

        val existing = dao.getConfig()
        val passwordSecret = when {
            password.isNotEmpty() -> secretCipher.encrypt(password.toByteArray(Charsets.UTF_8))
            existing != null -> EncryptedSecret(existing.encryptedPassword, existing.passwordIv)
            else -> throw IllegalArgumentException("WebDAV 密码不能为空。")
        }
        val syncPasswordSecret = when {
            syncPassword.isNotEmpty() -> {
                require(syncPassword.length >= 8) { "同步加密密码至少需要 8 个字符。" }
                secretCipher.encrypt(syncPassword.toByteArray(Charsets.UTF_8))
            }
            existing != null -> EncryptedSecret(existing.encryptedSyncPassword, existing.syncPasswordIv)
            else -> throw IllegalArgumentException("同步加密密码不能为空。")
        }

        dao.upsertConfig(
            WebDavSyncConfigEntity(
                externalUrl = normalizedExternalUrl,
                internalUrl = normalizedInternalUrl,
                username = trimmedUsername,
                encryptedPassword = passwordSecret.ciphertext,
                passwordIv = passwordSecret.iv,
                encryptedSyncPassword = syncPasswordSecret.ciphertext,
                syncPasswordIv = syncPasswordSecret.iv,
                allowUntrustedHttps = allowUntrustedHttps,
                enabled = true,
                updatedAtEpochSeconds = currentEpochSeconds(),
            ),
        )
    }

    suspend fun revealConfigSecrets(): WebDavSyncSecrets = withContext(Dispatchers.IO) {
        val entity = dao.getConfig() ?: throw IllegalArgumentException("尚未配置 WebDAV 同步。")
        WebDavSyncSecrets(
            webDavPassword = secretCipher.decrypt(
                EncryptedSecret(entity.encryptedPassword, entity.passwordIv),
            ).toString(Charsets.UTF_8),
            syncPassword = secretCipher.decrypt(
                EncryptedSecret(entity.encryptedSyncPassword, entity.syncPasswordIv),
            ).toString(Charsets.UTF_8),
        )
    }

    suspend fun testConnection(): String = withContext(Dispatchers.IO) {
        val config = requireActiveConfig()
        runWithEndpoints(config) { endpoint ->
            WebDavClient(
                username = config.username,
                password = config.password,
                allowUntrustedHttps = config.allowUntrustedHttps,
            ).testCollection(endpoint)
            endpoint
        }
    }

    suspend fun pushNow(appVersion: String): String = withContext(Dispatchers.IO) {
        val config = requireActiveConfig()
        expireOldOutbox()
        val deviceId = getOrCreateDeviceId()
        val snapshot = buildSnapshot()
        val encryptedBackup = WebDavSyncBackupCodec.encrypt(
            snapshot = snapshot,
            password = config.syncPassword,
            appVersion = appVersion,
            deviceId = deviceId,
        )
        val manifest = createManifest(
            deviceId = deviceId,
            appVersion = appVersion,
            accountCount = snapshot.accounts.size,
            vaultLoginCount = snapshot.vault.logins.size,
        )

        try {
            val endpoint = runWithEndpoints(config) { rootUrl ->
                val client = WebDavClient(
                    username = config.username,
                    password = config.password,
                    allowUntrustedHttps = config.allowUntrustedHttps,
                )
                client.ensureCollection(rootUrl)
                val backupResponse = client.putText(
                    url = appendWebDavPath(rootUrl, BACKUP_FILE),
                    text = encryptedBackup,
                    contentType = "application/json; charset=utf-8",
                )
                client.putText(
                    url = appendWebDavPath(rootUrl, MANIFEST_FILE),
                    text = manifest,
                    contentType = "application/json; charset=utf-8",
                )
                rootUrl to backupResponse.etag
            }
            dao.clearPendingOutbox()
            updateStateSuccess(endpoint.first, endpoint.second)
            endpoint.first
        } catch (error: IOException) {
            markSyncFailure(error.message ?: "WebDAV 上传失败。")
            throw error
        } catch (error: IllegalArgumentException) {
            markSyncFailure(error.message ?: "WebDAV 上传失败。")
            throw error
        }
    }

    suspend fun syncPendingIfPossible(appVersion: String) = withContext(Dispatchers.IO) {
        val pending = dao.getPendingOutbox()
        if (pending.isEmpty()) {
            return@withContext
        }
        pushNow(appVersion)
    }

    suspend fun pullNow(): Int = withContext(Dispatchers.IO) {
        val config = requireActiveConfig()
        val remote = try {
            runWithEndpoints(config) { rootUrl ->
                val client = WebDavClient(
                    username = config.username,
                    password = config.password,
                    allowUntrustedHttps = config.allowUntrustedHttps,
                )
                val response = client.getText(appendWebDavPath(rootUrl, BACKUP_FILE))
                Triple(rootUrl, response.text, response.etag)
            }
        } catch (error: IOException) {
            markSyncFailure(error.message ?: "WebDAV 下载失败。")
            throw error
        }
        val snapshot = WebDavSyncBackupCodec.decrypt(remote.second, config.syncPassword)
        val importedOtpCount = totpRepository.importSyncSnapshot(
            importedAccounts = snapshot.accounts,
            remoteTombstones = snapshot.deletedOtpTombstones,
        )
        vaultRepository.importSyncSnapshot(snapshot.vault, enqueueSync = false)
        updateStateSuccess(remote.first, remote.third)
        importedOtpCount + snapshot.vault.logins.size
    }

    suspend fun manualPlaintextBackupToIntranet(appVersion: String): WebDavPlaintextBackupResult = withContext(Dispatchers.IO) {
        val config = requireActiveConfig()
        require(config.internalUrl.isNotBlank()) { "未配置 WebDAV 内网地址。" }
        val deviceId = getOrCreateDeviceId()
        val snapshot = buildSnapshot()
        require(snapshot.accounts.isNotEmpty() || snapshot.vault.logins.isNotEmpty()) {
            "没有可备份的数据。"
        }

        val folderName = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd_HHmmss")) + "_bak/"
        val folderUrl = appendWebDavPath(config.internalUrl, folderName)
        val client = WebDavClient(
            username = config.username,
            password = config.password,
            allowUntrustedHttps = config.allowUntrustedHttps,
        )
        client.ensureCollection(config.internalUrl)
        client.ensureCollection(folderUrl)
        client.putText(
            url = appendWebDavPath(folderUrl, "accounts.otpauth.txt"),
            text = WebDavSyncBackupCodec.exportOtpAuthText(snapshot.accounts),
            contentType = "text/plain; charset=utf-8",
        )
        client.putText(
            url = appendWebDavPath(folderUrl, "accounts.json"),
            text = PlaintextBackupCodec.exportJson(snapshot.accounts, appVersion = appVersion),
            contentType = "application/json; charset=utf-8",
        )
        client.putText(
            url = appendWebDavPath(folderUrl, "twofa-plaintext.json"),
            text = WebDavSyncBackupCodec.exportPlaintextJson(
                snapshot = snapshot,
                appVersion = appVersion,
                deviceId = deviceId,
            ),
            contentType = "application/json; charset=utf-8",
        )
        WebDavPlaintextBackupResult(folderUrl = folderUrl, fileCount = 3)
    }

    private suspend fun buildSnapshot(): WebDavSyncSnapshot =
        WebDavSyncSnapshot(
            accounts = totpRepository.exportSyncAccounts(),
            deletedOtpTombstones = totpRepository.exportSyncTombstones(),
            vault = vaultRepository.exportSyncSnapshot(),
        )

    private suspend fun requireActiveConfig(): ActiveWebDavSyncConfig {
        val entity = dao.getConfig() ?: throw IllegalArgumentException("尚未配置 WebDAV 同步。")
        require(entity.enabled) { "WebDAV 同步未启用。" }
        return ActiveWebDavSyncConfig(
            externalUrl = entity.externalUrl,
            internalUrl = entity.internalUrl,
            username = entity.username,
            password = secretCipher.decrypt(EncryptedSecret(entity.encryptedPassword, entity.passwordIv)).toString(Charsets.UTF_8),
            syncPassword = secretCipher.decrypt(
                EncryptedSecret(entity.encryptedSyncPassword, entity.syncPasswordIv),
            ).toString(Charsets.UTF_8),
            allowUntrustedHttps = entity.allowUntrustedHttps,
        )
    }

    private suspend fun expireOldOutbox() {
        val now = currentEpochSeconds()
        dao.expirePendingBefore(
            cutoffEpochSeconds = now - OUTBOX_RETRY_SECONDS,
            nowEpochSeconds = now,
        )
    }

    private suspend fun getOrCreateDeviceId(): String {
        val existing = dao.getState()
        if (existing != null) {
            return existing.deviceId
        }
        val deviceId = UUID.randomUUID().toString()
        dao.upsertState(WebDavSyncStateEntity(deviceId = deviceId))
        return deviceId
    }

    private suspend fun updateStateSuccess(endpointUrl: String, etag: String?) {
        dao.upsertState(
            WebDavSyncStateEntity(
                lastSuccessAtEpochSeconds = currentEpochSeconds(),
                lastError = null,
                lastEndpointUrl = endpointUrl,
                lastRemoteEtag = etag,
                deviceId = getOrCreateDeviceId(),
            ),
        )
    }

    private suspend fun markSyncFailure(message: String) {
        val now = currentEpochSeconds()
        dao.markPendingFailed(message = message, nowEpochSeconds = now)
        dao.upsertState(
            WebDavSyncStateEntity(
                lastSuccessAtEpochSeconds = dao.getState()?.lastSuccessAtEpochSeconds,
                lastError = message,
                lastEndpointUrl = dao.getState()?.lastEndpointUrl,
                lastRemoteEtag = dao.getState()?.lastRemoteEtag,
                deviceId = getOrCreateDeviceId(),
            ),
        )
    }

    private fun createManifest(
        deviceId: String,
        appVersion: String,
        accountCount: Int,
        vaultLoginCount: Int,
    ): String =
        JSONObject()
            .put("schemaVersion", 1)
            .put("app", "2FA App")
            .put("updatedAt", Instant.now().toString())
            .put("deviceId", deviceId)
            .put("appVersion", appVersion)
            .put("backupFile", BACKUP_FILE)
            .put("accountCount", accountCount)
            .put("vaultLoginCount", vaultLoginCount)
            .toString(2)

    private fun WebDavSyncConfigEntity.toSummary(): WebDavSyncConfig =
        WebDavSyncConfig(
            externalUrl = externalUrl,
            internalUrl = internalUrl,
            username = username,
            allowUntrustedHttps = allowUntrustedHttps,
            enabled = enabled,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
        )

    private fun <T> runWithEndpoints(
        config: ActiveWebDavSyncConfig,
        block: (String) -> T,
    ): T {
        val endpoints = buildList {
            if (config.internalUrl.isNotBlank()) {
                add(config.internalUrl)
            }
            if (config.externalUrl.isNotBlank() && config.externalUrl != config.internalUrl) {
                add(config.externalUrl)
            }
        }
        require(endpoints.isNotEmpty()) { "WebDAV 地址不能为空。" }

        var lastError: Exception? = null
        endpoints.forEach { endpoint ->
            try {
                return block(endpoint)
            } catch (error: IOException) {
                lastError = error
            } catch (error: IllegalArgumentException) {
                lastError = error
            }
        }
        throw IOException(lastError?.message ?: "WebDAV 连接失败。")
    }

    private fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000

    private data class ActiveWebDavSyncConfig(
        val externalUrl: String,
        val internalUrl: String,
        val username: String,
        val password: String,
        val syncPassword: String,
        val allowUntrustedHttps: Boolean,
    )

    private companion object {
        const val BACKUP_FILE = "backup.enc.json"
        const val MANIFEST_FILE = "manifest.json"
        const val OUTBOX_RETRY_SECONDS = 7L * 24L * 60L * 60L
    }
}
