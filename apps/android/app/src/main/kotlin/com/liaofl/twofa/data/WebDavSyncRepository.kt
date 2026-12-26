package com.liaofl.twofa.data

import androidx.room.withTransaction
import com.liaofl.twofa.core.rust.RustOtpCore
import com.liaofl.twofa.core.totp.TotpAccount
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
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

class WebDavSyncRepository(
    private val dao: WebDavSyncDao,
    private val totpRepository: TotpAccountRepository,
    private val vaultRepository: VaultRepository,
    private val secretCipher: SecretCipher,
    private val database: TwoFaDatabase,
) {
    // 手动和自动上传共用锁，保证旧快照不会在新快照之后覆盖远端。
    private val uploadMutex = Mutex()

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

    fun observeOutboxItems(): Flow<List<SyncOutboxItem>> =
        dao.observeOutbox()
            .map { entries ->
                entries.map { entry -> entry.toItem() }
            }
            .flowOn(Dispatchers.IO)

    suspend fun clearExpiredFailures() = withContext(Dispatchers.IO) {
        dao.clearExpiredOutbox()
    }

    suspend fun saveConfig(
        externalUrl: String,
        internalUrl: String,
        username: String,
        password: String,
        syncPassword: String,
        allowUntrustedHttps: Boolean,
        enabled: Boolean = true,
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
                require(syncPassword.toByteArray(Charsets.UTF_8).size >= 8) { "同步加密密码至少需要 8 个 UTF-8 字节。" }
                secretCipher.encrypt(syncPassword.toByteArray(Charsets.UTF_8))
            }
            existing != null -> EncryptedSecret(existing.encryptedSyncPassword, existing.syncPasswordIv)
            else -> throw IllegalArgumentException("同步加密密码不能为空。")
        }

        val config = WebDavSyncConfigEntity(
            externalUrl = normalizedExternalUrl,
            internalUrl = normalizedInternalUrl,
            username = trimmedUsername,
            encryptedPassword = passwordSecret.ciphertext,
            passwordIv = passwordSecret.iv,
            encryptedSyncPassword = syncPasswordSecret.ciphertext,
            syncPasswordIv = syncPasswordSecret.iv,
            allowUntrustedHttps = allowUntrustedHttps,
            enabled = enabled,
            updatedAtEpochSeconds = currentEpochSeconds(),
        )
        database.withTransaction {
            dao.upsertConfig(config)
            // 切换账号或目录后旧服务器的 ETag 和同步时间均不可复用。
            if (existing?.username != config.username || existing.internalUrl != config.internalUrl ||
                existing.externalUrl != config.externalUrl) {
                dao.getState()?.let { dao.upsertState(WebDavSyncStateEntity(deviceId = it.deviceId)) }
            }
        }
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

    suspend fun pushNow(appVersion: String): String = uploadMutex.withLock {
        withContext(Dispatchers.IO) {
            val config = requireActiveConfig()
            expireOldOutbox()
            val deviceId = getOrCreateDeviceId()
            // 同一个读取事务抓取快照和对应 outbox，后续新增修改仍保留在队列中。
            val (uploadedIds, snapshot, state) = database.withTransaction {
                require(dao.getConfig()?.let(::configIdentity) == config.identity) { "同步配置已变化，请重新上传。" }
                Triple(dao.getPendingOutbox().map { entry -> entry.id }, buildSnapshot(), dao.getState())
            }
            require(hasSyncData(snapshot)) { "本机没有可上传的数据，请先从远端恢复。" }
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
                    val etag = client.putSnapshot(
                        url = appendWebDavPath(rootUrl, BACKUP_FILE),
                        text = encryptedBackup,
                        expectedEtag = state?.takeIf { it.lastEndpointUrl == rootUrl }?.lastRemoteEtag,
                    )
                    client.putText(
                        url = appendWebDavPath(rootUrl, MANIFEST_FILE),
                        text = manifest,
                        contentType = "application/json; charset=utf-8",
                    )
                    rootUrl to etag
                }
                database.withTransaction {
                    if (dao.getConfig()?.let(::configIdentity) == config.identity) {
                        if (uploadedIds.isNotEmpty()) dao.clearPendingOutboxByIds(uploadedIds)
                        updateStateSuccess(endpoint.first, endpoint.second)
                    }
                }
                endpoint.first
            } catch (error: IOException) {
                markSyncFailure(config.identity, error.message ?: "WebDAV 上传失败。", uploadedIds)
                throw error
            } catch (error: IllegalArgumentException) {
                markSyncFailure(config.identity, error.message ?: "WebDAV 上传失败。", uploadedIds)
                throw error
            }
        }
    }

    suspend fun syncPendingIfPossible(appVersion: String): Boolean = withContext(Dispatchers.IO) {
        expireOldOutbox()
        val pending = dao.getPendingOutbox()
        if (pending.isEmpty()) {
            return@withContext false
        }
        pushNow(appVersion)
        dao.countPendingOutbox() > 0
    }

    suspend fun exportLocalPlaintextBackup(appVersion: String): String = withContext(Dispatchers.IO) {
        val snapshot = buildLocalBackupSnapshot()
        require(hasBackupData(snapshot)) { "没有可备份的数据。" }
        WebDavSyncBackupCodec.exportPlaintextJson(
            snapshot = snapshot,
            appVersion = appVersion,
            deviceId = "",
            includeDeletedRecords = false,
        )
    }

    suspend fun exportLocalEncryptedBackup(password: String, appVersion: String): String = withContext(Dispatchers.IO) {
        val snapshot = buildLocalBackupSnapshot()
        require(hasBackupData(snapshot)) { "没有可备份的数据。" }
        WebDavSyncBackupCodec.encrypt(
            snapshot = snapshot,
            password = password,
            appVersion = appVersion,
            deviceId = "",
            includeDeletedRecords = false,
        )
    }

    suspend fun importLocalDetectedBackup(
        text: String,
        password: String? = null,
        overwriteExisting: Boolean = false,
        localChoices: Map<String, String> = emptyMap(),
        localRevision: String? = null,
        recoverUnreadableLocalData: Boolean = false,
    ): Int = withContext(Dispatchers.IO) {
        when (PlaintextBackupCodec.detect(text)) {
            BackupImportFormat.FullEncryptedJson -> {
                val backupPassword = requireNotNull(password) { "加密备份需要输入密码。" }
                importLocalSnapshot(WebDavSyncBackupCodec.decrypt(text, backupPassword), localChoices, localRevision, recoverUnreadableLocalData)
            }

            BackupImportFormat.FullPlaintextJson -> {
                importLocalSnapshot(WebDavSyncBackupCodec.decodePlaintextJson(text), localChoices, localRevision, recoverUnreadableLocalData)
            }

            BackupImportFormat.EncryptedJson -> {
                val payload = EncryptedBackupCodec.decryptPayloadJson(text, requireNotNull(password) { "加密备份需要输入密码。" })
                if (payload.has("vault")) {
                    importLocalSnapshot(WebDavSyncBackupCodec.decodeSnapshotPayloadJson(payload), localChoices, localRevision, recoverUnreadableLocalData)
                } else {
                    require(!recoverUnreadableLocalData) { "必须使用包含密码库的完整备份恢复。" }
                    totpRepository.importAccounts(EncryptedBackupCodec.decodeAccounts(payload), overwriteExisting)
                }
            }
            BackupImportFormat.PlaintextJson,
            BackupImportFormat.OtpAuthText,
            BackupImportFormat.TwoFasJson -> {
                require(!recoverUnreadableLocalData) { "本地数据无法读取，请选择包含账号和 2FA 的完整 JSON 备份恢复。" }
                totpRepository.importDetectedBackup(
                    text = text,
                    password = password,
                    overwriteExisting = overwriteExisting,
                )
            }
        }
    }

    suspend fun previewLocalDetectedBackup(
        text: String,
        password: String? = null,
    ): LocalBackupImportPreview = withContext(Dispatchers.IO) {
        when (PlaintextBackupCodec.detect(text)) {
            BackupImportFormat.FullEncryptedJson -> {
                val backupPassword = requireNotNull(password) { "加密备份需要输入密码。" }
                WebDavSyncBackupCodec.decrypt(text, backupPassword).toLocalBackupImportPreview()
            }

            BackupImportFormat.FullPlaintextJson ->
                WebDavSyncBackupCodec.decodePlaintextJson(text).toLocalBackupImportPreview()

            BackupImportFormat.EncryptedJson -> {
                val payload = EncryptedBackupCodec.decryptPayloadJson(text, requireNotNull(password) { "加密备份需要输入密码。" })
                if (payload.has("vault")) {
                    WebDavSyncBackupCodec.decodeSnapshotPayloadJson(payload).toLocalBackupImportPreview()
                } else {
                    LocalBackupImportPreview(EncryptedBackupCodec.decodeAccounts(payload).size, 0, 0)
                }
            }
            BackupImportFormat.PlaintextJson,
            BackupImportFormat.OtpAuthText,
            BackupImportFormat.TwoFasJson -> LocalBackupImportPreview(
                otpCount = totpRepository.previewDetectedBackupCount(text, password),
                vaultGroupCount = 0,
                vaultLoginCount = 0,
            )
        }
    }

    private fun WebDavSyncSnapshot.toLocalBackupImportPreview(): LocalBackupImportPreview =
        LocalBackupImportPreview(
            otpCount = accounts.size,
            vaultGroupCount = vault.groups.size,
            vaultLoginCount = vault.logins.size,
        )

    suspend fun preparePullPreview(): WebDavPullPreview = withContext(Dispatchers.IO) {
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
            markSyncFailure(config.identity, error.message ?: "WebDAV 下载失败。")
            throw error
        }
        val snapshot = WebDavSyncBackupCodec.decrypt(remote.second, config.syncPassword)
        require(hasSyncData(snapshot)) { "远端快照为空，未更改本地数据。" }
        val localSnapshot = buildSnapshot()
        val lastSyncedAtEpochSeconds = dao.getState()?.lastSuccessAtEpochSeconds
        WebDavPullPreview(
            endpointUrl = remote.first,
            remoteEtag = remote.third,
            configIdentity = config.identity,
            snapshot = snapshot,
            conflicts = buildConflictsViaRust(
                localSnapshot = localSnapshot,
                remoteSnapshot = snapshot,
                lastSyncedAtEpochSeconds = lastSyncedAtEpochSeconds,
            ) ?: WebDavConflictPlanner.buildConflicts(
                localSnapshot = localSnapshot,
                remoteSnapshot = snapshot,
                lastSyncedAtEpochSeconds = lastSyncedAtEpochSeconds,
            ),
        )
    }

    suspend fun pullNow(): Int = withContext(Dispatchers.IO) {
        val preview = preparePullPreview()
        applyPullPreview(
            preview = preview,
            choices = preview.conflicts.associate { conflict -> conflict.key to conflict.defaultChoice },
        )
    }

    suspend fun applyPullPreview(
        preview: WebDavPullPreview,
        choices: Map<String, WebDavConflictChoice>,
    ): Int = database.withTransaction {
        require(preview.configIdentity == null || dao.getConfig()?.let(::configIdentity) == preview.configIdentity) {
            "同步配置已变化，请重新下载远端快照。"
        }
        val effectiveChoices = preview.conflicts.associate { conflict ->
            conflict.key to (choices[conflict.key] ?: conflict.defaultChoice)
        }
        val localSnapshot = buildSnapshot()
        val lastSyncedAtEpochSeconds = dao.getState()?.lastSuccessAtEpochSeconds
        mergeSnapshotViaRust(
            localSnapshot = localSnapshot,
            remoteSnapshot = preview.snapshot,
            choices = effectiveChoices,
            lastSyncedAtEpochSeconds = lastSyncedAtEpochSeconds,
        )?.let { mergedSnapshot ->
            val importedOtpCount = totpRepository.importSyncSnapshot(
                importedAccounts = mergedSnapshot.accounts,
                remoteTombstones = mergedSnapshot.deletedOtpTombstones,
            )
            vaultRepository.importSyncSnapshot(
                snapshot = mergedSnapshot.vault,
                enqueueSync = false,
            )
            updateStateSuccess(preview.endpointUrl, preview.remoteEtag)
            return@withTransaction importedOtpCount + mergedSnapshot.vault.logins.size
        }

        val localSelections = preview.conflicts.filter { conflict ->
            effectiveChoices[conflict.key] == WebDavConflictChoice.LOCAL
        }
        val remoteSelections = preview.conflicts.filter { conflict ->
            effectiveChoices[conflict.key] == WebDavConflictChoice.REMOTE
        }
        val skippedRemoteGroupIds = localSelections
            .filter { conflict -> conflict.type == WebDavConflictType.VAULT_GROUP }
            .map { conflict -> conflict.remoteId }
            .toSet()
        val skippedRemoteUrlIds = localSelections
            .filter { conflict -> conflict.type == WebDavConflictType.VAULT_URL }
            .map { conflict -> conflict.remoteId }
            .toSet()
        val skippedRemoteLoginIds = localSelections
            .filter { conflict -> conflict.type == WebDavConflictType.VAULT_LOGIN }
            .map { conflict -> conflict.remoteId }
            .toSet()
        val forcedRemoteGroupIds = remoteSelections
            .filter { conflict -> conflict.type == WebDavConflictType.VAULT_GROUP }
            .map { conflict -> conflict.remoteId }
            .toSet()
        val forcedRemoteLoginIds = remoteSelections
            .filter { conflict -> conflict.type == WebDavConflictType.VAULT_LOGIN }
            .map { conflict -> conflict.remoteId }
            .toSet()

        val importedOtpCount = totpRepository.importSyncSnapshot(
            importedAccounts = preview.snapshot.accounts,
            remoteTombstones = preview.snapshot.deletedOtpTombstones,
            skippedRemoteAccountIds = localSelections
                .filter { conflict -> conflict.type == WebDavConflictType.OTP }
                .map { conflict -> conflict.remoteId }
                .toSet(),
            forcedRemoteAccountIds = remoteSelections
                .filter { conflict -> conflict.type == WebDavConflictType.OTP }
                .map { conflict -> conflict.remoteId }
                .toSet(),
        )
        vaultRepository.importSyncSnapshot(
            snapshot = preview.snapshot.vault,
            enqueueSync = false,
            skippedRemoteGroupIds = skippedRemoteGroupIds,
            skippedRemoteUrlIds = skippedRemoteUrlIds,
            skippedRemoteLoginIds = skippedRemoteLoginIds,
            forcedRemoteGroupIds = forcedRemoteGroupIds,
            forcedRemoteLoginIds = forcedRemoteLoginIds,
        )
        updateStateSuccess(preview.endpointUrl, preview.remoteEtag)
        val importedVaultLoginCount = preview.snapshot.vault.logins.count { login ->
            login.id !in skippedRemoteLoginIds && login.groupId !in skippedRemoteGroupIds
        }
        importedOtpCount + importedVaultLoginCount
    }

    suspend fun manualPlaintextBackupToIntranet(appVersion: String): WebDavPlaintextBackupResult = withContext(Dispatchers.IO) {
        val config = requireActiveConfig()
        require(config.internalUrl.isNotBlank()) { "未配置 WebDAV 内网地址。" }
        val snapshot = buildLocalBackupSnapshot()
        require(hasBackupData(snapshot)) { "没有可备份的数据。" }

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
            url = appendWebDavPath(folderUrl, PLAINTEXT_BACKUP_FILE),
            text = WebDavSyncBackupCodec.exportPlaintextJson(
                snapshot = snapshot,
                appVersion = appVersion,
                deviceId = "",
                includeDeletedRecords = false,
            ),
            contentType = "application/json; charset=utf-8",
        )
        WebDavPlaintextBackupResult(folderUrl = folderUrl, fileCount = 3)
    }

    suspend fun listPlaintextBackupFolders(): List<WebDavPlaintextBackupFolder> = withContext(Dispatchers.IO) {
        val config = requireActiveConfig()
        require(config.internalUrl.isNotBlank()) { "未配置 WebDAV 内网地址。" }
        val client = WebDavClient(
            username = config.username,
            password = config.password,
            allowUntrustedHttps = config.allowUntrustedHttps,
        )
        client.listCollections(config.internalUrl)
            .filter { entry -> entry.name.endsWith("_bak") }
            .map { entry -> WebDavPlaintextBackupFolder(name = entry.name, url = entry.url) }
            .sortedByDescending { folder -> folder.name }
    }

    suspend fun restorePlaintextBackupFolder(folder: WebDavPlaintextBackupFolder): WebDavPlaintextRestoreResult = withContext(Dispatchers.IO) {
        val config = requireActiveConfig()
        require(config.internalUrl.isNotBlank()) { "未配置 WebDAV 内网地址。" }
        require(folder.url.startsWith(config.internalUrl)) { "只能恢复当前内网 WebDAV 地址下的备份目录。" }
        val client = WebDavClient(
            username = config.username,
            password = config.password,
            allowUntrustedHttps = config.allowUntrustedHttps,
        )
        val backup = client.getText(appendWebDavPath(folder.url, PLAINTEXT_BACKUP_FILE))
        val snapshot = WebDavSyncBackupCodec.decodePlaintextJson(backup.text)
        require(hasBackupData(snapshot)) { "备份内容为空，未覆盖本地数据。" }
        val backupData = snapshot.toReplacementData(
            state = WebDavSyncStateEntity(
                lastSuccessAtEpochSeconds = currentEpochSeconds(),
                lastError = null,
                lastEndpointUrl = folder.url,
                lastRemoteEtag = null,
                deviceId = getOrCreateDeviceId(),
            ),
        )
        dao.replaceAllBackupData(
            otpAccounts = backupData.otpAccounts,
            otpTombstones = backupData.otpTombstones,
            vaultGroups = backupData.vaultGroups,
            vaultUrls = backupData.vaultUrls,
            vaultLogins = backupData.vaultLogins,
            vaultOtpLinks = backupData.vaultOtpLinks,
            vaultTombstones = backupData.vaultTombstones,
            state = backupData.state,
        )
        WebDavPlaintextRestoreResult(
            folderName = folder.name,
            otpCount = snapshot.accounts.size,
            vaultLoginCount = snapshot.vault.logins.size,
        )
    }

    private suspend fun buildSnapshot(): WebDavSyncSnapshot =
        WebDavSyncSnapshot(
            accounts = totpRepository.exportSyncAccounts(),
            deletedOtpTombstones = totpRepository.exportSyncTombstones(),
            vault = vaultRepository.exportSyncSnapshot(),
        )

    private fun buildConflictsViaRust(
        localSnapshot: WebDavSyncSnapshot,
        remoteSnapshot: WebDavSyncSnapshot,
        lastSyncedAtEpochSeconds: Long?,
    ): List<WebDavConflictItem>? {
        val localPayload = WebDavSyncBackupCodec.exportSnapshotPayloadJson(
            snapshot = localSnapshot,
            appVersion = "android",
            deviceId = "",
        )
        val remotePayload = WebDavSyncBackupCodec.exportSnapshotPayloadJson(
            snapshot = remoteSnapshot,
            appVersion = "android",
            deviceId = "",
        )
        val result = RustOtpCore.buildWebDavConflictsJsonOrNull(
            localSnapshotPayload = localPayload,
            remoteSnapshotPayload = remotePayload,
            lastSyncedAtEpochSeconds = lastSyncedAtEpochSeconds,
        ) ?: return null
        return result.getJSONArray("conflicts").toConflictItems()
    }

    private fun mergeSnapshotViaRust(
        localSnapshot: WebDavSyncSnapshot,
        remoteSnapshot: WebDavSyncSnapshot,
        choices: Map<String, WebDavConflictChoice>,
        lastSyncedAtEpochSeconds: Long?,
    ): WebDavSyncSnapshot? {
        val localPayload = WebDavSyncBackupCodec.exportSnapshotPayloadJson(
            snapshot = localSnapshot,
            appVersion = "android",
            deviceId = "",
        )
        val remotePayload = WebDavSyncBackupCodec.exportSnapshotPayloadJson(
            snapshot = remoteSnapshot,
            appVersion = "android",
            deviceId = "",
        )
        val decisions = JSONObject()
            .put("last_synced_at_epoch_seconds", lastSyncedAtEpochSeconds ?: JSONObject.NULL)
            .put(
                "decisions",
                JSONArray().apply {
                    choices.forEach { (key, choice) ->
                        put(
                            JSONObject()
                                .put("key", key)
                                .put("choice", choice.name),
                        )
                    }
                },
            )
        val result = RustOtpCore.mergeWebDavSnapshotJsonOrNull(
            localSnapshotPayload = localPayload,
            remoteSnapshotPayload = remotePayload,
            decisions = decisions,
        ) ?: return null
        return WebDavSyncBackupCodec.decodeSnapshotPayloadJson(result.getJSONObject("snapshot"))
    }

    private suspend fun buildLocalBackupSnapshot(): WebDavSyncSnapshot =
        WebDavSyncSnapshot(
            accounts = totpRepository.exportSyncAccounts(),
            deletedOtpTombstones = emptyList(),
            vault = vaultRepository.exportSyncSnapshot().copy(deletedTombstones = emptyList()),
        )

    private fun WebDavSyncSnapshot.toReplacementData(state: WebDavSyncStateEntity): WebDavReplacementData {
        val otpAccountEntities = accounts.map { account ->
            val encrypted = secretCipher.encrypt(account.secret)
            account.toReplacementEntity(
                encryptedSecret = encrypted,
            )
        }
        val vaultLoginEntities = vault.logins.map { login ->
            val encrypted = secretCipher.encrypt(login.password.toByteArray(Charsets.UTF_8))
            login.toReplacementEntity(encryptedPassword = encrypted)
        }
        return WebDavReplacementData(
            otpAccounts = otpAccountEntities,
            otpTombstones = deletedOtpTombstones.map { tombstone -> tombstone.toReplacementEntity() },
            vaultGroups = vault.groups.map { group -> group.toReplacementEntity() },
            vaultUrls = vault.urls.map { url -> url.toReplacementEntity() },
            vaultLogins = vaultLoginEntities,
            vaultOtpLinks = vault.logins.mapNotNull { login ->
                login.linkedOtpAccountIds.singleOrNull()?.let { otpId ->
                    VaultLoginOtpLinkEntity(loginId = login.id, totpAccountId = otpId)
                }
            },
            vaultTombstones = vault.deletedTombstones.map { tombstone -> tombstone.toReplacementEntity() },
            state = state,
        )
    }

    private fun TotpAccount.toReplacementEntity(encryptedSecret: EncryptedSecret): TotpAccountEntity =
        TotpAccountEntity(
            id = id,
            issuer = issuer,
            accountName = accountName,
            encryptedSecret = encryptedSecret.ciphertext,
            secretIv = encryptedSecret.iv,
            tokenType = type.name,
            algorithm = algorithm.name,
            digits = digits,
            periodSeconds = periodSeconds,
            counter = counter,
            favorite = favorite,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            deletedAtEpochSeconds = null,
        )

    private fun DeletedOtpTombstone.toReplacementEntity(): DeletedOtpTombstoneEntity =
        DeletedOtpTombstoneEntity(
            accountId = accountId,
            secretHash = secretHash,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
        )

    private fun VaultGroup.toReplacementEntity(): VaultGroupEntity =
        VaultGroupEntity(
            id = id,
            name = name,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
        )

    private fun VaultGroupUrl.toReplacementEntity(): VaultGroupUrlEntity =
        VaultGroupUrlEntity(
            id = id,
            groupId = groupId,
            label = label,
            url = url,
            sortIndex = sortIndex,
        )

    private fun VaultLogin.toReplacementEntity(encryptedPassword: EncryptedSecret): VaultLoginEntity =
        VaultLoginEntity(
            id = id,
            groupId = groupId,
            title = title,
            username = username,
            encryptedPassword = encryptedPassword.ciphertext,
            passwordIv = encryptedPassword.iv,
            notes = notes,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
        )

    private fun DeletedVaultTombstone.toReplacementEntity(): DeletedVaultTombstoneEntity =
        DeletedVaultTombstoneEntity(
            entityType = entityType.name,
            entityId = entityId,
            deletedAtEpochSeconds = deletedAtEpochSeconds,
        )

    // 规划与落盘处于同一个事务；任何密码加密、账号或关联写入失败都会回滚。
    private suspend fun importLocalSnapshot(
        snapshot: WebDavSyncSnapshot,
        choices: Map<String, String>,
        revision: String?,
        recoverUnreadableLocalData: Boolean = false,
    ): Int = database.withTransaction {
        if (recoverUnreadableLocalData) {
            require(hasBackupData(snapshot)) { "备份为空，未修改本地数据。" }
            // 不解密损坏的旧数据。先完整保留原始记录，归档成功后才允许事务内替换。
            val sqlite = database.openHelper.writableDatabase
            val archive = JSONObject()
            sqlite.query("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").use { tables ->
                while (tables.moveToNext()) {
                    val table = tables.getString(0)
                    val rows = JSONArray()
                    val quotedTable = table.replace("\"", "\"\"")
                    sqlite.query("SELECT * FROM \"$quotedTable\"").use { cursor ->
                        while (cursor.moveToNext()) {
                            val row = JSONObject()
                            cursor.columnNames.forEachIndexed { index, column ->
                                val value = when (cursor.getType(index)) {
                                    android.database.Cursor.FIELD_TYPE_NULL -> JSONObject.NULL
                                    android.database.Cursor.FIELD_TYPE_INTEGER -> cursor.getLong(index)
                                    android.database.Cursor.FIELD_TYPE_FLOAT -> cursor.getDouble(index)
                                    android.database.Cursor.FIELD_TYPE_BLOB -> JSONObject().put("base64", android.util.Base64.encodeToString(cursor.getBlob(index), android.util.Base64.NO_WRAP))
                                    else -> cursor.getString(index)
                                }
                                row.put(column, value)
                            }
                            rows.put(row)
                        }
                    }
                    archive.put(table, rows)
                }
            }
            val directory = java.io.File(requireNotNull(sqlite.path)).parentFile
            val archiveFile = java.io.File(directory, "twofa-unreadable-${UUID.randomUUID()}.json")
            java.io.FileOutputStream(archiveFile).use { output ->
                output.write(archive.toString().toByteArray(Charsets.UTF_8))
                output.fd.sync()
            }
            val data = snapshot.toReplacementData(WebDavSyncStateEntity(deviceId = getOrCreateDeviceId()))
            dao.replaceAllBackupData(data.otpAccounts, data.otpTombstones, data.vaultGroups,
                data.vaultUrls, data.vaultLogins, data.vaultOtpLinks, data.vaultTombstones, data.state)
            val now = currentEpochSeconds()
            dao.insertOutbox(SyncOutboxEntity(
                id = UUID.randomUUID().toString(), operation = "BACKUP_IMPORT",
                operationLabel = syncOperationLabel("BACKUP_IMPORT"), status = SyncOutboxStatus.PENDING.name,
                createdAtEpochSeconds = now, updatedAtEpochSeconds = now, attempts = 0, lastError = null,
            ))
            return@withTransaction data.otpAccounts.size + data.vaultGroups.size + data.vaultUrls.size + data.vaultLogins.size
        }
        val stored = buildSnapshot()
        val local = stored.copy(accounts = totpRepository.exportLocalImportAccounts(), vault = stored.vault.copy(
            deletedTombstones = stored.vault.deletedTombstones +
                stored.vault.groups.mapNotNull { g -> g.deletedAtEpochSeconds?.let { DeletedVaultTombstone(VaultTombstoneType.GROUP, g.id, it) } } +
                stored.vault.logins.mapNotNull { l -> l.deletedAtEpochSeconds?.let { DeletedVaultTombstone(VaultTombstoneType.LOGIN, l.id, it) } },
        ))
        val localPayload = WebDavSyncBackupCodec.exportSnapshotPayloadJson(local, "android", "")
        val currentRevision = java.security.MessageDigest.getInstance("SHA-256")
            .digest(localPayload.toString().toByteArray()).joinToString("") { "%02x".format(it) }
        val effectiveChoices = if (revision == currentRevision) choices else emptyMap()
        val options = JSONObject().put("mode", "LOCAL_IMPORT")
            .put("imported_at", Instant.now().toString())
            .put("decisions", JSONArray().apply {
                effectiveChoices.forEach { (key, choice) -> put(JSONObject().put("key", key).put("choice", choice)) }
            })
        val result = requireNotNull(RustOtpCore.mergeWebDavSnapshotJsonOrNull(
            localPayload, WebDavSyncBackupCodec.exportSnapshotPayloadJson(snapshot, "android", ""), options,
        )) { "本地备份规划失败，未修改数据。" }
        val conflicts = result.getJSONArray("conflicts")
        val items = (0 until conflicts.length()).map { index ->
            val item = conflicts.getJSONObject(index)
            LocalBackupConflict(item.getString("key"), item.getString("title"),
                item.getString("local_summary"), item.getString("remote_summary"))
        }
        if (items.any { it.key !in effectiveChoices }) {
            throw LocalBackupConflictException(items, currentRevision, effectiveChoices)
        }
        val delta = WebDavSyncBackupCodec.decodeSnapshotPayloadJson(result.getJSONObject("snapshot"))
        val data = delta.toReplacementData(WebDavSyncStateEntity(deviceId = ""))
        data.otpAccounts.forEach { dao.upsertTotpAccount(it) }
        delta.accounts.forEach { account ->
            val hash = java.security.MessageDigest.getInstance("SHA-256").digest(account.secret)
                .joinToString("") { "%02x".format(it) }
            local.deletedOtpTombstones.filter { it.accountId == account.id || it.secretHash == hash }
                .forEach { dao.deleteDeletedOtpTombstone(it.accountId) }
        }
        data.vaultGroups.forEach { dao.upsertVaultGroup(it); dao.deleteDeletedVaultTombstone("GROUP", it.id) }
        data.vaultUrls.forEach { dao.upsertVaultUrl(it); dao.deleteDeletedVaultTombstone("URL", it.id) }
        data.vaultLogins.forEach {
            dao.upsertVaultLogin(it)
            dao.deleteDeletedVaultTombstone("LOGIN", it.id)
            database.vaultDao().clearOtpLinks(it.id)
        }
        data.vaultOtpLinks.forEach {
            // 规划器只看到活动分组，不能在落库时无条件抢走回收站中的关联。
            val owner = database.vaultDao().otpOwner(it.totpAccountId)
            if (owner != null && owner != it.loginId) {
                require(effectiveChoices["LINK:" + it.loginId] == "REMOTE") {
                    "验证码已关联其他账号，请检查原关联和回收站。"
                }
                database.vaultDao().clearLoginLinksForOtp(it.totpAccountId)
            }
            dao.insertVaultOtpLink(it)
        }
        val count = data.otpAccounts.size + data.vaultGroups.size + data.vaultUrls.size + data.vaultLogins.size
        if (count > 0) {
            val now = currentEpochSeconds()
            dao.insertOutbox(SyncOutboxEntity(
                id = UUID.randomUUID().toString(), operation = "BACKUP_IMPORT",
                operationLabel = syncOperationLabel("BACKUP_IMPORT"), status = SyncOutboxStatus.PENDING.name,
                createdAtEpochSeconds = now, updatedAtEpochSeconds = now, attempts = 0, lastError = null,
            ))
        }
        count
    }

    private fun hasBackupData(snapshot: WebDavSyncSnapshot): Boolean =
        snapshot.accounts.isNotEmpty() ||
            snapshot.vault.groups.isNotEmpty() ||
            snapshot.vault.urls.isNotEmpty() ||
            snapshot.vault.logins.isNotEmpty()

    private fun hasSyncData(snapshot: WebDavSyncSnapshot): Boolean =
        hasBackupData(snapshot) ||
            snapshot.deletedOtpTombstones.isNotEmpty() ||
            snapshot.vault.deletedTombstones.isNotEmpty()

    private fun JSONArray.toConflictItems(): List<WebDavConflictItem> =
        buildList {
            for (index in 0 until length()) {
                add(getJSONObject(index).toConflictItem())
            }
        }

    private fun JSONObject.toConflictItem(): WebDavConflictItem =
        WebDavConflictItem(
            key = getString("key"),
            type = WebDavConflictType.valueOf(getString("type")),
            localId = getString("local_id"),
            remoteId = getString("remote_id"),
            title = getString("title"),
            localSummary = getString("local_summary"),
            remoteSummary = getString("remote_summary"),
            localUpdatedAtEpochSeconds = optNullableLong("local_updated_at_epoch_seconds"),
            remoteUpdatedAtEpochSeconds = optNullableLong("remote_updated_at_epoch_seconds"),
            defaultChoice = WebDavConflictChoice.valueOf(getString("default_choice")),
        )

    private fun JSONObject.optNullableLong(name: String): Long? =
        if (isNull(name) || !has(name)) {
            null
        } else {
            getLong(name)
        }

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
            identity = configIdentity(entity),
        )
    }

    private fun configIdentity(entity: WebDavSyncConfigEntity): String =
        listOf(
            entity.externalUrl,
            entity.internalUrl,
            entity.username,
            entity.encryptedPassword.contentHashCode().toString(),
            entity.passwordIv.contentHashCode().toString(),
            entity.encryptedSyncPassword.contentHashCode().toString(),
            entity.syncPasswordIv.contentHashCode().toString(),
            entity.allowUntrustedHttps.toString(),
            entity.enabled.toString(),
            entity.updatedAtEpochSeconds.toString(),
        ).joinToString("\u0000")

    private suspend fun expireOldOutbox() {
        val now = currentEpochSeconds()
        val retrySeconds = RustOtpCore.webDavOutboxRetrySecondsOrNull() ?: OUTBOX_RETRY_SECONDS
        dao.expirePendingBefore(
            cutoffEpochSeconds = now - retrySeconds,
            nowEpochSeconds = now,
        )
    }

    private suspend fun getOrCreateDeviceId(): String = database.withTransaction {
        dao.getState()?.deviceId ?: UUID.randomUUID().toString().also { deviceId ->
            dao.upsertState(WebDavSyncStateEntity(deviceId = deviceId))
        }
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

    private suspend fun markSyncFailure(identity: String, message: String, attemptedIds: List<String> = emptyList()) = database.withTransaction {
        // 旧请求的失败不能把已切换的配置或其他任务刚确认的版本写回旧值。
        if (dao.getConfig()?.let(::configIdentity) != identity) return@withTransaction
        val now = currentEpochSeconds()
        // 下载失败只记录连接错误，不能增加未尝试上传的任务次数。
        if (attemptedIds.isNotEmpty()) {
            dao.markPendingFailedByIds(ids = attemptedIds, message = message, nowEpochSeconds = now)
        }
        val state = dao.getState() ?: WebDavSyncStateEntity(deviceId = UUID.randomUUID().toString())
        dao.upsertState(state.copy(lastError = message))
    }

    private fun createManifest(
        deviceId: String,
        appVersion: String,
        accountCount: Int,
        vaultLoginCount: Int,
    ): String {
        val updatedAtEpochSeconds = currentEpochSeconds()
        return RustOtpCore.createWebDavManifestOrNull(
            deviceId = deviceId,
            appVersion = appVersion,
            accountCount = accountCount,
            vaultLoginCount = vaultLoginCount,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
        ) ?: JSONObject()
            .put("schemaVersion", 1)
            .put("app", "2FA App")
            .put("updatedAt", Instant.ofEpochSecond(updatedAtEpochSeconds).toString())
            .put("deviceId", deviceId)
            .put("appVersion", appVersion)
            .put("backupFile", BACKUP_FILE)
            .put("accountCount", accountCount)
            .put("vaultLoginCount", vaultLoginCount)
            .toString(2)
    }

    private fun syncOperationLabel(operation: String): String =
        RustOtpCore.syncOperationLabelOrNull(operation) ?: operation

    private fun WebDavSyncConfigEntity.toSummary(): WebDavSyncConfig =
        WebDavSyncConfig(
            externalUrl = externalUrl,
            internalUrl = internalUrl,
            username = username,
            allowUntrustedHttps = allowUntrustedHttps,
            enabled = enabled,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
        )

    private fun SyncOutboxEntity.toItem(): SyncOutboxItem =
        SyncOutboxItem(
            id = id,
            operation = operation,
            operationLabel = operationLabel.ifBlank { operation },
            entityType = entityType,
            entityId = entityId,
            status = status,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            attempts = attempts,
            lastError = lastError,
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
            } catch (error: WebDavVersionException) {
                // 版本冲突不能通过另一个地址绕过。
                throw error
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
        val identity: String,
    )

    private data class WebDavReplacementData(
        val otpAccounts: List<TotpAccountEntity>,
        val otpTombstones: List<DeletedOtpTombstoneEntity>,
        val vaultGroups: List<VaultGroupEntity>,
        val vaultUrls: List<VaultGroupUrlEntity>,
        val vaultLogins: List<VaultLoginEntity>,
        val vaultOtpLinks: List<VaultLoginOtpLinkEntity>,
        val vaultTombstones: List<DeletedVaultTombstoneEntity>,
        val state: WebDavSyncStateEntity,
    )

    private companion object {
        const val BACKUP_FILE = "backup.enc.json"
        const val MANIFEST_FILE = "manifest.json"
        const val PLAINTEXT_BACKUP_FILE = "twofa-plaintext.json"
        const val OUTBOX_RETRY_SECONDS = 7L * 24L * 60L * 60L
    }
}
