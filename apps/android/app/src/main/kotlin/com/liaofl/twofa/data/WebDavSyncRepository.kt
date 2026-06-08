package com.liaofl.twofa.data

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
    ): Int = withContext(Dispatchers.IO) {
        when (PlaintextBackupCodec.detect(text)) {
            BackupImportFormat.FullEncryptedJson -> {
                val backupPassword = requireNotNull(password) { "加密备份需要输入密码。" }
                importLocalSnapshot(WebDavSyncBackupCodec.decrypt(text, backupPassword))
            }

            BackupImportFormat.FullPlaintextJson -> {
                importLocalSnapshot(WebDavSyncBackupCodec.decodePlaintextJson(text))
            }

            BackupImportFormat.EncryptedJson,
            BackupImportFormat.PlaintextJson,
            BackupImportFormat.OtpAuthText,
            BackupImportFormat.TwoFasJson -> {
                totpRepository.importDetectedBackup(
                    text = text,
                    password = password,
                    overwriteExisting = overwriteExisting,
                )
            }
        }
    }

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
            markSyncFailure(error.message ?: "WebDAV 下载失败。")
            throw error
        }
        val snapshot = WebDavSyncBackupCodec.decrypt(remote.second, config.syncPassword)
        val localSnapshot = buildSnapshot()
        val lastSyncedAtEpochSeconds = dao.getState()?.lastSuccessAtEpochSeconds
        WebDavPullPreview(
            endpointUrl = remote.first,
            remoteEtag = remote.third,
            snapshot = snapshot,
            conflicts = buildConflicts(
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
    ): Int = withContext(Dispatchers.IO) {
        val effectiveChoices = preview.conflicts.associate { conflict ->
            conflict.key to (choices[conflict.key] ?: conflict.defaultChoice)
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
        val backupData = snapshot.toReplacementData(
            state = WebDavSyncStateEntity(
                lastSuccessAtEpochSeconds = currentEpochSeconds(),
                lastError = null,
                lastEndpointUrl = folder.url,
                lastRemoteEtag = backup.etag,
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

    private fun buildConflicts(
        localSnapshot: WebDavSyncSnapshot,
        remoteSnapshot: WebDavSyncSnapshot,
        lastSyncedAtEpochSeconds: Long?,
    ): List<WebDavConflictItem> = buildList {
        remoteSnapshot.accounts.forEach { remoteAccount ->
            val localAccount = localSnapshot.accounts.firstOrNull { account -> account.id == remoteAccount.id }
                ?: localSnapshot.accounts.firstOrNull { account -> account.secret.contentEquals(remoteAccount.secret) }
            if (
                localAccount != null &&
                !localAccount.contentEquals(remoteAccount) &&
                isUpdateConflict(
                    localUpdatedAtEpochSeconds = localAccount.updatedAtEpochSeconds,
                    remoteUpdatedAtEpochSeconds = remoteAccount.updatedAtEpochSeconds,
                    lastSyncedAtEpochSeconds = lastSyncedAtEpochSeconds,
                )
            ) {
                add(
                    WebDavConflictItem(
                        key = "OTP:${remoteAccount.id}",
                        type = WebDavConflictType.OTP,
                        localId = localAccount.id,
                        remoteId = remoteAccount.id,
                        title = "2FA：${remoteAccount.issuer} / ${remoteAccount.accountName}",
                        localSummary = localAccount.toConflictSummary(),
                        remoteSummary = remoteAccount.toConflictSummary(),
                        localUpdatedAtEpochSeconds = localAccount.updatedAtEpochSeconds,
                        remoteUpdatedAtEpochSeconds = remoteAccount.updatedAtEpochSeconds,
                        defaultChoice = defaultConflictChoice(
                            localUpdatedAtEpochSeconds = localAccount.updatedAtEpochSeconds,
                            remoteUpdatedAtEpochSeconds = remoteAccount.updatedAtEpochSeconds,
                        ),
                    ),
                )
            }
        }

        val localGroupsById = localSnapshot.vault.groups.associateBy { group -> group.id }
        remoteSnapshot.vault.groups.forEach { remoteGroup ->
            val localGroup = localGroupsById[remoteGroup.id]
            if (
                localGroup != null &&
                !localGroup.contentEquals(remoteGroup) &&
                isUpdateConflict(
                    localUpdatedAtEpochSeconds = localGroup.updatedAtEpochSeconds,
                    remoteUpdatedAtEpochSeconds = remoteGroup.updatedAtEpochSeconds,
                    lastSyncedAtEpochSeconds = lastSyncedAtEpochSeconds,
                )
            ) {
                add(
                    WebDavConflictItem(
                        key = "VAULT_GROUP:${remoteGroup.id}",
                        type = WebDavConflictType.VAULT_GROUP,
                        localId = localGroup.id,
                        remoteId = remoteGroup.id,
                        title = "密码库分组：${remoteGroup.name}",
                        localSummary = localGroup.toConflictSummary(),
                        remoteSummary = remoteGroup.toConflictSummary(),
                        localUpdatedAtEpochSeconds = localGroup.updatedAtEpochSeconds,
                        remoteUpdatedAtEpochSeconds = remoteGroup.updatedAtEpochSeconds,
                        defaultChoice = defaultConflictChoice(
                            localUpdatedAtEpochSeconds = localGroup.updatedAtEpochSeconds,
                            remoteUpdatedAtEpochSeconds = remoteGroup.updatedAtEpochSeconds,
                        ),
                    ),
                )
            }
        }

        val localLoginsById = localSnapshot.vault.logins.associateBy { login -> login.id }
        remoteSnapshot.vault.logins.forEach { remoteLogin ->
            val localLogin = localLoginsById[remoteLogin.id]
            if (
                localLogin != null &&
                !localLogin.contentEquals(remoteLogin) &&
                isUpdateConflict(
                    localUpdatedAtEpochSeconds = localLogin.updatedAtEpochSeconds,
                    remoteUpdatedAtEpochSeconds = remoteLogin.updatedAtEpochSeconds,
                    lastSyncedAtEpochSeconds = lastSyncedAtEpochSeconds,
                )
            ) {
                add(
                    WebDavConflictItem(
                        key = "VAULT_LOGIN:${remoteLogin.id}",
                        type = WebDavConflictType.VAULT_LOGIN,
                        localId = localLogin.id,
                        remoteId = remoteLogin.id,
                        title = "账号密码：${remoteLogin.title}",
                        localSummary = localLogin.toConflictSummary(compareTo = remoteLogin),
                        remoteSummary = remoteLogin.toConflictSummary(compareTo = localLogin),
                        localUpdatedAtEpochSeconds = localLogin.updatedAtEpochSeconds,
                        remoteUpdatedAtEpochSeconds = remoteLogin.updatedAtEpochSeconds,
                        defaultChoice = defaultConflictChoice(
                            localUpdatedAtEpochSeconds = localLogin.updatedAtEpochSeconds,
                            remoteUpdatedAtEpochSeconds = remoteLogin.updatedAtEpochSeconds,
                        ),
                    ),
                )
            }
        }
    }

    private fun isUpdateConflict(
        localUpdatedAtEpochSeconds: Long,
        remoteUpdatedAtEpochSeconds: Long,
        lastSyncedAtEpochSeconds: Long?,
    ): Boolean =
        if (lastSyncedAtEpochSeconds == null) {
            true
        } else {
            localUpdatedAtEpochSeconds > lastSyncedAtEpochSeconds &&
                remoteUpdatedAtEpochSeconds > lastSyncedAtEpochSeconds
        }

    private fun defaultConflictChoice(
        localUpdatedAtEpochSeconds: Long?,
        remoteUpdatedAtEpochSeconds: Long?,
    ): WebDavConflictChoice =
        if ((remoteUpdatedAtEpochSeconds ?: Long.MIN_VALUE) >= (localUpdatedAtEpochSeconds ?: Long.MIN_VALUE)) {
            WebDavConflictChoice.REMOTE
        } else {
            WebDavConflictChoice.LOCAL
        }

    private fun TotpAccount.contentEquals(other: TotpAccount): Boolean =
        issuer == other.issuer &&
            accountName == other.accountName &&
            secret.contentEquals(other.secret) &&
            type == other.type &&
            algorithm == other.algorithm &&
            digits == other.digits &&
            periodSeconds == other.periodSeconds &&
            counter == other.counter &&
            favorite == other.favorite &&
            sortIndex == other.sortIndex

    private fun VaultGroup.contentEquals(other: VaultGroup): Boolean =
        name == other.name &&
            sortIndex == other.sortIndex

    private fun VaultLogin.contentEquals(other: VaultLogin): Boolean =
        groupId == other.groupId &&
            title == other.title &&
            username == other.username &&
            password == other.password &&
            notes == other.notes &&
            sortIndex == other.sortIndex &&
            deletedAtEpochSeconds == other.deletedAtEpochSeconds &&
            linkedOtpAccountIds == other.linkedOtpAccountIds

    private fun TotpAccount.toConflictSummary(): String =
        buildString {
            appendLine("名称：$issuer")
            appendLine("账号：$accountName")
            appendLine("类型：$type")
            appendLine("算法/位数：$algorithm / $digits")
            appendLine(if (type.name == "HOTP") "计数器：$counter" else "周期：${periodSeconds}s")
            append("更新时间：${formatEpochSeconds(updatedAtEpochSeconds)}")
        }

    private fun VaultGroup.toConflictSummary(): String =
        buildString {
            appendLine("名称：$name")
            appendLine("排序：$sortIndex")
            append("更新时间：${formatEpochSeconds(updatedAtEpochSeconds)}")
        }

    private fun VaultGroupUrl.toConflictSummary(): String =
        buildString {
            appendLine("名称：$label")
            appendLine("地址：$url")
            appendLine("所属分组：$groupId")
            append("更新时间：无")
        }

    private fun VaultLogin.toConflictSummary(compareTo: VaultLogin): String =
        buildString {
            appendLine("标题：$title")
            appendLine("用户名：$username")
            appendLine("密码：${if (password == compareTo.password) "相同" else "不同"}")
            appendLine("备注：${notes.ifBlank { "无" }}")
            appendLine("关联 2FA：${linkedOtpAccountIds.joinToString().ifBlank { "无" }}")
            append("更新时间：${formatEpochSeconds(updatedAtEpochSeconds)}")
        }

    private fun formatEpochSeconds(epochSeconds: Long): String =
        Instant.ofEpochSecond(epochSeconds).toString()

    private suspend fun buildSnapshot(): WebDavSyncSnapshot =
        WebDavSyncSnapshot(
            accounts = totpRepository.exportSyncAccounts(),
            deletedOtpTombstones = totpRepository.exportSyncTombstones(),
            vault = vaultRepository.exportSyncSnapshot(),
        )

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
                login.linkedOtpAccountIds.firstOrNull { otpId -> otpId.isNotBlank() }?.let { otpId ->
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

    private suspend fun importLocalSnapshot(snapshot: WebDavSyncSnapshot): Int {
        val activeSnapshot = snapshot.copy(
            deletedOtpTombstones = emptyList(),
            vault = snapshot.vault.copy(deletedTombstones = emptyList()),
        )
        val importedOtpCount = totpRepository.importSyncSnapshot(
            importedAccounts = activeSnapshot.accounts,
            remoteTombstones = emptyList(),
        )
        vaultRepository.importSyncSnapshot(
            snapshot = activeSnapshot.vault,
            enqueueSync = false,
        )
        dao.insertOutbox(
            SyncOutboxEntity(
                id = UUID.randomUUID().toString(),
                operation = "BACKUP_IMPORT",
                operationLabel = "导入本地备份",
                status = SyncOutboxStatus.PENDING.name,
                createdAtEpochSeconds = currentEpochSeconds(),
                updatedAtEpochSeconds = currentEpochSeconds(),
                attempts = 0,
                lastError = null,
            ),
        )
        return importedOtpCount + activeSnapshot.vault.logins.size
    }

    private fun hasBackupData(snapshot: WebDavSyncSnapshot): Boolean =
        snapshot.accounts.isNotEmpty() ||
            snapshot.vault.groups.isNotEmpty() ||
            snapshot.vault.urls.isNotEmpty() ||
            snapshot.vault.logins.isNotEmpty()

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
