package com.liaofl.twofa.data

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "webdav_sync_config")
data class WebDavSyncConfigEntity(
    @PrimaryKey val id: Int = 1,
    @ColumnInfo(name = "external_url") val externalUrl: String,
    @ColumnInfo(name = "internal_url") val internalUrl: String,
    val username: String,
    @ColumnInfo(name = "encrypted_password") val encryptedPassword: ByteArray,
    @ColumnInfo(name = "password_iv") val passwordIv: ByteArray,
    @ColumnInfo(name = "encrypted_sync_password") val encryptedSyncPassword: ByteArray,
    @ColumnInfo(name = "sync_password_iv") val syncPasswordIv: ByteArray,
    @ColumnInfo(name = "allow_untrusted_https") val allowUntrustedHttps: Boolean = false,
    val enabled: Boolean,
    @ColumnInfo(name = "updated_at_epoch_seconds") val updatedAtEpochSeconds: Long,
)

@Entity(tableName = "webdav_sync_state")
data class WebDavSyncStateEntity(
    @PrimaryKey val id: Int = 1,
    @ColumnInfo(name = "last_success_at_epoch_seconds") val lastSuccessAtEpochSeconds: Long? = null,
    @ColumnInfo(name = "last_error") val lastError: String? = null,
    @ColumnInfo(name = "last_endpoint_url") val lastEndpointUrl: String? = null,
    @ColumnInfo(name = "last_remote_etag") val lastRemoteEtag: String? = null,
    @ColumnInfo(name = "device_id") val deviceId: String,
)

@Entity(tableName = "sync_outbox")
data class SyncOutboxEntity(
    @PrimaryKey val id: String,
    val operation: String,
    @ColumnInfo(name = "entity_type") val entityType: String? = null,
    @ColumnInfo(name = "entity_id") val entityId: String? = null,
    @ColumnInfo(name = "operation_label") val operationLabel: String = "",
    val status: String,
    @ColumnInfo(name = "created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @ColumnInfo(name = "updated_at_epoch_seconds") val updatedAtEpochSeconds: Long,
    val attempts: Int,
    @ColumnInfo(name = "last_error") val lastError: String?,
)

@Entity(tableName = "deleted_otp_tombstones")
data class DeletedOtpTombstoneEntity(
    @PrimaryKey
    @ColumnInfo(name = "account_id")
    val accountId: String,
    @ColumnInfo(name = "secret_hash") val secretHash: String,
    @ColumnInfo(name = "deleted_at_epoch_seconds") val deletedAtEpochSeconds: Long,
)

@Entity(
    tableName = "deleted_vault_tombstones",
    primaryKeys = ["entity_type", "entity_id"],
)
data class DeletedVaultTombstoneEntity(
    @ColumnInfo(name = "entity_type") val entityType: String,
    @ColumnInfo(name = "entity_id") val entityId: String,
    @ColumnInfo(name = "deleted_at_epoch_seconds") val deletedAtEpochSeconds: Long,
)

data class WebDavSyncConfig(
    val externalUrl: String,
    val internalUrl: String,
    val username: String,
    val allowUntrustedHttps: Boolean,
    val enabled: Boolean,
    val updatedAtEpochSeconds: Long,
)

data class WebDavSyncSecrets(
    val webDavPassword: String,
    val syncPassword: String,
)

data class LocalBackupImportPreview(
    val otpCount: Int,
    val vaultGroupCount: Int,
    val vaultLoginCount: Int,
)

data class WebDavSyncState(
    val lastSuccessAtEpochSeconds: Long?,
    val lastError: String?,
    val lastEndpointUrl: String?,
    val pendingCount: Int,
    val expiredCount: Int,
)

data class DeletedOtpTombstone(
    val accountId: String,
    val secretHash: String,
    val deletedAtEpochSeconds: Long,
)

data class DeletedVaultTombstone(
    val entityType: VaultTombstoneType,
    val entityId: String,
    val deletedAtEpochSeconds: Long,
)

enum class VaultTombstoneType {
    GROUP,
    URL,
    LOGIN,
}

data class VaultSyncSnapshot(
    val groups: List<VaultGroup>,
    val urls: List<VaultGroupUrl>,
    val logins: List<VaultLogin>,
    val deletedTombstones: List<DeletedVaultTombstone>,
) {
    init {
        // 预览、解密和写入共用此边界，不能把关联列表悄悄截断为第一项。
        val linkedIds = mutableSetOf<String>()
        logins.forEach { login ->
            require(login.linkedOtpAccountIds.size <= 1) { "备份中的账号关联了多个验证码，当前版本无法完整恢复。" }
            login.linkedOtpAccountIds.singleOrNull()?.let { id ->
                require(id.isNotBlank() && linkedIds.add(id)) { "备份中的验证码关联为空或重复，已停止恢复。" }
            }
        }
    }
}

data class WebDavSyncSnapshot(
    val accounts: List<com.liaofl.twofa.core.totp.TotpAccount>,
    val deletedOtpTombstones: List<DeletedOtpTombstone>,
    val vault: VaultSyncSnapshot,
)

data class WebDavPlaintextBackupResult(
    val folderUrl: String,
    val fileCount: Int,
)

data class WebDavPlaintextBackupFolder(
    val name: String,
    val url: String,
)

data class WebDavPlaintextRestoreResult(
    val folderName: String,
    val otpCount: Int,
    val vaultLoginCount: Int,
)

data class SyncOutboxItem(
    val id: String,
    val operation: String,
    val operationLabel: String,
    val entityType: String?,
    val entityId: String?,
    val status: String,
    val createdAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
    val attempts: Int,
    val lastError: String?,
)

data class WebDavPullPreview(
    val endpointUrl: String,
    val remoteEtag: String?,
    val snapshot: WebDavSyncSnapshot,
    val conflicts: List<WebDavConflictItem>,
    internal val configIdentity: String? = null,
)

data class WebDavConflictItem(
    val key: String,
    val type: WebDavConflictType,
    val localId: String,
    val remoteId: String,
    val title: String,
    val localSummary: String,
    val remoteSummary: String,
    val localUpdatedAtEpochSeconds: Long?,
    val remoteUpdatedAtEpochSeconds: Long?,
    val defaultChoice: WebDavConflictChoice,
)

enum class WebDavConflictType {
    OTP,
    VAULT_GROUP,
    VAULT_URL,
    VAULT_LOGIN,
}

enum class WebDavConflictChoice {
    LOCAL,
    REMOTE,
}

enum class SyncOutboxStatus {
    PENDING,
    EXPIRED,
}
