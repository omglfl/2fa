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

data class VaultSyncSnapshot(
    val groups: List<VaultGroup>,
    val urls: List<VaultGroupUrl>,
    val logins: List<VaultLogin>,
)

data class WebDavSyncSnapshot(
    val accounts: List<com.liaofl.twofa.core.totp.TotpAccount>,
    val deletedOtpTombstones: List<DeletedOtpTombstone>,
    val vault: VaultSyncSnapshot,
)

data class WebDavPlaintextBackupResult(
    val folderUrl: String,
    val fileCount: Int,
)

enum class SyncOutboxStatus {
    PENDING,
    EXPIRED,
}
