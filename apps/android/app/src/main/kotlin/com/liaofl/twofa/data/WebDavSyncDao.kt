package com.liaofl.twofa.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface WebDavSyncDao {
    @Query("SELECT * FROM webdav_sync_config WHERE id = 1")
    fun observeConfig(): Flow<WebDavSyncConfigEntity?>

    @Query("SELECT * FROM webdav_sync_config WHERE id = 1")
    suspend fun getConfig(): WebDavSyncConfigEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertConfig(config: WebDavSyncConfigEntity)

    @Query("SELECT * FROM webdav_sync_state WHERE id = 1")
    fun observeState(): Flow<WebDavSyncStateEntity?>

    @Query("SELECT * FROM webdav_sync_state WHERE id = 1")
    suspend fun getState(): WebDavSyncStateEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertState(state: WebDavSyncStateEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOutbox(entry: SyncOutboxEntity)

    @Query("SELECT * FROM sync_outbox WHERE status = 'PENDING' ORDER BY created_at_epoch_seconds ASC")
    fun observePendingOutbox(): Flow<List<SyncOutboxEntity>>

    @Query("SELECT * FROM sync_outbox WHERE status = 'EXPIRED' ORDER BY created_at_epoch_seconds ASC")
    fun observeExpiredOutbox(): Flow<List<SyncOutboxEntity>>

    @Query("SELECT * FROM sync_outbox ORDER BY status ASC, created_at_epoch_seconds ASC")
    fun observeOutbox(): Flow<List<SyncOutboxEntity>>

    @Query("SELECT COUNT(*) FROM sync_outbox WHERE status = 'PENDING'")
    suspend fun countPendingOutbox(): Int

    @Query("SELECT COUNT(*) FROM sync_outbox WHERE status = 'EXPIRED'")
    suspend fun countExpiredOutbox(): Int

    @Query("SELECT * FROM sync_outbox WHERE status = 'PENDING' ORDER BY created_at_epoch_seconds ASC")
    suspend fun getPendingOutbox(): List<SyncOutboxEntity>

    @Query(
        """
        UPDATE sync_outbox
        SET status = 'EXPIRED',
            updated_at_epoch_seconds = :nowEpochSeconds,
            last_error = '同步失败超过 7 天，已放弃自动重试。'
        WHERE status = 'PENDING'
          AND created_at_epoch_seconds < :cutoffEpochSeconds
        """,
    )
    suspend fun expirePendingBefore(cutoffEpochSeconds: Long, nowEpochSeconds: Long)

    @Query("DELETE FROM sync_outbox WHERE status = 'PENDING'")
    suspend fun clearPendingOutbox()

    @Query("DELETE FROM sync_outbox")
    suspend fun clearAllOutbox()

    @Query("DELETE FROM sync_outbox WHERE status = 'EXPIRED'")
    suspend fun clearExpiredOutbox()

    @Query(
        """
        UPDATE sync_outbox
        SET attempts = attempts + 1,
            updated_at_epoch_seconds = :nowEpochSeconds,
            last_error = :message
        WHERE status = 'PENDING'
        """,
    )
    suspend fun markPendingFailed(message: String, nowEpochSeconds: Long)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertDeletedOtpTombstone(tombstone: DeletedOtpTombstoneEntity)

    @Query("DELETE FROM deleted_otp_tombstones WHERE account_id = :accountId")
    suspend fun deleteDeletedOtpTombstone(accountId: String)

    @Query("SELECT * FROM deleted_otp_tombstones ORDER BY deleted_at_epoch_seconds DESC")
    suspend fun getDeletedOtpTombstones(): List<DeletedOtpTombstoneEntity>

    @Query("DELETE FROM deleted_otp_tombstones WHERE deleted_at_epoch_seconds < :cutoffEpochSeconds")
    suspend fun deleteTombstonesBefore(cutoffEpochSeconds: Long)

    @Query("DELETE FROM deleted_otp_tombstones")
    suspend fun clearDeletedOtpTombstones()

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertDeletedVaultTombstone(tombstone: DeletedVaultTombstoneEntity)

    @Query("DELETE FROM deleted_vault_tombstones WHERE entity_type = :entityType AND entity_id = :entityId")
    suspend fun deleteDeletedVaultTombstone(entityType: String, entityId: String)

    @Query("SELECT * FROM deleted_vault_tombstones ORDER BY deleted_at_epoch_seconds DESC")
    suspend fun getDeletedVaultTombstones(): List<DeletedVaultTombstoneEntity>

    @Query("DELETE FROM deleted_vault_tombstones WHERE deleted_at_epoch_seconds < :cutoffEpochSeconds")
    suspend fun deleteVaultTombstonesBefore(cutoffEpochSeconds: Long)

    @Query("DELETE FROM deleted_vault_tombstones")
    suspend fun clearDeletedVaultTombstones()
}
