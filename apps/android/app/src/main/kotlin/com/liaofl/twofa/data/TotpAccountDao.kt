package com.liaofl.twofa.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface TotpAccountDao {
    @Query(
        """
        SELECT * FROM totp_accounts
        WHERE deleted_at_epoch_seconds IS NULL
        ORDER BY sort_index ASC, issuer ASC, account_name ASC
        """,
    )
    fun observeAll(): Flow<List<TotpAccountEntity>>

    @Query(
        """
        SELECT * FROM totp_accounts
        WHERE deleted_at_epoch_seconds IS NULL
        ORDER BY sort_index ASC, issuer ASC, account_name ASC
        """,
    )
    suspend fun getAll(): List<TotpAccountEntity>

    @Query(
        """
        SELECT * FROM totp_accounts
        WHERE deleted_at_epoch_seconds IS NOT NULL
        ORDER BY deleted_at_epoch_seconds DESC, issuer ASC, account_name ASC
        """,
    )
    fun observeDeleted(): Flow<List<TotpAccountEntity>>

    @Query("SELECT * FROM totp_accounts ORDER BY sort_index ASC, issuer ASC, account_name ASC")
    suspend fun getAllIncludingDeleted(): List<TotpAccountEntity>

    @Query("SELECT EXISTS(SELECT 1 FROM totp_accounts WHERE id = :id AND deleted_at_epoch_seconds IS NULL)")
    suspend fun isActive(id: String): Boolean

    @Query("SELECT COUNT(*) FROM totp_accounts WHERE deleted_at_epoch_seconds IS NULL")
    suspend fun count(): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(account: TotpAccountEntity)

    @Query(
        """
        UPDATE totp_accounts
        SET deleted_at_epoch_seconds = :deletedAtEpochSeconds,
            updated_at_epoch_seconds = :deletedAtEpochSeconds
        WHERE id = :id
        """,
    )
    suspend fun moveToTrash(id: String, deletedAtEpochSeconds: Long)

    @Query(
        """
        UPDATE totp_accounts
        SET deleted_at_epoch_seconds = NULL,
            updated_at_epoch_seconds = :updatedAtEpochSeconds
        WHERE id = :id
        """,
    )
    suspend fun restoreById(id: String, updatedAtEpochSeconds: Long)

    @Query(
        """
        UPDATE totp_accounts
        SET counter = counter + 1, updated_at_epoch_seconds = :updatedAtEpochSeconds
        WHERE id = :id AND token_type = 'HOTP' AND deleted_at_epoch_seconds IS NULL
            AND counter < 9223372036854775807
        """,
    )
    suspend fun incrementHotpCounter(id: String, updatedAtEpochSeconds: Long): Int

    @Query("DELETE FROM totp_accounts WHERE id = :id AND deleted_at_epoch_seconds IS NOT NULL")
    suspend fun deleteById(id: String): Int

    @Query("""
        DELETE FROM vault_login_otp_links WHERE totp_account_id IN (
            SELECT id FROM totp_accounts WHERE deleted_at_epoch_seconds < :cutoffEpochSeconds
        )
    """)
    suspend fun deleteExpiredOtpLinks(cutoffEpochSeconds: Long)

    @Query("DELETE FROM totp_accounts")
    suspend fun clearAll()

    @Query("DELETE FROM totp_accounts WHERE deleted_at_epoch_seconds IS NOT NULL AND deleted_at_epoch_seconds < :cutoffEpochSeconds")
    suspend fun deleteDeletedBefore(cutoffEpochSeconds: Long)

    @Query(
        """
        UPDATE totp_accounts
        SET sort_index = :sortIndex,
            updated_at_epoch_seconds = :updatedAtEpochSeconds
        WHERE id = :id
        """,
    )
    suspend fun updateSortIndex(id: String, sortIndex: Int, updatedAtEpochSeconds: Long)
}
