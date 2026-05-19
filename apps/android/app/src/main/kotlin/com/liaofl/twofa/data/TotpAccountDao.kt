package com.liaofl.twofa.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface TotpAccountDao {
    @Query("SELECT * FROM totp_accounts ORDER BY favorite DESC, sort_index ASC, issuer ASC, account_name ASC")
    fun observeAll(): Flow<List<TotpAccountEntity>>

    @Query("SELECT * FROM totp_accounts ORDER BY favorite DESC, sort_index ASC, issuer ASC, account_name ASC")
    suspend fun getAll(): List<TotpAccountEntity>

    @Query("SELECT COUNT(*) FROM totp_accounts")
    suspend fun count(): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(account: TotpAccountEntity)

    @Query("DELETE FROM totp_accounts WHERE id = :id")
    suspend fun deleteById(id: String)
}
