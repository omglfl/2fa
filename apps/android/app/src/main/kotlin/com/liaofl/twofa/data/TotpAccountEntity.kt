package com.liaofl.twofa.data

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "totp_accounts")
data class TotpAccountEntity(
    @PrimaryKey val id: String,
    val issuer: String,
    @ColumnInfo(name = "account_name") val accountName: String,
    @ColumnInfo(name = "encrypted_secret") val encryptedSecret: ByteArray,
    @ColumnInfo(name = "secret_iv") val secretIv: ByteArray,
    @ColumnInfo(name = "token_type") val tokenType: String = "TOTP",
    val algorithm: String,
    val digits: Int,
    @ColumnInfo(name = "period_seconds") val periodSeconds: Int,
    val counter: Long = 0,
    val favorite: Boolean,
    @ColumnInfo(name = "sort_index") val sortIndex: Int,
    @ColumnInfo(name = "created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @ColumnInfo(name = "updated_at_epoch_seconds") val updatedAtEpochSeconds: Long,
    @ColumnInfo(name = "deleted_at_epoch_seconds") val deletedAtEpochSeconds: Long? = null,
)
