package com.liaofl.twofa.data

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index

@Entity(tableName = "vault_groups")
data class VaultGroupEntity(
    @androidx.room.PrimaryKey val id: String,
    val name: String,
    @ColumnInfo(name = "sort_index") val sortIndex: Int,
    @ColumnInfo(name = "created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @ColumnInfo(name = "updated_at_epoch_seconds") val updatedAtEpochSeconds: Long,
    @ColumnInfo(name = "deleted_at_epoch_seconds") val deletedAtEpochSeconds: Long? = null,
)

@Entity(
    tableName = "vault_group_urls",
    indices = [Index(value = ["group_id"])],
)
data class VaultGroupUrlEntity(
    @androidx.room.PrimaryKey val id: String,
    @ColumnInfo(name = "group_id") val groupId: String,
    val label: String,
    val url: String,
    @ColumnInfo(name = "sort_index") val sortIndex: Int,
)

@Entity(
    tableName = "vault_logins",
    indices = [Index(value = ["group_id"])],
)
data class VaultLoginEntity(
    @androidx.room.PrimaryKey val id: String,
    @ColumnInfo(name = "group_id") val groupId: String,
    val title: String,
    val username: String,
    @ColumnInfo(name = "encrypted_password") val encryptedPassword: ByteArray,
    @ColumnInfo(name = "password_iv") val passwordIv: ByteArray,
    val notes: String,
    @ColumnInfo(name = "sort_index") val sortIndex: Int,
    @ColumnInfo(name = "created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @ColumnInfo(name = "updated_at_epoch_seconds") val updatedAtEpochSeconds: Long,
    @ColumnInfo(name = "deleted_at_epoch_seconds") val deletedAtEpochSeconds: Long? = null,
)

@Entity(
    tableName = "vault_login_otp_links",
    primaryKeys = ["login_id", "totp_account_id"],
    indices = [
        Index(value = ["login_id"], unique = true),
        Index(value = ["totp_account_id"], unique = true),
    ],
)
data class VaultLoginOtpLinkEntity(
    @ColumnInfo(name = "login_id") val loginId: String,
    @ColumnInfo(name = "totp_account_id") val totpAccountId: String,
)

data class VaultGroup(
    val id: String,
    val name: String,
    val sortIndex: Int,
    val createdAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
    val deletedAtEpochSeconds: Long? = null,
    val urlCount: Int,
    val loginCount: Int,
    val otpCount: Int,
    // 展示活动账号数，删除鉴权还要计入已单独移入回收站的密码。
    val totalLoginCount: Int = loginCount,
)

data class VaultGroupUrl(
    val id: String,
    val groupId: String,
    val label: String,
    val url: String,
    val sortIndex: Int,
)

data class VaultLogin(
    val id: String,
    val groupId: String,
    val title: String,
    val username: String,
    val password: String,
    val notes: String,
    val sortIndex: Int,
    val createdAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
    val deletedAtEpochSeconds: Long?,
    val linkedOtpAccountIds: List<String>,
)
