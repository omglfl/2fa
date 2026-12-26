package com.liaofl.twofa.data

import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface VaultDao {
    @Query(
        """
        SELECT
            g.id,
            g.name,
            g.sort_index AS sortIndex,
            g.created_at_epoch_seconds AS createdAtEpochSeconds,
            g.updated_at_epoch_seconds AS updatedAtEpochSeconds,
            g.deleted_at_epoch_seconds AS deletedAtEpochSeconds,
            COUNT(DISTINCT u.id) AS urlCount,
            COUNT(DISTINCT CASE WHEN l.deleted_at_epoch_seconds IS NULL THEN l.id END) AS loginCount,
            COUNT(DISTINCT l.id) AS totalLoginCount,
            COUNT(DISTINCT CASE WHEN l.deleted_at_epoch_seconds IS NULL THEN link.totp_account_id END) AS otpCount
        FROM vault_groups g
        LEFT JOIN vault_group_urls u ON u.group_id = g.id
        LEFT JOIN vault_logins l ON l.group_id = g.id
        LEFT JOIN vault_login_otp_links link ON link.login_id = l.id
        WHERE g.deleted_at_epoch_seconds IS NULL
        GROUP BY g.id
        ORDER BY g.sort_index ASC, g.name ASC
        """,
    )
    fun observeGroups(): Flow<List<VaultGroupRow>>

    @Query(
        """
        SELECT
            g.id,
            g.name,
            g.sort_index AS sortIndex,
            g.created_at_epoch_seconds AS createdAtEpochSeconds,
            g.updated_at_epoch_seconds AS updatedAtEpochSeconds,
            g.deleted_at_epoch_seconds AS deletedAtEpochSeconds,
            COUNT(DISTINCT u.id) AS urlCount,
            COUNT(DISTINCT CASE WHEN l.deleted_at_epoch_seconds IS NULL THEN l.id END) AS loginCount,
            COUNT(DISTINCT l.id) AS totalLoginCount,
            COUNT(DISTINCT CASE WHEN l.deleted_at_epoch_seconds IS NULL THEN link.totp_account_id END) AS otpCount
        FROM vault_groups g
        LEFT JOIN vault_group_urls u ON u.group_id = g.id
        LEFT JOIN vault_logins l ON l.group_id = g.id
        LEFT JOIN vault_login_otp_links link ON link.login_id = l.id
        WHERE g.deleted_at_epoch_seconds IS NOT NULL
        GROUP BY g.id
        ORDER BY g.deleted_at_epoch_seconds DESC, g.name ASC
        """,
    )
    fun observeDeletedGroups(): Flow<List<VaultGroupRow>>

    @Query("SELECT COUNT(*) FROM vault_groups WHERE deleted_at_epoch_seconds IS NULL")
    suspend fun countGroups(): Int

    @Query("SELECT * FROM vault_groups WHERE id = :groupId AND deleted_at_epoch_seconds IS NULL")
    suspend fun getActiveGroup(groupId: String): VaultGroupEntity?

    @Query("SELECT * FROM vault_group_urls WHERE id = :urlId")
    suspend fun getUrl(urlId: String): VaultGroupUrlEntity?

    @Query("SELECT COALESCE(MAX(sort_index), -1) + 1 FROM vault_group_urls WHERE group_id = :groupId")
    suspend fun nextUrlIndex(groupId: String): Int

    @Query("SELECT COUNT(*) FROM vault_logins WHERE group_id = :groupId AND deleted_at_epoch_seconds IS NULL")
    suspend fun countLogins(groupId: String): Int

    @Query("SELECT * FROM vault_groups WHERE deleted_at_epoch_seconds IS NULL ORDER BY sort_index ASC, name ASC")
    suspend fun getAllGroupEntities(): List<VaultGroupEntity>

    @Query(
        """
        SELECT u.*
        FROM vault_group_urls u
        INNER JOIN vault_groups g ON g.id = u.group_id AND g.deleted_at_epoch_seconds IS NULL
        ORDER BY u.sort_index ASC, u.label ASC, u.url ASC
        """,
    )
    suspend fun getAllUrlEntities(): List<VaultGroupUrlEntity>

    @Query(
        """
        SELECT u.*
        FROM vault_group_urls u
        INNER JOIN vault_groups g ON g.id = u.group_id AND g.deleted_at_epoch_seconds IS NULL
        WHERE u.group_id = :groupId
        ORDER BY u.sort_index ASC, u.label ASC, u.url ASC
        """,
    )
    fun observeUrls(groupId: String): Flow<List<VaultGroupUrlEntity>>

    @Query(
        """
        SELECT u.* FROM vault_group_urls u
        INNER JOIN vault_groups g ON g.id = u.group_id AND g.deleted_at_epoch_seconds IS NULL
        ORDER BY u.sort_index ASC, u.label ASC, u.url ASC
        """,
    )
    fun observeAllUrls(): Flow<List<VaultGroupUrlEntity>>

    @Query("SELECT * FROM vault_group_urls WHERE group_id = :groupId ORDER BY sort_index ASC, label ASC, url ASC")
    suspend fun getUrlsByGroupId(groupId: String): List<VaultGroupUrlEntity>

    @Query(
        """
        SELECT
            l.id,
            l.group_id AS groupId,
            l.title,
            l.username,
            l.encrypted_password AS encryptedPassword,
            l.password_iv AS passwordIv,
            l.notes,
            l.sort_index AS sortIndex,
            l.created_at_epoch_seconds AS createdAtEpochSeconds,
            l.updated_at_epoch_seconds AS updatedAtEpochSeconds,
            l.deleted_at_epoch_seconds AS deletedAtEpochSeconds,
            GROUP_CONCAT(link.totp_account_id) AS linkedOtpAccountIds
        FROM vault_logins l
        INNER JOIN vault_groups g ON g.id = l.group_id AND g.deleted_at_epoch_seconds IS NULL
        LEFT JOIN vault_login_otp_links link ON link.login_id = l.id
        WHERE l.group_id = :groupId AND l.deleted_at_epoch_seconds IS NULL
        GROUP BY l.id
        ORDER BY l.sort_index ASC, l.title ASC, l.username ASC
        """,
    )
    fun observeLogins(groupId: String): Flow<List<VaultLoginRow>>

    @Query(
        """
        SELECT
            l.id,
            l.group_id AS groupId,
            l.title,
            l.username,
            l.encrypted_password AS encryptedPassword,
            l.password_iv AS passwordIv,
            l.notes,
            l.sort_index AS sortIndex,
            l.created_at_epoch_seconds AS createdAtEpochSeconds,
            l.updated_at_epoch_seconds AS updatedAtEpochSeconds,
            l.deleted_at_epoch_seconds AS deletedAtEpochSeconds,
            GROUP_CONCAT(link.totp_account_id) AS linkedOtpAccountIds
        FROM vault_logins l
        INNER JOIN vault_groups g ON g.id = l.group_id AND g.deleted_at_epoch_seconds IS NULL
        LEFT JOIN vault_login_otp_links link ON link.login_id = l.id
        WHERE l.deleted_at_epoch_seconds IS NULL
        GROUP BY l.id
        ORDER BY l.title ASC, l.username ASC
        """,
    )
    fun observeAllLogins(): Flow<List<VaultLoginRow>>

    @Query(
        """
        SELECT
            l.id,
            l.group_id AS groupId,
            l.title,
            l.username,
            l.encrypted_password AS encryptedPassword,
            l.password_iv AS passwordIv,
            l.notes,
            l.sort_index AS sortIndex,
            l.created_at_epoch_seconds AS createdAtEpochSeconds,
            l.updated_at_epoch_seconds AS updatedAtEpochSeconds,
            l.deleted_at_epoch_seconds AS deletedAtEpochSeconds,
            GROUP_CONCAT(link.totp_account_id) AS linkedOtpAccountIds
        FROM vault_logins l
        INNER JOIN vault_groups g ON g.id = l.group_id AND g.deleted_at_epoch_seconds IS NULL
        LEFT JOIN vault_login_otp_links link ON link.login_id = l.id
        WHERE l.deleted_at_epoch_seconds IS NULL
        GROUP BY l.id
        ORDER BY l.title ASC, l.username ASC
        """,
    )
    suspend fun getAllLoginRows(): List<VaultLoginRow>

    @Query(
        """
        SELECT
            l.id,
            l.group_id AS groupId,
            l.title,
            l.username,
            l.encrypted_password AS encryptedPassword,
            l.password_iv AS passwordIv,
            l.notes,
            l.sort_index AS sortIndex,
            l.created_at_epoch_seconds AS createdAtEpochSeconds,
            l.updated_at_epoch_seconds AS updatedAtEpochSeconds,
            l.deleted_at_epoch_seconds AS deletedAtEpochSeconds,
            GROUP_CONCAT(link.totp_account_id) AS linkedOtpAccountIds
        FROM vault_logins l
        LEFT JOIN vault_login_otp_links link ON link.login_id = l.id
        WHERE l.group_id = :groupId
        GROUP BY l.id
        ORDER BY l.title ASC, l.username ASC
        """,
    )
    suspend fun getLoginRowsByGroupId(groupId: String): List<VaultLoginRow>

    @Query(
        """
        SELECT
            l.id,
            l.group_id AS groupId,
            l.title,
            l.username,
            l.encrypted_password AS encryptedPassword,
            l.password_iv AS passwordIv,
            l.notes,
            l.sort_index AS sortIndex,
            l.created_at_epoch_seconds AS createdAtEpochSeconds,
            l.updated_at_epoch_seconds AS updatedAtEpochSeconds,
            l.deleted_at_epoch_seconds AS deletedAtEpochSeconds,
            GROUP_CONCAT(link.totp_account_id) AS linkedOtpAccountIds
        FROM vault_logins l
        LEFT JOIN vault_login_otp_links link ON link.login_id = l.id
        WHERE l.deleted_at_epoch_seconds IS NOT NULL
        GROUP BY l.id
        ORDER BY l.deleted_at_epoch_seconds DESC, l.title ASC, l.username ASC
        """,
    )
    fun observeDeletedLogins(): Flow<List<VaultLoginRow>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertGroup(group: VaultGroupEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertUrl(url: VaultGroupUrlEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertLogin(login: VaultLoginEntity)

    @Query("SELECT login_id FROM vault_login_otp_links WHERE totp_account_id = :otpId")
    suspend fun otpOwner(otpId: String): String?

    @Query("""
        SELECT EXISTS(SELECT 1 FROM vault_logins l JOIN vault_groups g ON g.id = l.group_id
            WHERE l.id = :loginId AND l.deleted_at_epoch_seconds IS NULL AND g.deleted_at_epoch_seconds IS NULL)
    """)
    suspend fun isLoginActive(loginId: String): Boolean

    @Query("SELECT EXISTS(SELECT 1 FROM vault_logins WHERE group_id = :groupId)")
    suspend fun hasAnyLogin(groupId: String): Boolean

    @Query("SELECT deleted_at_epoch_seconds FROM vault_groups WHERE id = :groupId")
    suspend fun groupDeletionTime(groupId: String): Long?

    @Insert
    suspend fun insertOtpLink(link: VaultLoginOtpLinkEntity)

    @Query("DELETE FROM vault_login_otp_links WHERE login_id = :loginId")
    suspend fun clearOtpLinks(loginId: String)

    @Query(
        """
        DELETE FROM vault_login_otp_links
        WHERE login_id IN (
            SELECT id FROM vault_logins WHERE group_id = :groupId
        )
        """,
    )
    suspend fun clearOtpLinksForGroup(groupId: String)

    @Query("DELETE FROM vault_login_otp_links WHERE totp_account_id = :totpAccountId")
    suspend fun clearLoginLinksForOtp(totpAccountId: String)

    @Query("DELETE FROM vault_login_otp_links WHERE login_id = :loginId AND totp_account_id = :totpAccountId")
    suspend fun deleteOtpLink(loginId: String, totpAccountId: String)

    @Query("DELETE FROM vault_login_otp_links")
    suspend fun clearAllOtpLinks()

    @Query(
        """
        UPDATE vault_logins
        SET deleted_at_epoch_seconds = :deletedAtEpochSeconds,
            updated_at_epoch_seconds = :deletedAtEpochSeconds
        WHERE id = :loginId
        """,
    )
    suspend fun moveLoginToTrash(loginId: String, deletedAtEpochSeconds: Long)

    @Query(
        """
        UPDATE vault_logins
        SET deleted_at_epoch_seconds = NULL,
            updated_at_epoch_seconds = :updatedAtEpochSeconds
        WHERE id = :loginId
        """,
    )
    suspend fun restoreLoginById(loginId: String, updatedAtEpochSeconds: Long)

    @Query(
        """
        UPDATE vault_groups
        SET deleted_at_epoch_seconds = :deletedAtEpochSeconds,
            updated_at_epoch_seconds = :deletedAtEpochSeconds
        WHERE id = :groupId
        """,
    )
    suspend fun moveGroupToTrash(groupId: String, deletedAtEpochSeconds: Long)

    @Query(
        """
        UPDATE vault_groups
        SET deleted_at_epoch_seconds = NULL,
            updated_at_epoch_seconds = :updatedAtEpochSeconds
        WHERE id = :groupId
        """,
    )
    suspend fun restoreGroupById(groupId: String, updatedAtEpochSeconds: Long)

    @Query("DELETE FROM vault_logins WHERE id = :loginId AND deleted_at_epoch_seconds IS NOT NULL")
    suspend fun deleteLogin(loginId: String): Int

    @Query("DELETE FROM vault_logins WHERE group_id = :groupId")
    suspend fun deleteLoginsByGroupId(groupId: String)

    @Query("DELETE FROM vault_group_urls WHERE group_id = :groupId")
    suspend fun deleteUrlsByGroupId(groupId: String)

    @Query("DELETE FROM vault_group_urls WHERE id = :urlId")
    suspend fun deleteUrlById(urlId: String)

    @Query("DELETE FROM vault_groups WHERE id = :groupId")
    suspend fun deleteGroupById(groupId: String)

    @Query("DELETE FROM vault_logins")
    suspend fun clearAllLogins()

    @Query("DELETE FROM vault_group_urls")
    suspend fun clearAllUrls()

    @Query("DELETE FROM vault_groups")
    suspend fun clearAllGroups()

    @Query("DELETE FROM vault_logins WHERE deleted_at_epoch_seconds IS NOT NULL AND deleted_at_epoch_seconds < :cutoffEpochSeconds")
    suspend fun deleteDeletedLoginsBefore(cutoffEpochSeconds: Long)

    @Query(
        """
        DELETE FROM vault_login_otp_links
        WHERE login_id IN (
            SELECT l.id FROM vault_logins l
            LEFT JOIN vault_groups g ON g.id = l.group_id
            WHERE (l.deleted_at_epoch_seconds IS NOT NULL AND l.deleted_at_epoch_seconds < :cutoffEpochSeconds)
               OR (g.deleted_at_epoch_seconds IS NOT NULL AND g.deleted_at_epoch_seconds < :cutoffEpochSeconds)
        )
        """,
    )
    suspend fun deleteOtpLinksForExpiredTrash(cutoffEpochSeconds: Long)

    @Query("DELETE FROM vault_group_urls WHERE group_id IN (SELECT id FROM vault_groups WHERE deleted_at_epoch_seconds IS NOT NULL AND deleted_at_epoch_seconds < :cutoffEpochSeconds)")
    suspend fun deleteUrlsForDeletedGroupsBefore(cutoffEpochSeconds: Long)

    @Query("DELETE FROM vault_logins WHERE group_id IN (SELECT id FROM vault_groups WHERE deleted_at_epoch_seconds IS NOT NULL AND deleted_at_epoch_seconds < :cutoffEpochSeconds)")
    suspend fun deleteLoginsForDeletedGroupsBefore(cutoffEpochSeconds: Long)

    @Query("DELETE FROM vault_groups WHERE deleted_at_epoch_seconds IS NOT NULL AND deleted_at_epoch_seconds < :cutoffEpochSeconds")
    suspend fun deleteDeletedGroupsBefore(cutoffEpochSeconds: Long)
}

data class VaultGroupRow(
    val id: String,
    val name: String,
    val sortIndex: Int,
    val createdAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
    val deletedAtEpochSeconds: Long?,
    val urlCount: Int,
    val loginCount: Int,
    val totalLoginCount: Int,
    val otpCount: Int,
)

data class VaultLoginRow(
    val id: String,
    val groupId: String,
    val title: String,
    val username: String,
    @ColumnInfo(name = "encryptedPassword") val encryptedPassword: ByteArray,
    @ColumnInfo(name = "passwordIv") val passwordIv: ByteArray,
    val notes: String,
    val sortIndex: Int,
    val createdAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
    val deletedAtEpochSeconds: Long?,
    val linkedOtpAccountIds: String?,
)
