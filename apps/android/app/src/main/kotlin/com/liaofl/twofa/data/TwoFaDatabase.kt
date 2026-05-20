package com.liaofl.twofa.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        TotpAccountEntity::class,
        VaultGroupEntity::class,
        VaultGroupUrlEntity::class,
        VaultLoginEntity::class,
        VaultLoginOtpLinkEntity::class,
        WebDavSyncConfigEntity::class,
        WebDavSyncStateEntity::class,
        SyncOutboxEntity::class,
        DeletedOtpTombstoneEntity::class,
        DeletedVaultTombstoneEntity::class,
    ],
    version = 10,
    exportSchema = true,
)
abstract class TwoFaDatabase : RoomDatabase() {
    abstract fun totpAccountDao(): TotpAccountDao
    abstract fun vaultDao(): VaultDao
    abstract fun webDavSyncDao(): WebDavSyncDao

    companion object {
        @Volatile
        private var instance: TwoFaDatabase? = null

        fun getInstance(context: Context): TwoFaDatabase =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    TwoFaDatabase::class.java,
                    "twofa.db",
                )
                    .addMigrations(
                        MIGRATION_1_2,
                        MIGRATION_2_3,
                        MIGRATION_3_4,
                        MIGRATION_4_5,
                        MIGRATION_5_6,
                        MIGRATION_6_7,
                        MIGRATION_7_8,
                        MIGRATION_8_9,
                        MIGRATION_9_10,
                    )
                    .build()
                    .also { database ->
                        instance = database
                    }
            }

        private val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE totp_accounts ADD COLUMN deleted_at_epoch_seconds INTEGER")
            }
        }

        private val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE totp_accounts ADD COLUMN token_type TEXT NOT NULL DEFAULT 'TOTP'")
                db.execSQL("ALTER TABLE totp_accounts ADD COLUMN counter INTEGER NOT NULL DEFAULT 0")
            }
        }

        private val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS vault_groups (
                        id TEXT NOT NULL PRIMARY KEY,
                        name TEXT NOT NULL,
                        sort_index INTEGER NOT NULL,
                        created_at_epoch_seconds INTEGER NOT NULL,
                        updated_at_epoch_seconds INTEGER NOT NULL
                    )
                    """.trimIndent(),
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS vault_group_urls (
                        id TEXT NOT NULL PRIMARY KEY,
                        group_id TEXT NOT NULL,
                        label TEXT NOT NULL,
                        url TEXT NOT NULL,
                        sort_index INTEGER NOT NULL
                    )
                    """.trimIndent(),
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS index_vault_group_urls_group_id ON vault_group_urls(group_id)")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS vault_logins (
                        id TEXT NOT NULL PRIMARY KEY,
                        group_id TEXT NOT NULL,
                        title TEXT NOT NULL,
                        username TEXT NOT NULL,
                        encrypted_password BLOB NOT NULL,
                        password_iv BLOB NOT NULL,
                        notes TEXT NOT NULL,
                        sort_index INTEGER NOT NULL,
                        created_at_epoch_seconds INTEGER NOT NULL,
                        updated_at_epoch_seconds INTEGER NOT NULL
                    )
                    """.trimIndent(),
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS index_vault_logins_group_id ON vault_logins(group_id)")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS vault_login_otp_links (
                        login_id TEXT NOT NULL,
                        totp_account_id TEXT NOT NULL,
                        PRIMARY KEY(login_id, totp_account_id)
                    )
                    """.trimIndent(),
                )
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_vault_login_otp_links_login_id ON vault_login_otp_links(login_id)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_vault_login_otp_links_totp_account_id ON vault_login_otp_links(totp_account_id)")
            }
        }

        private val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS webdav_sync_config (
                        id INTEGER NOT NULL PRIMARY KEY,
                        external_url TEXT NOT NULL,
                        internal_url TEXT NOT NULL,
                        username TEXT NOT NULL,
                        encrypted_password BLOB NOT NULL,
                        password_iv BLOB NOT NULL,
                        encrypted_sync_password BLOB NOT NULL,
                        sync_password_iv BLOB NOT NULL,
                        enabled INTEGER NOT NULL,
                        updated_at_epoch_seconds INTEGER NOT NULL
                    )
                    """.trimIndent(),
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS webdav_sync_state (
                        id INTEGER NOT NULL PRIMARY KEY,
                        last_success_at_epoch_seconds INTEGER,
                        last_error TEXT,
                        last_endpoint_url TEXT,
                        last_remote_etag TEXT,
                        device_id TEXT NOT NULL
                    )
                    """.trimIndent(),
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS sync_outbox (
                        id TEXT NOT NULL PRIMARY KEY,
                        operation TEXT NOT NULL,
                        status TEXT NOT NULL,
                        created_at_epoch_seconds INTEGER NOT NULL,
                        updated_at_epoch_seconds INTEGER NOT NULL,
                        attempts INTEGER NOT NULL,
                        last_error TEXT
                    )
                    """.trimIndent(),
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS deleted_otp_tombstones (
                        account_id TEXT NOT NULL PRIMARY KEY,
                        secret_hash TEXT NOT NULL,
                        deleted_at_epoch_seconds INTEGER NOT NULL
                    )
                    """.trimIndent(),
                )
            }
        }

        private val MIGRATION_5_6 = object : Migration(5, 6) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE webdav_sync_config ADD COLUMN allow_untrusted_https INTEGER NOT NULL DEFAULT 0")
            }
        }

        private val MIGRATION_6_7 = object : Migration(6, 7) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE vault_logins ADD COLUMN deleted_at_epoch_seconds INTEGER")
            }
        }

        private val MIGRATION_7_8 = object : Migration(7, 8) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    DELETE FROM vault_login_otp_links
                    WHERE rowid NOT IN (
                        SELECT MIN(rowid)
                        FROM vault_login_otp_links
                        GROUP BY login_id
                    )
                    """.trimIndent(),
                )
                db.execSQL(
                    """
                    DELETE FROM vault_login_otp_links
                    WHERE rowid NOT IN (
                        SELECT MIN(rowid)
                        FROM vault_login_otp_links
                        GROUP BY totp_account_id
                    )
                    """.trimIndent(),
                )
                db.execSQL("DROP INDEX IF EXISTS index_vault_login_otp_links_login_id")
                db.execSQL("DROP INDEX IF EXISTS index_vault_login_otp_links_totp_account_id")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_vault_login_otp_links_login_id ON vault_login_otp_links(login_id)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_vault_login_otp_links_totp_account_id ON vault_login_otp_links(totp_account_id)")
            }
        }

        private val MIGRATION_8_9 = object : Migration(8, 9) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE sync_outbox ADD COLUMN entity_type TEXT")
                db.execSQL("ALTER TABLE sync_outbox ADD COLUMN entity_id TEXT")
                db.execSQL("ALTER TABLE sync_outbox ADD COLUMN operation_label TEXT NOT NULL DEFAULT ''")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS deleted_vault_tombstones (
                        entity_type TEXT NOT NULL,
                        entity_id TEXT NOT NULL,
                        deleted_at_epoch_seconds INTEGER NOT NULL,
                        PRIMARY KEY(entity_type, entity_id)
                    )
                    """.trimIndent(),
                )
            }
        }

        private val MIGRATION_9_10 = object : Migration(9, 10) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE vault_groups ADD COLUMN deleted_at_epoch_seconds INTEGER")
            }
        }
    }
}
