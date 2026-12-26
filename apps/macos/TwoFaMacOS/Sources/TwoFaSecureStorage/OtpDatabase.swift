import CSQLite3
import Foundation
import TwoFaCoreBridge

final class OtpDatabase {
    private var connection: OpaquePointer?

    init(url: URL) throws {
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)

        var database: OpaquePointer?
        let status = sqlite3_open_v2(
            url.path,
            &database,
            SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX,
            nil
        )
        guard status == SQLITE_OK, let database else {
            let message = database.map { String(cString: sqlite3_errmsg($0)) } ?? "open failed"
            if let database { sqlite3_close(database) }
            throw SecureStorageError.database(message)
        }
        connection = database

        do {
            try execute("PRAGMA journal_mode = WAL")
            try execute("PRAGMA foreign_keys = ON")
            try execute("PRAGMA busy_timeout = 5000")
            try migrateIfNeeded()
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            sqlite3_close(database)
            connection = nil
            throw error
        }
    }

    deinit {
        if let connection {
            sqlite3_close(connection)
        }
    }

    func containsEncryptedRecords() throws -> Bool {
        try withStatement("SELECT EXISTS(SELECT 1 FROM otp_accounts) OR EXISTS(SELECT 1 FROM vault_logins)") { statement in
            guard sqlite3_step(statement) == SQLITE_ROW else { throw SecureStorageError.invalidStoredAccount }
            return sqlite3_column_int(statement, 0) != 0
        }
    }

    func upsert(_ account: CoreOtpAccount, encryptedSecret: EncryptedAccountSecret) throws {
        let sql = """
        INSERT INTO otp_accounts (
            id, issuer, account_name, token_type, algorithm, digits, period_seconds, counter,
            secret_ciphertext, secret_nonce, secret_tag, favorite, sort_index, created_at,
            updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
        ON CONFLICT(id) DO UPDATE SET
            issuer = excluded.issuer,
            account_name = excluded.account_name,
            token_type = excluded.token_type,
            algorithm = excluded.algorithm,
            digits = excluded.digits,
            period_seconds = excluded.period_seconds,
            counter = excluded.counter,
            secret_ciphertext = excluded.secret_ciphertext,
            secret_nonce = excluded.secret_nonce,
            secret_tag = excluded.secret_tag,
            favorite = excluded.favorite,
            sort_index = excluded.sort_index,
            created_at = excluded.created_at,
            updated_at = excluded.updated_at,
            deleted_at = NULL
        """
        try withStatement(sql) { statement in
            try bindText(account.id, to: statement, at: 1)
            try bindText(account.issuer, to: statement, at: 2)
            try bindText(account.accountName, to: statement, at: 3)
            try bindText(account.tokenType.rawValue, to: statement, at: 4)
            try bindText(account.algorithm.rawValue, to: statement, at: 5)
            try bind(Int64(account.digits), to: statement, at: 6)
            try bind(unsigned: account.periodSeconds, to: statement, at: 7)
            try bind(unsigned: account.counter, to: statement, at: 8)
            try bindData(encryptedSecret.ciphertext, to: statement, at: 9)
            try bindData(encryptedSecret.nonce, to: statement, at: 10)
            try bindData(encryptedSecret.tag, to: statement, at: 11)
            try bind(account.favorite ? 1 : 0, to: statement, at: 12)
            try bind(Int64(account.sortIndex), to: statement, at: 13)
            try bindText(account.createdAt, to: statement, at: 14)
            try bindText(account.updatedAt, to: statement, at: 15)
            try requireDone(sqlite3_step(statement))
        }
    }

    func listMetadata(deleted: Bool) throws -> [StoredOtpAccountMetadata] {
        let sql = """
        SELECT id, issuer, account_name, token_type, algorithm, digits, period_seconds, counter,
               favorite, sort_index, created_at, updated_at
        FROM otp_accounts
        WHERE deleted_at IS \(deleted ? "NOT NULL" : "NULL")
        ORDER BY favorite DESC, sort_index ASC, issuer COLLATE NOCASE, account_name COLLATE NOCASE
        """
        return try withStatement(sql) { statement in
            var result: [StoredOtpAccountMetadata] = []
            while true {
                let status = sqlite3_step(statement)
                if status == SQLITE_DONE { return result }
                guard status == SQLITE_ROW else { throw databaseError() }
                result.append(try metadata(from: statement))
            }
        }
    }

    func loadAccount(id: String) throws -> (StoredOtpAccountMetadata, EncryptedAccountSecret)? {
        let sql = """
        SELECT id, issuer, account_name, token_type, algorithm, digits, period_seconds, counter,
               favorite, sort_index, created_at, updated_at,
               secret_ciphertext, secret_nonce, secret_tag
        FROM otp_accounts
        WHERE id = ? AND deleted_at IS NULL
        LIMIT 1
        """
        return try withStatement(sql) { statement in
            try bindText(id, to: statement, at: 1)
            let status = sqlite3_step(statement)
            if status == SQLITE_DONE { return nil }
            guard status == SQLITE_ROW else { throw databaseError() }
            return (
                try metadata(from: statement),
                EncryptedAccountSecret(
                    ciphertext: try data(from: statement, at: 12),
                    nonce: try data(from: statement, at: 13),
                    tag: try data(from: statement, at: 14)
                )
            )
        }
    }

    func moveToTrash(id: String, secretHash: String, timestamp: String) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try updateDeletionState(
                sql: "UPDATE otp_accounts SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
                id: id,
                timestamp: timestamp
            )
            try withStatement("""
            INSERT INTO deleted_otp_tombstones(account_id, secret_hash, deleted_at) VALUES (?, ?, ?)
            ON CONFLICT(account_id) DO UPDATE SET secret_hash = excluded.secret_hash,
                deleted_at = excluded.deleted_at
            """) { statement in
                try bindText(id, to: statement, at: 1)
                try bindText(secretHash, to: statement, at: 2)
                try bindText(timestamp, to: statement, at: 3)
                try requireDone(sqlite3_step(statement))
            }
            try enqueue(operation: "OTP_DELETE", entityType: "OTP", entityID: id, timestamp: timestamp)
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func restore(ids: Set<String>, timestamp: String) throws {
        // 回收站列表可能落后于同步结果。逐行核对删除状态，任一行变化则整批回滚。
        try execute("BEGIN IMMEDIATE")
        do {
            for id in ids {
                try updateDeletionState(
                    sql: "UPDATE otp_accounts SET deleted_at = NULL, updated_at = ? WHERE id = ? AND deleted_at IS NOT NULL",
                    id: id,
                    timestamp: timestamp
                )
                guard sqlite3_changes(connection) == 1 else { throw SecureStorageError.staleTrash }
                try withStatement("DELETE FROM deleted_otp_tombstones WHERE account_id = ?") { statement in
                    try bindText(id, to: statement, at: 1)
                    try requireDone(sqlite3_step(statement))
                }
                try enqueue(operation: "OTP_RESTORE", entityType: "OTP", entityID: id, timestamp: timestamp)
            }
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func permanentlyDelete(ids: Set<String>) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try withStatement("DELETE FROM otp_accounts WHERE id = ? AND deleted_at IS NOT NULL") { statement in
                for id in ids {
                    sqlite3_reset(statement)
                    try bindText(id, to: statement, at: 1)
                    try requireDone(sqlite3_step(statement))
                    guard sqlite3_changes(connection) == 1 else { throw SecureStorageError.staleTrash }
                }
            }
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func updateCounter(id: String, counter: UInt64, timestamp: String) throws {
        try withStatement(
            "UPDATE otp_accounts SET counter = ?, updated_at = ? "
                + "WHERE id = ? AND token_type = 'HOTP' AND deleted_at IS NULL"
        ) { statement in
            try bind(unsigned: counter, to: statement, at: 1)
            try bindText(timestamp, to: statement, at: 2)
            try bindText(id, to: statement, at: 3)
            try requireChangedRow(sqlite3_step(statement))
        }
    }

    func updateFavorite(id: String, favorite: Bool, timestamp: String) throws {
        try withStatement(
            "UPDATE otp_accounts SET favorite = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL"
        ) { statement in
            try bind(favorite ? 1 : 0, to: statement, at: 1)
            try bindText(timestamp, to: statement, at: 2)
            try bindText(id, to: statement, at: 3)
            try requireChangedRow(sqlite3_step(statement))
        }
    }

    func updateSortOrder(ids: [String], timestamp: String) throws {
        guard !ids.isEmpty else { return }
        guard Set(ids).count == ids.count else { throw SecureStorageError.invalidStoredAccount }
        try execute("BEGIN IMMEDIATE")
        do {
            for (index, id) in ids.enumerated() {
                try withStatement(
                    "UPDATE otp_accounts SET sort_index = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL"
                ) { statement in
                    try bind(Int64(index), to: statement, at: 1)
                    try bindText(timestamp, to: statement, at: 2)
                    try bindText(id, to: statement, at: 3)
                    try requireChangedRow(sqlite3_step(statement))
                }
            }
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func upsertVaultGroup(id: String, name: String, sortIndex: Int, createdAt: String, updatedAt: String) throws {
        try withStatement("""
        INSERT INTO vault_groups (id, name, sort_index, created_at, updated_at, deleted_at)
        VALUES (?, ?, ?, ?, ?, NULL)
        ON CONFLICT(id) DO UPDATE SET name = excluded.name, sort_index = excluded.sort_index,
            updated_at = excluded.updated_at, deleted_at = NULL
        """) { statement in
            try bindText(id, to: statement, at: 1)
            try bindText(name, to: statement, at: 2)
            try bind(Int64(sortIndex), to: statement, at: 3)
            try bindText(createdAt, to: statement, at: 4)
            try bindText(updatedAt, to: statement, at: 5)
            try requireDone(sqlite3_step(statement))
        }
    }

    func listVaultGroups(deleted: Bool) throws -> [StoredVaultGroup] {
        try withStatement("""
        SELECT g.id, g.name, g.sort_index, g.created_at, g.updated_at,
               -- 删除分组会影响组内所有密码，包括已单独移入回收站的登录项。
               (SELECT COUNT(*) FROM vault_logins l WHERE l.group_id = g.id),
               (SELECT COUNT(*) FROM vault_group_urls u WHERE u.group_id = g.id)
        FROM vault_groups g WHERE g.deleted_at IS \(deleted ? "NOT NULL" : "NULL")
        ORDER BY g.sort_index, g.name COLLATE NOCASE
        """) { statement in
            var result: [StoredVaultGroup] = []
            while sqlite3_step(statement) == SQLITE_ROW {
                result.append(StoredVaultGroup(
                    id: try text(from: statement, at: 0), name: try text(from: statement, at: 1),
                    sortIndex: Int(sqlite3_column_int64(statement, 2)),
                    createdAt: try text(from: statement, at: 3), updatedAt: try text(from: statement, at: 4),
                    loginCount: Int(sqlite3_column_int64(statement, 5)),
                    urlCount: Int(sqlite3_column_int64(statement, 6))
                ))
            }
            return result
        }
    }

    func upsertVaultURL(_ url: StoredVaultURL) throws {
        try withStatement("""
        INSERT INTO vault_group_urls (id, group_id, label, url, sort_index) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET group_id = excluded.group_id, label = excluded.label,
            url = excluded.url, sort_index = excluded.sort_index
        """) { statement in
            try bindText(url.id, to: statement, at: 1); try bindText(url.groupID, to: statement, at: 2)
            try bindText(url.label, to: statement, at: 3); try bindText(url.url, to: statement, at: 4)
            try bind(Int64(url.sortIndex), to: statement, at: 5); try requireDone(sqlite3_step(statement))
        }
    }

    func listVaultURLs(groupID: String) throws -> [StoredVaultURL] {
        try withStatement("""
        SELECT u.id, u.group_id, u.label, u.url, u.sort_index FROM vault_group_urls u
        INNER JOIN vault_groups g ON g.id = u.group_id AND g.deleted_at IS NULL
        WHERE u.group_id = ? ORDER BY u.sort_index, u.label
        """) { statement in
            try bindText(groupID, to: statement, at: 1)
            var result: [StoredVaultURL] = []
            while sqlite3_step(statement) == SQLITE_ROW {
                result.append(StoredVaultURL(id: try text(from: statement, at: 0), groupID: try text(from: statement, at: 1), label: try text(from: statement, at: 2), url: try text(from: statement, at: 3), sortIndex: Int(sqlite3_column_int64(statement, 4))))
            }
            return result
        }
    }

    func upsertVaultLogin(_ login: StoredVaultLogin, encrypted: EncryptedAccountSecret) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try upsertVaultLoginRows([(login, encrypted)])
            try execute("COMMIT")
        } catch { try? execute("ROLLBACK"); throw error }
    }

    func importAtomically(
        accounts: [(CoreOtpAccount, EncryptedAccountSecret)],
        groups: [VaultBackupGroup],
        urls: [VaultBackupURL],
        logins: [(StoredVaultLogin, EncryptedAccountSecret)],
        backupImport: Bool = false
    ) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            for (account, encrypted) in accounts {
                try upsert(account, encryptedSecret: encrypted)
            }
            for group in groups {
                try upsertVaultGroup(
                    id: group.id, name: group.name, sortIndex: group.sortIndex,
                    createdAt: group.createdAt, updatedAt: group.updatedAt
                )
            }
            for url in urls {
                try upsertVaultURL(StoredVaultURL(
                    id: url.id, groupID: url.groupID, label: url.label,
                    url: url.url, sortIndex: url.sortIndex
                ))
            }
            try upsertVaultLoginRows(logins)
            if backupImport {
                try enqueue(operation: "BACKUP_IMPORT", entityType: "BACKUP", entityID: UUID().uuidString,
                            timestamp: ISO8601DateFormatter().string(from: Date()))
            }
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func applyMergedSnapshot(
        accounts: [(CoreOtpAccount, EncryptedAccountSecret)],
        snapshot: SyncSnapshot,
        logins: [(StoredVaultLogin, EncryptedAccountSecret)],
        otpDeletions: [String: String]
    ) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            // 合并不清表，否则级联删除会永久清空回收站及其网址、登录项和关联。
            for (id, deletedAt) in otpDeletions {
                try updateDeletionState(
                    sql: "UPDATE otp_accounts SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
                    id: id, timestamp: deletedAt
                )
            }
            for (account, encrypted) in accounts {
                try upsert(account, encryptedSecret: encrypted)
            }
            for group in snapshot.vault.groups {
                try upsertVaultGroup(
                    id: group.id, name: group.name, sortIndex: group.sortIndex,
                    createdAt: group.createdAt, updatedAt: group.updatedAt
                )
            }
            for url in snapshot.vault.urls {
                try upsertVaultURL(StoredVaultURL(
                    id: url.id, groupID: url.groupID, label: url.label,
                    url: url.url, sortIndex: url.sortIndex
                ))
            }
            try upsertVaultLoginRows(logins)
            for tombstone in snapshot.deletedOtpTombstones {
                try withStatement("""
                INSERT INTO deleted_otp_tombstones(account_id, secret_hash, deleted_at)
                VALUES (?, ?, ?)
                ON CONFLICT(account_id) DO UPDATE SET secret_hash = excluded.secret_hash,
                    deleted_at = excluded.deleted_at WHERE excluded.deleted_at > deleted_otp_tombstones.deleted_at
                """) { statement in
                    try bindText(tombstone.accountID, to: statement, at: 1)
                    try bindText(tombstone.secretHash, to: statement, at: 2)
                    try bindText(tombstone.deletedAt, to: statement, at: 3)
                    try requireDone(sqlite3_step(statement))
                }
            }
            for tombstone in snapshot.vault.deletedVaultTombstones {
                switch tombstone.entityType {
                case "GROUP", "LOGIN":
                    // 普通分组删除只隐藏父行；恢复时子项及其原删除状态仍可用。
                    let table = tombstone.entityType == "GROUP" ? "vault_groups" : "vault_logins"
                    try updateDeletionState(
                        sql: "UPDATE \(table) SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
                        id: tombstone.entityID, timestamp: tombstone.deletedAt
                    )
                case "URL":
                    try withStatement("DELETE FROM vault_group_urls WHERE id = ?") { statement in
                        try bindText(tombstone.entityID, to: statement, at: 1)
                        try requireDone(sqlite3_step(statement))
                    }
                default:
                    throw SecureStorageError.invalidStoredAccount
                }
                try upsertVaultTombstone(
                    entityType: tombstone.entityType,
                    entityID: tombstone.entityID,
                    timestamp: tombstone.deletedAt
                )
            }
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    private func upsertVaultLoginRows(_ logins: [(StoredVaultLogin, EncryptedAccountSecret)]) throws {
        guard !logins.isEmpty else { return }
        // 在外层事务内只解绑本批次明确更新的登录项，允许合并时交换关联，保留其他分组及回收站的关联。
        try withStatement("DELETE FROM vault_login_otp_links WHERE login_id = ?") { statement in
            for (login, _) in logins {
                sqlite3_reset(statement)
                try bindText(login.id, to: statement, at: 1)
                try requireDone(sqlite3_step(statement))
            }
        }
        for (login, encrypted) in logins {
            try withStatement("""
                INSERT INTO vault_logins (id, group_id, title, username, password_ciphertext, password_nonce,
                    password_tag, notes, sort_index, created_at, updated_at, deleted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                ON CONFLICT(id) DO UPDATE SET group_id = excluded.group_id, title = excluded.title, username = excluded.username,
                    password_ciphertext = excluded.password_ciphertext, password_nonce = excluded.password_nonce,
                    password_tag = excluded.password_tag, notes = excluded.notes, sort_index = excluded.sort_index,
                    updated_at = excluded.updated_at, deleted_at = NULL
            """) { statement in
                try bindText(login.id, to: statement, at: 1); try bindText(login.groupID, to: statement, at: 2)
                try bindText(login.title, to: statement, at: 3); try bindText(login.username, to: statement, at: 4)
                try bindData(encrypted.ciphertext, to: statement, at: 5); try bindData(encrypted.nonce, to: statement, at: 6)
                try bindData(encrypted.tag, to: statement, at: 7); try bindText(login.notes, to: statement, at: 8)
                try bind(Int64(login.sortIndex), to: statement, at: 9); try bindText(login.createdAt, to: statement, at: 10)
                try bindText(login.updatedAt, to: statement, at: 11); try requireDone(sqlite3_step(statement))
            }
            if let otpID = login.linkedOtpAccountID {
                try withStatement("""
                INSERT INTO vault_login_otp_links (login_id, otp_account_id) VALUES (?, ?)
                ON CONFLICT(otp_account_id) DO NOTHING
                """) { statement in
                    try bindText(login.id, to: statement, at: 1)
                    try bindText(otpID, to: statement, at: 2)
                    try requireDone(sqlite3_step(statement))
                    guard sqlite3_changes(connection) == 1 else { throw SecureStorageError.otpAlreadyLinked }
                }
            }
        }
    }

    func listVaultLoginMetadata(groupID: String) throws -> [StoredVaultLoginMetadata] {
        try withStatement("""
        SELECT l.id, l.group_id, l.title, l.username, l.notes, l.sort_index, link.otp_account_id,
               l.created_at, l.updated_at FROM vault_logins l
        LEFT JOIN vault_login_otp_links link ON link.login_id = l.id
        INNER JOIN vault_groups g ON g.id = l.group_id AND g.deleted_at IS NULL
        WHERE l.group_id = ? AND l.deleted_at IS NULL ORDER BY l.sort_index, l.title COLLATE NOCASE
        """) { statement in
            try bindText(groupID, to: statement, at: 1)
            var result: [StoredVaultLoginMetadata] = []
            while sqlite3_step(statement) == SQLITE_ROW {
                result.append(StoredVaultLoginMetadata(
                    id: try text(from: statement, at: 0), groupID: try text(from: statement, at: 1),
                    title: try text(from: statement, at: 2), username: try text(from: statement, at: 3),
                    notes: try text(from: statement, at: 4), sortIndex: Int(sqlite3_column_int64(statement, 5)),
                    linkedOtpAccountID: sqlite3_column_type(statement, 6) == SQLITE_NULL ? nil : try text(from: statement, at: 6),
                    createdAt: try text(from: statement, at: 7), updatedAt: try text(from: statement, at: 8)
                ))
            }
            return result
        }
    }

    func listDeletedVaultLoginMetadata(groupID: String) throws -> [StoredVaultLoginMetadata] {
        try withStatement("""
        SELECT l.id, l.group_id, l.title, l.username, l.notes, l.sort_index, link.otp_account_id,
               l.created_at, l.updated_at FROM vault_logins l
        LEFT JOIN vault_login_otp_links link ON link.login_id = l.id
        INNER JOIN vault_groups g ON g.id = l.group_id AND g.deleted_at IS NULL
        WHERE l.group_id = ? AND l.deleted_at IS NOT NULL ORDER BY l.updated_at DESC
        """) { statement in
            try bindText(groupID, to: statement, at: 1)
            var result: [StoredVaultLoginMetadata] = []
            while sqlite3_step(statement) == SQLITE_ROW {
                result.append(StoredVaultLoginMetadata(
                    id: try text(from: statement, at: 0), groupID: try text(from: statement, at: 1),
                    title: try text(from: statement, at: 2), username: try text(from: statement, at: 3),
                    notes: try text(from: statement, at: 4), sortIndex: Int(sqlite3_column_int64(statement, 5)),
                    linkedOtpAccountID: sqlite3_column_type(statement, 6) == SQLITE_NULL ? nil : try text(from: statement, at: 6),
                    createdAt: try text(from: statement, at: 7), updatedAt: try text(from: statement, at: 8)
                ))
            }
            return result
        }
    }

    func loadVaultLogin(id: String) throws -> (StoredVaultLoginMetadata, EncryptedAccountSecret)? {
        try withStatement("""
        SELECT l.id, l.group_id, l.title, l.username, l.notes, l.sort_index, link.otp_account_id,
               l.created_at, l.updated_at, l.password_ciphertext, l.password_nonce, l.password_tag
        FROM vault_logins l LEFT JOIN vault_login_otp_links link ON link.login_id = l.id
        INNER JOIN vault_groups g ON g.id = l.group_id AND g.deleted_at IS NULL
        WHERE l.id = ? AND l.deleted_at IS NULL LIMIT 1
        """) { statement in
            try bindText(id, to: statement, at: 1); guard sqlite3_step(statement) == SQLITE_ROW else { return nil }
            let metadata = StoredVaultLoginMetadata(id: try text(from: statement, at: 0), groupID: try text(from: statement, at: 1), title: try text(from: statement, at: 2), username: try text(from: statement, at: 3), notes: try text(from: statement, at: 4), sortIndex: Int(sqlite3_column_int64(statement, 5)), linkedOtpAccountID: sqlite3_column_type(statement, 6) == SQLITE_NULL ? nil : try text(from: statement, at: 6), createdAt: try text(from: statement, at: 7), updatedAt: try text(from: statement, at: 8))
            return (metadata, EncryptedAccountSecret(ciphertext: try data(from: statement, at: 9), nonce: try data(from: statement, at: 10), tag: try data(from: statement, at: 11)))
        }
    }

    func moveVaultGroupToTrash(id: String, timestamp: String) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try updateDeletionState(sql: "UPDATE vault_groups SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL", id: id, timestamp: timestamp)
            try upsertVaultTombstone(entityType: "GROUP", entityID: id, timestamp: timestamp)
            try enqueue(operation: "VAULT_GROUP_DELETE", entityType: "GROUP", entityID: id, timestamp: timestamp)
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func restoreVaultGroup(id: String, timestamp: String) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try updateDeletionState(sql: "UPDATE vault_groups SET deleted_at = NULL, updated_at = ? WHERE id = ? AND deleted_at IS NOT NULL", id: id, timestamp: timestamp)
            try withStatement("DELETE FROM deleted_vault_tombstones WHERE entity_type = 'GROUP' AND entity_id = ?") { statement in
                try bindText(id, to: statement, at: 1)
                try requireDone(sqlite3_step(statement))
            }
            try enqueue(operation: "VAULT_GROUP_RESTORE", entityType: "GROUP", entityID: id, timestamp: timestamp)
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func permanentlyDeleteVaultGroup(id: String) throws {
        let timestamp = ISO8601DateFormatter().string(from: Date())
        try execute("BEGIN IMMEDIATE")
        do {
            let urlIDs = try childIDs(table: "vault_group_urls", groupID: id)
            let loginIDs = try childIDs(table: "vault_logins", groupID: id)
            try upsertVaultTombstone(entityType: "GROUP", entityID: id, timestamp: timestamp)
            for childID in urlIDs {
                try upsertVaultTombstone(entityType: "URL", entityID: childID, timestamp: timestamp)
            }
            for childID in loginIDs {
                try upsertVaultTombstone(entityType: "LOGIN", entityID: childID, timestamp: timestamp)
            }
            try withStatement("DELETE FROM vault_groups WHERE id = ? AND deleted_at IS NOT NULL") { statement in
                try bindText(id, to: statement, at: 1)
                try requireChangedRow(sqlite3_step(statement))
            }
            try enqueue(operation: "VAULT_GROUP_PERMANENT_DELETE", entityType: "GROUP", entityID: id, timestamp: timestamp)
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func deleteVaultURL(id: String, timestamp: String) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try upsertVaultTombstone(entityType: "URL", entityID: id, timestamp: timestamp)
            try withStatement("DELETE FROM vault_group_urls WHERE id = ?") { statement in
                try bindText(id, to: statement, at: 1)
                try requireChangedRow(sqlite3_step(statement))
            }
            try enqueue(operation: "VAULT_URL_DELETE", entityType: "URL", entityID: id, timestamp: timestamp)
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func moveVaultLoginToTrash(id: String, timestamp: String) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try updateDeletionState(sql: "UPDATE vault_logins SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL", id: id, timestamp: timestamp)
            try upsertVaultTombstone(entityType: "LOGIN", entityID: id, timestamp: timestamp)
            try enqueue(operation: "VAULT_LOGIN_DELETE", entityType: "LOGIN", entityID: id, timestamp: timestamp)
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func restoreVaultLogin(id: String, timestamp: String) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try updateDeletionState(sql: "UPDATE vault_logins SET deleted_at = NULL, updated_at = ? WHERE id = ? AND deleted_at IS NOT NULL", id: id, timestamp: timestamp)
            try withStatement("DELETE FROM deleted_vault_tombstones WHERE entity_type = 'LOGIN' AND entity_id = ?") { statement in
                try bindText(id, to: statement, at: 1)
                try requireDone(sqlite3_step(statement))
            }
            try enqueue(operation: "VAULT_LOGIN_RESTORE", entityType: "LOGIN", entityID: id, timestamp: timestamp)
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func permanentlyDeleteVaultLogin(id: String, timestamp: String) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try upsertVaultTombstone(entityType: "LOGIN", entityID: id, timestamp: timestamp)
            try withStatement("DELETE FROM vault_logins WHERE id = ? AND deleted_at IS NOT NULL") { statement in
                try bindText(id, to: statement, at: 1)
                try requireChangedRow(sqlite3_step(statement))
            }
            try enqueue(operation: "VAULT_LOGIN_PERMANENT_DELETE", entityType: "LOGIN", entityID: id, timestamp: timestamp)
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func listDeletedOtpTombstones() throws -> [DeletedOtpTombstone] {
        try withStatement("SELECT account_id, secret_hash, deleted_at FROM deleted_otp_tombstones ORDER BY deleted_at") { statement in
            var result: [DeletedOtpTombstone] = []
            while sqlite3_step(statement) == SQLITE_ROW {
                result.append(DeletedOtpTombstone(
                    accountID: try text(from: statement, at: 0),
                    secretHash: try text(from: statement, at: 1),
                    deletedAt: try text(from: statement, at: 2)
                ))
            }
            return result
        }
    }

    func listDeletedVaultTombstones() throws -> [DeletedVaultTombstone] {
        try withStatement("SELECT entity_type, entity_id, deleted_at FROM deleted_vault_tombstones ORDER BY deleted_at") { statement in
            var result: [DeletedVaultTombstone] = []
            while sqlite3_step(statement) == SQLITE_ROW {
                result.append(DeletedVaultTombstone(
                    entityType: try text(from: statement, at: 0),
                    entityID: try text(from: statement, at: 1),
                    deletedAt: try text(from: statement, at: 2)
                ))
            }
            return result
        }
    }

    func listSyncOutbox() throws -> [SyncOutboxEntry] {
        try withStatement("""
        SELECT id, operation, entity_type, entity_id, created_at, updated_at,
               attempt_count, last_error, status
        FROM sync_outbox ORDER BY created_at
        """) { statement in
            var result: [SyncOutboxEntry] = []
            while sqlite3_step(statement) == SQLITE_ROW {
                result.append(SyncOutboxEntry(
                    id: try text(from: statement, at: 0),
                    operation: try text(from: statement, at: 1),
                    entityType: try text(from: statement, at: 2),
                    entityID: try text(from: statement, at: 3),
                    createdAt: try text(from: statement, at: 4),
                    updatedAt: try text(from: statement, at: 5),
                    attemptCount: Int(sqlite3_column_int64(statement, 6)),
                    lastError: sqlite3_column_type(statement, 7) == SQLITE_NULL
                        ? nil : try text(from: statement, at: 7),
                    status: try text(from: statement, at: 8)
                ))
            }
            return result
        }
    }

    func clearSyncOutbox(uploadedIDs: [String]) throws {
        guard !uploadedIDs.isEmpty else { return }
        // 仅确认生成快照前已入队的任务，保留上传期间新增的变更。
        try execute("BEGIN IMMEDIATE")
        do {
            try withStatement("DELETE FROM sync_outbox WHERE id = ? AND status = 'PENDING'") { statement in
                for id in uploadedIDs {
                    sqlite3_reset(statement)
                    try bindText(id, to: statement, at: 1)
                    try requireDone(sqlite3_step(statement))
                }
            }
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func clearExpiredSyncOutbox() throws {
        try execute("DELETE FROM sync_outbox WHERE status = 'EXPIRED'")
    }

    func pruneTombstones(before cutoff: String) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try withStatement("DELETE FROM deleted_otp_tombstones WHERE deleted_at < ?") { statement in
                try bindText(cutoff, to: statement, at: 1)
                try requireDone(sqlite3_step(statement))
            }
            try withStatement("DELETE FROM deleted_vault_tombstones WHERE deleted_at < ?") { statement in
                try bindText(cutoff, to: statement, at: 1)
                try requireDone(sqlite3_step(statement))
            }
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    func recordSyncFailure(attemptedIDs: [String], message: String, timestamp: String, cutoff: String) throws {
        guard !attemptedIDs.isEmpty else { return }
        // 与上传成功时使用相同的任务范围，上传期间产生的修改仍是零次尝试。
        try execute("BEGIN IMMEDIATE")
        do {
            try withStatement("""
            UPDATE sync_outbox SET attempt_count = attempt_count + 1, last_error = ?,
                updated_at = ?, status = CASE WHEN created_at < ? THEN 'EXPIRED' ELSE 'PENDING' END
            WHERE status = 'PENDING' AND id = ?
            """) { statement in
                try bindText(message, to: statement, at: 1)
                try bindText(timestamp, to: statement, at: 2)
                try bindText(cutoff, to: statement, at: 3)
                for id in attemptedIDs {
                    sqlite3_reset(statement)
                    try bindText(id, to: statement, at: 4)
                    try requireDone(sqlite3_step(statement))
                }
            }
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }

    private func updateDeletionState(sql: String, id: String, timestamp: String) throws {
        try withStatement(sql) { statement in
            if sql.contains("deleted_at = NULL") {
                try bindText(timestamp, to: statement, at: 1)
                try bindText(id, to: statement, at: 2)
            } else {
                try bindText(timestamp, to: statement, at: 1)
                try bindText(timestamp, to: statement, at: 2)
                try bindText(id, to: statement, at: 3)
            }
            try requireDone(sqlite3_step(statement))
        }
    }

    private func enqueue(operation: String, entityType: String, entityID: String, timestamp: String) throws {
        try withStatement("""
        INSERT INTO sync_outbox(id, operation, entity_type, entity_id, created_at, updated_at,
            attempt_count, last_error, status)
        VALUES (?, ?, ?, ?, ?, ?, 0, NULL, 'PENDING')
        """) { statement in
            try bindText(UUID().uuidString, to: statement, at: 1)
            try bindText(operation, to: statement, at: 2)
            try bindText(entityType, to: statement, at: 3)
            try bindText(entityID, to: statement, at: 4)
            try bindText(timestamp, to: statement, at: 5)
            try bindText(timestamp, to: statement, at: 6)
            try requireDone(sqlite3_step(statement))
        }
    }

    private func upsertVaultTombstone(entityType: String, entityID: String, timestamp: String) throws {
        try withStatement("""
        INSERT INTO deleted_vault_tombstones(entity_type, entity_id, deleted_at) VALUES (?, ?, ?)
        ON CONFLICT(entity_type, entity_id) DO UPDATE SET deleted_at = excluded.deleted_at
        """) { statement in
            try bindText(entityType, to: statement, at: 1)
            try bindText(entityID, to: statement, at: 2)
            try bindText(timestamp, to: statement, at: 3)
            try requireDone(sqlite3_step(statement))
        }
    }

    private func childIDs(table: String, groupID: String) throws -> [String] {
        guard table == "vault_group_urls" || table == "vault_logins" else {
            throw SecureStorageError.invalidStoredAccount
        }
        return try withStatement("SELECT id FROM \(table) WHERE group_id = ?") { statement in
            try bindText(groupID, to: statement, at: 1)
            var result: [String] = []
            while sqlite3_step(statement) == SQLITE_ROW {
                result.append(try text(from: statement, at: 0))
            }
            return result
        }
    }

    private func migrateIfNeeded() throws {
        let version: Int = try withStatement("PRAGMA user_version") { statement in
            guard sqlite3_step(statement) == SQLITE_ROW else { throw databaseError() }
            return Int(sqlite3_column_int(statement, 0))
        }
        guard version <= 3 else { throw SecureStorageError.unsupportedSchemaVersion(version) }
        if version == 0 {
            try execute("BEGIN IMMEDIATE")
            do {
            try execute("""
            CREATE TABLE otp_accounts (
                id TEXT PRIMARY KEY NOT NULL,
                issuer TEXT NOT NULL,
                account_name TEXT NOT NULL,
                token_type TEXT NOT NULL CHECK(token_type IN ('TOTP', 'HOTP', 'STEAM')),
                algorithm TEXT NOT NULL CHECK(algorithm IN ('SHA1', 'SHA256', 'SHA512')),
                digits INTEGER NOT NULL CHECK(
                    (token_type = 'STEAM' AND digits = 5)
                    OR (token_type != 'STEAM' AND digits BETWEEN 6 AND 8)
                ),
                period_seconds INTEGER NOT NULL CHECK(period_seconds >= 10),
                counter INTEGER NOT NULL CHECK(counter >= 0),
                secret_ciphertext BLOB NOT NULL,
                secret_nonce BLOB NOT NULL,
                secret_tag BLOB NOT NULL,
                favorite INTEGER NOT NULL DEFAULT 0,
                sort_index INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT
            )
            """)
            try execute("CREATE INDEX otp_accounts_active_order ON otp_accounts(deleted_at, favorite DESC, sort_index)")
                try execute("PRAGMA user_version = 1")
                try execute("COMMIT")
            } catch {
                try? execute("ROLLBACK")
                throw error
            }
        }
        if version < 2 {
            try execute("BEGIN IMMEDIATE")
            do {
                try execute("""
                CREATE TABLE vault_groups (
                    id TEXT PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    sort_index INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    deleted_at TEXT
                )
                """)
                try execute("""
                CREATE TABLE vault_group_urls (
                    id TEXT PRIMARY KEY NOT NULL,
                    group_id TEXT NOT NULL REFERENCES vault_groups(id) ON DELETE CASCADE,
                    label TEXT NOT NULL,
                    url TEXT NOT NULL,
                    sort_index INTEGER NOT NULL
                )
                """)
                try execute("""
                CREATE TABLE vault_logins (
                    id TEXT PRIMARY KEY NOT NULL,
                    group_id TEXT NOT NULL REFERENCES vault_groups(id) ON DELETE CASCADE,
                    title TEXT NOT NULL,
                    username TEXT NOT NULL,
                    password_ciphertext BLOB NOT NULL,
                    password_nonce BLOB NOT NULL,
                    password_tag BLOB NOT NULL,
                    notes TEXT NOT NULL,
                    sort_index INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    deleted_at TEXT
                )
                """)
                try execute("""
                CREATE TABLE vault_login_otp_links (
                    login_id TEXT PRIMARY KEY NOT NULL REFERENCES vault_logins(id) ON DELETE CASCADE,
                    otp_account_id TEXT UNIQUE NOT NULL REFERENCES otp_accounts(id) ON DELETE CASCADE
                )
                """)
                try execute("CREATE INDEX vault_groups_order ON vault_groups(deleted_at, sort_index)")
                try execute("CREATE INDEX vault_logins_group ON vault_logins(group_id, deleted_at, sort_index)")
                try execute("PRAGMA user_version = 2")
                try execute("COMMIT")
            } catch {
                try? execute("ROLLBACK")
                throw error
            }
        }
        if version < 3 {
            try execute("BEGIN IMMEDIATE")
            do {
                try execute("""
                CREATE TABLE deleted_otp_tombstones (
                    account_id TEXT PRIMARY KEY NOT NULL,
                    secret_hash TEXT NOT NULL,
                    deleted_at TEXT NOT NULL
                )
                """)
                try execute("""
                CREATE TABLE deleted_vault_tombstones (
                    entity_type TEXT NOT NULL CHECK(entity_type IN ('GROUP', 'URL', 'LOGIN')),
                    entity_id TEXT NOT NULL,
                    deleted_at TEXT NOT NULL,
                    PRIMARY KEY(entity_type, entity_id)
                )
                """)
                try execute("""
                CREATE TABLE sync_outbox (
                    id TEXT PRIMARY KEY NOT NULL,
                    operation TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    status TEXT NOT NULL CHECK(status IN ('PENDING', 'EXPIRED'))
                )
                """)
                try execute("CREATE INDEX sync_outbox_status_created ON sync_outbox(status, created_at)")
                try execute("PRAGMA user_version = 3")
                try execute("COMMIT")
            } catch {
                try? execute("ROLLBACK")
                throw error
            }
        }
    }

    private func metadata(from statement: OpaquePointer) throws -> StoredOtpAccountMetadata {
        guard let tokenType = CoreOtpType(rawValue: try text(from: statement, at: 3)),
              let algorithm = CoreOtpAlgorithm(rawValue: try text(from: statement, at: 4)) else {
            throw SecureStorageError.invalidStoredAccount
        }
        let periodSeconds = sqlite3_column_int64(statement, 6)
        let counter = sqlite3_column_int64(statement, 7)
        guard periodSeconds >= 0, counter >= 0 else { throw SecureStorageError.invalidStoredAccount }
        return StoredOtpAccountMetadata(
            id: try text(from: statement, at: 0),
            issuer: try text(from: statement, at: 1),
            accountName: try text(from: statement, at: 2),
            tokenType: tokenType,
            algorithm: algorithm,
            digits: Int(sqlite3_column_int(statement, 5)),
            periodSeconds: UInt64(periodSeconds),
            counter: UInt64(counter),
            favorite: sqlite3_column_int(statement, 8) != 0,
            sortIndex: Int(sqlite3_column_int64(statement, 9)),
            createdAt: try text(from: statement, at: 10),
            updatedAt: try text(from: statement, at: 11)
        )
    }

    private func execute(_ sql: String) throws {
        guard let connection else { throw SecureStorageError.database("connection closed") }
        let status = sqlite3_exec(connection, sql, nil, nil, nil)
        guard status == SQLITE_OK else { throw databaseError() }
    }

    private func withStatement<Value>(
        _ sql: String,
        operation: (OpaquePointer) throws -> Value
    ) throws -> Value {
        guard let connection else { throw SecureStorageError.database("connection closed") }
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(connection, sql, -1, &statement, nil) == SQLITE_OK,
              let statement else {
            throw databaseError()
        }
        defer { sqlite3_finalize(statement) }
        return try operation(statement)
    }

    private func bindText(_ value: String, to statement: OpaquePointer, at index: Int32) throws {
        let status = value.withCString { twofa_sqlite_bind_text(statement, index, $0) }
        guard status == SQLITE_OK else { throw databaseError() }
    }

    private func bindData(_ value: Data, to statement: OpaquePointer, at index: Int32) throws {
        let status = value.withUnsafeBytes {
            twofa_sqlite_bind_blob(statement, index, $0.baseAddress, Int32($0.count))
        }
        guard status == SQLITE_OK else { throw databaseError() }
    }

    private func bind(_ value: Int64, to statement: OpaquePointer, at index: Int32) throws {
        guard sqlite3_bind_int64(statement, index, value) == SQLITE_OK else { throw databaseError() }
    }

    private func bind(unsigned value: UInt64, to statement: OpaquePointer, at index: Int32) throws {
        guard value <= UInt64(Int64.max) else { throw SecureStorageError.invalidStoredAccount }
        try bind(Int64(value), to: statement, at: index)
    }

    private func requireChangedRow(_ status: Int32) throws {
        try requireDone(status)
        guard let connection, sqlite3_changes(connection) == 1 else {
            throw SecureStorageError.invalidStoredAccount
        }
    }

    private func text(from statement: OpaquePointer, at index: Int32) throws -> String {
        guard let value = sqlite3_column_text(statement, index) else {
            throw SecureStorageError.invalidStoredAccount
        }
        return String(cString: UnsafeRawPointer(value).assumingMemoryBound(to: CChar.self))
    }

    private func data(from statement: OpaquePointer, at index: Int32) throws -> Data {
        let count = Int(sqlite3_column_bytes(statement, index))
        guard count > 0, let value = sqlite3_column_blob(statement, index) else {
            throw SecureStorageError.invalidStoredAccount
        }
        return Data(bytes: value, count: count)
    }

    private func requireDone(_ status: Int32) throws {
        guard status == SQLITE_DONE else { throw databaseError() }
    }

    private func databaseError() -> SecureStorageError {
        guard let connection else { return .database("connection closed") }
        return .database(String(cString: sqlite3_errmsg(connection)))
    }
}
