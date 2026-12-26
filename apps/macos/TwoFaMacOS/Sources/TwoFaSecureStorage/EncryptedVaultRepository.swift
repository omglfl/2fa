import Foundation

public actor EncryptedVaultRepository {
    private let database: OtpDatabase
    private let cipher: AccountSecretCipher

    public init(databaseURL: URL? = nil, masterKeyData: Data? = nil) throws {
        let url = databaseURL ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("2FA", isDirectory: true)
            .appendingPathComponent("accounts.sqlite3")
        let database = try OtpDatabase(url: url)
        let key = try masterKeyData ?? KeychainMasterKeyStore().loadKey(for: database)
        self.database = database
        cipher = try AccountSecretCipher(keyData: key)
    }

    public func listGroups() throws -> [StoredVaultGroup] { try database.listVaultGroups(deleted: false) }
    public func listDeletedGroups() throws -> [StoredVaultGroup] { try database.listVaultGroups(deleted: true) }
    public func listURLs(groupID: String) throws -> [StoredVaultURL] { try database.listVaultURLs(groupID: groupID) }
    public func listLoginMetadata(groupID: String) throws -> [StoredVaultLoginMetadata] {
        try database.listVaultLoginMetadata(groupID: groupID)
    }
    public func listDeletedLoginMetadata(groupID: String) throws -> [StoredVaultLoginMetadata] {
        try database.listDeletedVaultLoginMetadata(groupID: groupID)
    }

    public func saveGroup(
        id: String = UUID().uuidString, name: String, sortIndex: Int,
        createdAt: String? = nil, firstURL: String? = nil
    ) throws -> String {
        let normalized = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty else { throw SecureStorageError.invalidStoredAccount }
        let now = timestamp()
        if let site = firstURL?.trimmingCharacters(in: .whitespacesAndNewlines), !site.isEmpty {
            // 新建分组与首个网址必须一起提交，避免保存失败后出现空分组。
            let group = VaultBackupGroup(id: id, name: normalized, sortIndex: sortIndex,
                                         createdAt: createdAt ?? now, updatedAt: now)
            let url = VaultBackupURL(id: UUID().uuidString, groupID: id, label: normalized, url: site, sortIndex: 0)
            try database.importAtomically(accounts: [], groups: [group], urls: [url], logins: [])
        } else {
            try database.upsertVaultGroup(id: id, name: normalized, sortIndex: sortIndex, createdAt: createdAt ?? now, updatedAt: now)
        }
        notifyDataChanged()
        return id
    }

    public func saveURL(id: String = UUID().uuidString, groupID: String, label: String, url: String, sortIndex: Int) throws {
        let normalizedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedURL.isEmpty else { throw SecureStorageError.invalidStoredAccount }
        try database.upsertVaultURL(StoredVaultURL(id: id, groupID: groupID, label: label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? normalizedURL : label.trimmingCharacters(in: .whitespacesAndNewlines), url: normalizedURL, sortIndex: sortIndex))
        notifyDataChanged()
    }

    public func saveLogin(_ login: StoredVaultLogin) throws {
        guard !login.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !login.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !login.password.isEmpty else { throw SecureStorageError.invalidStoredAccount }
        try database.upsertVaultLogin(login, encrypted: try cipher.encrypt(login.password))
        notifyDataChanged()
    }

    public func loadLogin(id: String) throws -> StoredVaultLogin? {
        guard let (metadata, encrypted) = try database.loadVaultLogin(id: id) else { return nil }
        return StoredVaultLogin(id: metadata.id, groupID: metadata.groupID, title: metadata.title,
            username: metadata.username, password: try cipher.decrypt(encrypted), notes: metadata.notes,
            sortIndex: metadata.sortIndex, linkedOtpAccountID: metadata.linkedOtpAccountID,
            createdAt: metadata.createdAt, updatedAt: metadata.updatedAt)
    }

    public func exportSnapshot() throws -> VaultBackupSnapshot {
        let groups = try database.listVaultGroups(deleted: false)
        var urls: [VaultBackupURL] = []
        var logins: [VaultBackupLogin] = []
        for group in groups {
            urls.append(contentsOf: try database.listVaultURLs(groupID: group.id).map {
                VaultBackupURL(id: $0.id, groupID: $0.groupID, label: $0.label, url: $0.url, sortIndex: $0.sortIndex)
            })
            for metadata in try database.listVaultLoginMetadata(groupID: group.id) {
                guard let login = try loadLogin(id: metadata.id) else { continue }
                logins.append(VaultBackupLogin(
                    id: login.id, groupID: login.groupID, title: login.title,
                    username: login.username, password: login.password, note: login.notes,
                    linkedOtpAccountIDs: login.linkedOtpAccountID.map { [$0] } ?? [],
                    sortIndex: login.sortIndex, createdAt: login.createdAt, updatedAt: login.updatedAt
                ))
            }
        }
        return VaultBackupSnapshot(
            groups: groups.map {
                VaultBackupGroup(id: $0.id, name: $0.name, sortIndex: $0.sortIndex,
                                 createdAt: $0.createdAt, updatedAt: $0.updatedAt)
            },
            urls: urls,
            logins: logins
        )
    }

    public func importSnapshot(_ snapshot: VaultBackupSnapshot) throws {
        try VaultBackupLogin.validateLinksForRestore(snapshot.logins)
        // 父级分组必须先写入，之后才能恢复 URL、登录项和 OTP 外键关联。
        for group in snapshot.groups {
            _ = try saveGroup(id: group.id, name: group.name, sortIndex: group.sortIndex, createdAt: group.createdAt)
        }
        for url in snapshot.urls {
            try saveURL(id: url.id, groupID: url.groupID, label: url.label, url: url.url, sortIndex: url.sortIndex)
        }
        for login in snapshot.logins {
            try saveLogin(StoredVaultLogin(
                id: login.id, groupID: login.groupID, title: login.title,
                username: login.username, password: login.password, notes: login.note,
                sortIndex: login.sortIndex, linkedOtpAccountID: login.linkedOtpAccountIDs.first,
                createdAt: login.createdAt, updatedAt: login.updatedAt
            ))
        }
    }

    public func moveGroupToTrash(id: String) throws { try database.moveVaultGroupToTrash(id: id, timestamp: timestamp()); notifyDataChanged() }
    public func restoreGroup(id: String) throws { try database.restoreVaultGroup(id: id, timestamp: timestamp()); notifyDataChanged() }
    public func permanentlyDeleteGroup(id: String) throws { try database.permanentlyDeleteVaultGroup(id: id); notifyDataChanged() }
    public func deleteURL(id: String) throws { try database.deleteVaultURL(id: id, timestamp: timestamp()); notifyDataChanged() }
    public func moveLoginToTrash(id: String) throws { try database.moveVaultLoginToTrash(id: id, timestamp: timestamp()); notifyDataChanged() }
    public func restoreLogin(id: String) throws { try database.restoreVaultLogin(id: id, timestamp: timestamp()); notifyDataChanged() }
    public func permanentlyDeleteLogin(id: String) throws { try database.permanentlyDeleteVaultLogin(id: id, timestamp: timestamp()); notifyDataChanged() }

    private func timestamp() -> String { ISO8601DateFormatter().string(from: Date()) }
    private func notifyDataChanged() {
        NotificationCenter.default.post(name: Notification.Name("com.liaofl.twofa.syncDataChanged"), object: nil)
    }
}
