import Foundation
import TwoFaCoreBridge

public actor AtomicRestoreRepository {
    private let database: OtpDatabase
    private let cipher: AccountSecretCipher

    public init(databaseURL: URL? = nil, masterKeyData: Data? = nil) throws {
        let url = databaseURL ?? FileManager.default.urls(
            for: .applicationSupportDirectory, in: .userDomainMask
        )[0]
            .appendingPathComponent("2FA", isDirectory: true)
            .appendingPathComponent("accounts.sqlite3")
        let database = try OtpDatabase(url: url)
        let key = try masterKeyData ?? KeychainMasterKeyStore().loadKey(for: database)
        self.database = database
        cipher = try AccountSecretCipher(keyData: key)
    }

    public func importAtomically(
        accounts: [CoreOtpAccount],
        vault: VaultBackupSnapshot
    ) throws {
        guard !accounts.isEmpty || !vault.groups.isEmpty || !vault.urls.isEmpty || !vault.logins.isEmpty else { return }
        try VaultBackupLogin.validateLinksForRestore(vault.logins)
        // 加密全部敏感字段成功后才开启 SQLite 事务，避免加密失败造成部分写入。
        let encryptedAccounts = try accounts.map { ($0, try cipher.encrypt($0.secretBase32)) }
        let encryptedLogins = try vault.logins.map { login in
            let stored = StoredVaultLogin(
                id: login.id, groupID: login.groupID, title: login.title,
                username: login.username, password: login.password, notes: login.note,
                sortIndex: login.sortIndex, linkedOtpAccountID: login.linkedOtpAccountIDs.first,
                createdAt: login.createdAt, updatedAt: login.updatedAt
            )
            return (stored, try cipher.encrypt(login.password))
        }
        try Task.checkCancellation()
        try database.importAtomically(
            accounts: encryptedAccounts,
            groups: vault.groups,
            urls: vault.urls,
            logins: encryptedLogins, backupImport: true
        )
        NotificationCenter.default.post(name: Notification.Name("com.liaofl.twofa.syncDataChanged"), object: nil)
    }

    public func replaceAtomically(with snapshot: SyncSnapshot) throws {
        try VaultBackupLogin.validateLinksForRestore(snapshot.vault.logins)
        let encryptedAccounts = try snapshot.accounts.map {
            ($0, try cipher.encrypt($0.secretBase32))
        }
        let encryptedLogins = try snapshot.vault.logins.map { login in
            let stored = StoredVaultLogin(
                id: login.id, groupID: login.groupID, title: login.title,
                username: login.username, password: login.password, notes: login.note,
                sortIndex: login.sortIndex, linkedOtpAccountID: login.linkedOtpAccountIDs.first,
                createdAt: login.createdAt, updatedAt: login.updatedAt
            )
            return (stored, try cipher.encrypt(login.password))
        }
        // 合并结果只包含活动账号。只为已被删除标记命中的本地记录设置回收站时间。
        let activeIDs = Set(snapshot.accounts.map(\.id))
        var deletions: [String: String] = [:]
        if !snapshot.deletedOtpTombstones.isEmpty {
            for item in try database.listMetadata(deleted: false) where !activeIDs.contains(item.id) {
                guard let (_, secret) = try database.loadAccount(id: item.id) else { continue }
                let hash = try EncryptedOtpAccountRepository.secretHash(cipher.decrypt(secret))
                let latest = snapshot.deletedOtpTombstones.filter {
                    $0.accountID == item.id || $0.secretHash == hash
                }.map(\.deletedAt).max()
                if let latest, latest >= item.updatedAt { deletions[item.id] = latest }
            }
        }
        try Task.checkCancellation()
        try database.applyMergedSnapshot(
            accounts: encryptedAccounts, snapshot: snapshot, logins: encryptedLogins, otpDeletions: deletions
        )
    }
}
