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
        let key = try masterKeyData ?? KeychainMasterKeyStore().loadOrCreateKeyData()
        database = try OtpDatabase(url: url)
        cipher = try AccountSecretCipher(keyData: key)
    }

    public func importAtomically(
        accounts: [CoreOtpAccount],
        vault: VaultBackupSnapshot
    ) throws {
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
        try database.importAtomically(
            accounts: encryptedAccounts,
            groups: vault.groups,
            urls: vault.urls,
            logins: encryptedLogins
        )
    }

    public func replaceAtomically(with snapshot: SyncSnapshot) throws {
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
        try database.replaceAtomically(
            accounts: encryptedAccounts, snapshot: snapshot, logins: encryptedLogins
        )
    }
}
