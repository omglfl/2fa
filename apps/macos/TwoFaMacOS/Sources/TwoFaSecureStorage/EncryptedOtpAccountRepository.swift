import CryptoKit
import Foundation
import TwoFaCoreBridge

public actor EncryptedOtpAccountRepository {
    private let database: OtpDatabase
    private let cipher: AccountSecretCipher

    public init(databaseURL: URL? = nil) throws {
        let resolvedDatabaseURL: URL
        if let databaseURL {
            resolvedDatabaseURL = databaseURL
        } else {
            resolvedDatabaseURL = Self.defaultDatabaseURL()
        }
        let keyData = try KeychainMasterKeyStore().loadOrCreateKeyData()
        let resolvedCipher = try AccountSecretCipher(keyData: keyData)
        let resolvedDatabase = try OtpDatabase(url: resolvedDatabaseURL)
        cipher = resolvedCipher
        database = resolvedDatabase
    }

    public init(databaseURL: URL, masterKeyData: Data) throws {
        cipher = try AccountSecretCipher(keyData: masterKeyData)
        database = try OtpDatabase(url: databaseURL)
    }

    public func save(_ account: CoreOtpAccount) throws {
        let encryptedSecret = try cipher.encrypt(account.secretBase32)
        try database.upsert(account, encryptedSecret: encryptedSecret)
        notifyDataChanged()
    }

    public func listMetadata() throws -> [StoredOtpAccountMetadata] {
        try database.listMetadata(deleted: false)
    }

    public func listDeletedMetadata() throws -> [StoredOtpAccountMetadata] {
        try database.listMetadata(deleted: true)
    }

    public func loadAccount(id: String) throws -> CoreOtpAccount? {
        guard let (metadata, encryptedSecret) = try database.loadAccount(id: id) else { return nil }
        let secret = try cipher.decrypt(encryptedSecret)
        return CoreOtpAccount(
            id: metadata.id,
            issuer: metadata.issuer,
            accountName: metadata.accountName,
            secretBase32: secret,
            tokenType: metadata.tokenType,
            algorithm: metadata.algorithm,
            digits: metadata.digits,
            periodSeconds: metadata.periodSeconds,
            counter: metadata.counter,
            favorite: metadata.favorite,
            sortIndex: metadata.sortIndex,
            createdAt: metadata.createdAt,
            updatedAt: metadata.updatedAt
        )
    }

    public func exportAccounts() throws -> [CoreOtpAccount] {
        try database.listMetadata(deleted: false).compactMap { metadata in
            try loadAccount(id: metadata.id)
        }
    }

    public func importAccounts(_ accounts: [CoreOtpAccount]) throws {
        // 所有账号已在 Rust core 完成格式和密文校验后才进入持久化阶段。
        for account in accounts {
            try save(account)
        }
    }

    public func moveToTrash(id: String, at date: Date = Date()) throws {
        guard let account = try loadAccount(id: id) else {
            throw SecureStorageError.invalidStoredAccount
        }
        let secret = try decodeBase32(account.secretBase32)
        let secretHash = SHA256.hash(data: secret).map { String(format: "%02x", $0) }.joined()
        try database.moveToTrash(
            id: id, secretHash: secretHash, timestamp: timestamp(from: date)
        )
        notifyDataChanged()
    }

    public func restore(id: String, at date: Date = Date()) throws {
        try database.restore(id: id, timestamp: timestamp(from: date))
        notifyDataChanged()
    }

    public func permanentlyDelete(id: String) throws {
        try database.permanentlyDelete(id: id)
        notifyDataChanged()
    }

    public func updateCounter(id: String, counter: UInt64, at date: Date = Date()) throws {
        try database.updateCounter(id: id, counter: counter, timestamp: timestamp(from: date))
        notifyDataChanged()
    }

    public func updateFavorite(id: String, favorite: Bool, at date: Date = Date()) throws {
        try database.updateFavorite(id: id, favorite: favorite, timestamp: timestamp(from: date))
        notifyDataChanged()
    }

    public func updateSortOrder(ids: [String], at date: Date = Date()) throws {
        try database.updateSortOrder(ids: ids, timestamp: timestamp(from: date))
        notifyDataChanged()
    }

    public func listDeletedOtpTombstones() throws -> [DeletedOtpTombstone] {
        try database.listDeletedOtpTombstones()
    }

    public func listDeletedVaultTombstones() throws -> [DeletedVaultTombstone] {
        try database.listDeletedVaultTombstones()
    }

    public func listSyncOutbox() throws -> [SyncOutboxEntry] {
        try database.listSyncOutbox()
    }

    public func markSyncSucceeded() throws {
        try database.clearSyncOutbox()
    }

    public func clearExpiredSyncOutbox() throws {
        try database.clearExpiredSyncOutbox()
    }

    public func pruneExpiredTombstones(at date: Date = Date()) throws {
        let cutoff = date.addingTimeInterval(-90 * 24 * 60 * 60)
        try database.pruneTombstones(before: timestamp(from: cutoff))
    }

    public func markSyncFailed(_ message: String, at date: Date = Date()) throws {
        let cutoff = date.addingTimeInterval(-7 * 24 * 60 * 60)
        try database.recordSyncFailure(
            message: message, timestamp: timestamp(from: date), cutoff: timestamp(from: cutoff)
        )
    }

    private func timestamp(from date: Date) -> String {
        ISO8601DateFormatter().string(from: date)
    }

    private func notifyDataChanged() {
        NotificationCenter.default.post(
            name: Notification.Name("com.liaofl.twofa.syncDataChanged"), object: nil
        )
    }

    private func decodeBase32(_ value: String) throws -> Data {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        let lookup = Dictionary(uniqueKeysWithValues: alphabet.enumerated().map { ($0.element, $0.offset) })
        var buffer = 0
        var bitCount = 0
        var bytes: [UInt8] = []
        for character in value.uppercased() where !character.isWhitespace && character != "=" {
            guard let digit = lookup[character] else { throw SecureStorageError.invalidStoredAccount }
            buffer = (buffer << 5) | digit
            bitCount += 5
            if bitCount >= 8 {
                bitCount -= 8
                bytes.append(UInt8((buffer >> bitCount) & 0xff))
                buffer &= (1 << bitCount) - 1
            }
        }
        guard !bytes.isEmpty else { throw SecureStorageError.invalidStoredAccount }
        return Data(bytes)
    }

    private nonisolated static func defaultDatabaseURL() -> URL {
        let root = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return root
            .appendingPathComponent("2FA", isDirectory: true)
            .appendingPathComponent("accounts.sqlite3", isDirectory: false)
    }
}
