import CryptoKit
import Foundation
import TwoFaCoreBridge

public actor EncryptedOtpAccountRepository {
    private let database: OtpDatabase
    private let cipher: AccountSecretCipher

    public init(databaseURL: URL? = nil, automaticSync: Bool = false) throws {
        let database = try OtpDatabase(url: databaseURL ?? Self.defaultDatabaseURL())
        let key = try KeychainMasterKeyStore().loadKey(
            for: database, access: automaticSync ? .automatic : .userInitiated
        )
        cipher = try AccountSecretCipher(keyData: key)
        self.database = database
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

    public func duplicateImportIndices(in candidates: [CoreOtpAccount]) throws -> Set<Int> {
        struct Name: Hashable {
            let issuer: String
            let account: String

            init(_ issuer: String, _ account: String) {
                self.issuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                self.account = account.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            }
        }

        // 同名账号可有不同密钥。仅解密名称匹配的本地记录，比较密钥摘要，预览层不接触原有密钥。
        let names = Set(candidates.map { Name($0.issuer, $0.accountName) })
        var known: [Name: Set<String>] = [:]
        for item in try database.listMetadata(deleted: false) {
            let name = Name(item.issuer, item.accountName)
            guard names.contains(name), let stored = try loadAccount(id: item.id) else { continue }
            known[name, default: []].insert(try Self.secretHash(stored.secretBase32))
        }
        var duplicates = Set<Int>()
        for (index, item) in candidates.enumerated() {
            let name = Name(item.issuer, item.accountName)
            if try !known[name, default: []].insert(Self.secretHash(item.secretBase32)).inserted {
                duplicates.insert(index)
            }
        }
        return duplicates
    }

    public func importAccounts(_ accounts: [CoreOtpAccount]) throws {
        guard !accounts.isEmpty else { return }
        // 整批加密并在同一个事务中写入。任一条失败时预览可安全重试。
        let encrypted = try accounts.map { ($0, try cipher.encrypt($0.secretBase32)) }
        try database.importAtomically(accounts: encrypted, groups: [], urls: [], logins: [])
        notifyDataChanged()
    }

    public func moveToTrash(id: String, at date: Date = Date()) throws {
        guard let account = try loadAccount(id: id) else {
            throw SecureStorageError.invalidStoredAccount
        }
        let secretHash = try Self.secretHash(account.secretBase32)
        try database.moveToTrash(
            id: id, secretHash: secretHash, timestamp: timestamp(from: date)
        )
        notifyDataChanged()
    }

    public func restore(id: String, at date: Date = Date()) throws {
        try restore(ids: [id], at: date)
    }

    public func restore(ids: Set<String>, at date: Date = Date()) throws {
        guard !ids.isEmpty else { return }
        try database.restore(ids: ids, timestamp: timestamp(from: date))
        notifyDataChanged()
    }

    public func permanentlyDelete(id: String) throws {
        try permanentlyDelete(ids: [id])
    }

    public func permanentlyDelete(ids: Set<String>) throws {
        guard !ids.isEmpty else { return }
        try database.permanentlyDelete(ids: ids)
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

    public func markSyncSucceeded(uploadedIDs: [String]) throws {
        try database.clearSyncOutbox(uploadedIDs: uploadedIDs)
    }

    public func clearExpiredSyncOutbox() throws {
        try database.clearExpiredSyncOutbox()
    }

    public func pruneExpiredTombstones(at date: Date = Date()) throws {
        let cutoff = date.addingTimeInterval(-90 * 24 * 60 * 60)
        try database.pruneTombstones(before: timestamp(from: cutoff))
    }

    public func markSyncFailed(_ message: String, attemptedIDs: [String], at date: Date = Date()) throws {
        let cutoff = date.addingTimeInterval(-7 * 24 * 60 * 60)
        try database.recordSyncFailure(
            attemptedIDs: attemptedIDs, message: message, timestamp: timestamp(from: date), cutoff: timestamp(from: cutoff)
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

    // 本地删除和跨设备删除需要按相同的原始密钥识别不同 ID 的 OTP。
    static func secretHash(_ value: String) throws -> String {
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
        return SHA256.hash(data: Data(bytes)).map { String(format: "%02x", $0) }.joined()
    }

    private nonisolated static func defaultDatabaseURL() -> URL {
        let root = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return root
            .appendingPathComponent("2FA", isDirectory: true)
            .appendingPathComponent("accounts.sqlite3", isDirectory: false)
    }
}
