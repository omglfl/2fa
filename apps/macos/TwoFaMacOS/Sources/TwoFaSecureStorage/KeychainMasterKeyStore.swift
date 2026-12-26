import Foundation
import Security
import LocalAuthentication

// 后台读取必须在需要交互时返回错误，不能弹出系统授权框，也不能跳过受保护项后当作不存在。
package enum KeychainAccess {
    case userInitiated
    case automatic

    func read(service: String, account: String) throws -> Data? {
        let query = try readQuery(service: service, account: account)
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw SecureStorageError.keychain(status)
        }
        return data
    }

    package func readQuery(service: String, account: String) throws -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        if self == .automatic {
            let context = LAContext()
            context.interactionNotAllowed = true
            // 系统认证服务不可用时，禁止交互的设置可能不生效。此时中止查询，避免自动同步意外弹窗。
            guard context.interactionNotAllowed else {
                throw SecureStorageError.keychain(errSecInteractionNotAllowed)
            }
            query[kSecUseAuthenticationContext as String] = context
        }
        return query
    }
}

struct KeychainMasterKeyStore {
    private let service = "com.liaofl.twofa.macos"
    private let account = "otp-database-master-key-v1"

    func loadKey(for database: OtpDatabase, access: KeychainAccess = .userInitiated) throws -> Data {
        try MasterKeyMemoryCache.shared.value {
            try loadUncachedKey(for: database, access: access)
        }
    }

    private func loadUncachedKey(for database: OtpDatabase, access: KeychainAccess) throws -> Data {
        if let existing = try access.read(service: service, account: account) {
            guard existing.count == 32 else { throw SecureStorageError.invalidMasterKey }
            return existing
        }

        // 只有前台首次建库才创建主密钥，已有密文（含回收站）时禁止用新密钥覆盖。
        guard access == .userInitiated, try !database.containsEncryptedRecords() else {
            throw SecureStorageError.missingMasterKey
        }
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw SecureStorageError.invalidMasterKey
        }
        let data = Data(bytes)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem, let existing = try access.read(service: service, account: account), existing.count == 32 {
            return existing
        }
        guard status == errSecSuccess else { throw SecureStorageError.keychain(status) }
        return data
    }
}

private final class MasterKeyMemoryCache: @unchecked Sendable {
    static let shared = MasterKeyMemoryCache()

    private let lock = NSLock()
    private var keyData: Data?

    func value(loader: () throws -> Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        if let keyData { return keyData }
        let loaded = try loader()
        keyData = loaded
        return loaded
    }
}
