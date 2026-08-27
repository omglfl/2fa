import Foundation
import Security

struct KeychainMasterKeyStore {
    private let service = "com.liaofl.twofa.macos"
    private let account = "otp-database-master-key-v1"

    func loadOrCreateKeyData() throws -> Data {
        try MasterKeyMemoryCache.shared.value {
            try loadOrCreateUncachedKeyData()
        }
    }

    private func loadOrCreateUncachedKeyData() throws -> Data {
        if let existing = try loadKeyData() {
            guard existing.count == 32 else { throw SecureStorageError.invalidMasterKey }
            return existing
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
        if status == errSecDuplicateItem, let existing = try loadKeyData(), existing.count == 32 {
            return existing
        }
        guard status == errSecSuccess else { throw SecureStorageError.keychain(status) }
        return data
    }

    private func loadKeyData() throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw SecureStorageError.keychain(status)
        }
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
