import Foundation
import Security

public struct WebDAVSecrets: Sendable {
    public let username: String
    public let loginPassword: String
    public let encryptionPassword: String

    public init(username: String, loginPassword: String, encryptionPassword: String) {
        self.username = username
        self.loginPassword = loginPassword
        self.encryptionPassword = encryptionPassword
    }
}

public struct WebDAVCredentialStore {
    private let service = "com.liaofl.twofa.macos.webdav"
    // v2 不再自动读取旧版三个独立项，避免旧 ACL 连续触发多次钥匙串密码授权。
    private let combinedAccount = "credentials-v2"

    public init() {}

    public func load() throws -> WebDAVSecrets {
        if let cached = WebDAVSecretsMemoryCache.shared.value() { return cached }
        if let data = try readData(account: combinedAccount) {
            let secrets = try JSONDecoder().decode(StoredWebDAVSecrets.self, from: data).secrets
            WebDAVSecretsMemoryCache.shared.store(secrets)
            return secrets
        }
        let empty = WebDAVSecrets(username: "", loginPassword: "", encryptionPassword: "")
        WebDAVSecretsMemoryCache.shared.store(empty)
        return empty
    }

    public func save(username: String, loginPassword: String, encryptionPassword: String) throws {
        let existing = try load()
        let merged = WebDAVSecrets(
            username: username.isEmpty ? existing.username : username,
            loginPassword: loginPassword.isEmpty ? existing.loginPassword : loginPassword,
            encryptionPassword: encryptionPassword.isEmpty ? existing.encryptionPassword : encryptionPassword
        )
        try writeData(try JSONEncoder().encode(StoredWebDAVSecrets(merged)), account: combinedAccount)
        WebDAVSecretsMemoryCache.shared.store(merged)
    }

    private func readData(account: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw SecureStorageError.keychain(status)
        }
        return data
    }

    private func writeData(_ data: Data, account: String) throws {
        let identity: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemUpdate(identity as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var insert = identity
            insert[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            insert[kSecValueData as String] = data
            let addStatus = SecItemAdd(insert as CFDictionary, nil)
            guard addStatus == errSecSuccess else { throw SecureStorageError.keychain(addStatus) }
        } else if status != errSecSuccess {
            throw SecureStorageError.keychain(status)
        }
    }
}

private final class WebDAVSecretsMemoryCache: @unchecked Sendable {
    static let shared = WebDAVSecretsMemoryCache()

    private let lock = NSLock()
    private var secrets: WebDAVSecrets?

    func value() -> WebDAVSecrets? {
        lock.lock()
        defer { lock.unlock() }
        return secrets
    }

    func store(_ secrets: WebDAVSecrets) {
        lock.lock()
        self.secrets = secrets
        lock.unlock()
    }
}

private struct StoredWebDAVSecrets: Codable {
    let username: String
    let loginPassword: String
    let encryptionPassword: String

    init(_ secrets: WebDAVSecrets) {
        username = secrets.username
        loginPassword = secrets.loginPassword
        encryptionPassword = secrets.encryptionPassword
    }

    var secrets: WebDAVSecrets {
        WebDAVSecrets(
            username: username,
            loginPassword: loginPassword,
            encryptionPassword: encryptionPassword
        )
    }
}
