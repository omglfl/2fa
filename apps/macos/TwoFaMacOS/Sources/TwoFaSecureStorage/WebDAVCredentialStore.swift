import Foundation
import Security

public struct WebDAVSecrets: Codable, Equatable, Sendable {
    public let username: String
    public let loginPassword: String
    public let encryptionPassword: String

    public init(username: String, loginPassword: String, encryptionPassword: String) {
        self.username = username
        self.loginPassword = loginPassword
        self.encryptionPassword = encryptionPassword
    }
}

public final class WebDAVCredentialStore: @unchecked Sendable {
    private static let service = "com.liaofl.twofa.macos.webdav"
    // 更新旧记录会沿用其访问控制。新保存的密码由当前签名的应用创建，旧项只用于读取和迁移。
    private static let account = "credentials-v3"
    public static let shared = WebDAVCredentialStore(
        read: { try $0.read(service: service, account: account) },
        write: writeData,
        readLegacy: { try $0.read(service: service, account: "credentials-v2") },
        defaults: .standard
    )

    private let lock = NSLock()
    private var cached: WebDAVSecrets?
    private var requiresAuthorization = false
    private let read: (KeychainAccess) throws -> Data?
    private let write: (Data) throws -> Void
    private let readLegacy: ((KeychainAccess) throws -> Data?)?
    private let defaults: UserDefaults?
    private let migratedKey = "webdav.usesCredentialV3"

    package init(
        read: @escaping (KeychainAccess) throws -> Data?,
        write: @escaping (Data) throws -> Void,
        readLegacy: ((KeychainAccess) throws -> Data?)? = nil,
        defaults: UserDefaults? = nil
    ) {
        self.read = read
        self.write = write
        self.readLegacy = readLegacy
        self.defaults = defaults
    }

    public func load(allowInteraction: Bool = false, retryAfterUnlock: Bool = false) throws -> WebDAVSecrets {
        lock.lock()
        defer { lock.unlock() }
        if let cached { return cached }
        // 后台在资料库解锁前失败时，解锁后可以静默重试。只有“重新授权”允许发起交互。
        guard !requiresAuthorization || allowInteraction || retryAfterUnlock else {
            throw SecureStorageError.keychain(errSecInteractionNotAllowed)
        }
        do {
            let access: KeychainAccess = allowInteraction ? .userInitiated : .automatic
            let current = try read(access)
            var data = current
            // 切换到新项后即使它被删除，也不能把旧密码重新发给服务器。
            if current == nil, defaults?.bool(forKey: migratedKey) != true {
                data = try readLegacy?(access)
            }
            guard let data else {
                // 曾经保存成功的记录在静默查询中不可见时，先允许用户授权确认，不能直接判定密码已丢失。
                if !allowInteraction, defaults?.bool(forKey: "webdav.credentialsSaved") == true {
                    throw SecureStorageError.keychain(errSecInteractionNotAllowed)
                }
                requiresAuthorization = false
                return WebDAVSecrets(username: "", loginPassword: "", encryptionPassword: "")
            }
            let secrets = try JSONDecoder().decode(WebDAVSecrets.self, from: data)
            guard !secrets.username.isEmpty, !secrets.loginPassword.isEmpty, !secrets.encryptionPassword.isEmpty else {
                throw SecureStorageError.invalidStoredAccount
            }
            if current == nil, allowInteraction {
                // 用户已授权访问旧项。用同一份凭据建立新项，无需用户重输两个密码。
                try persistAndVerify(secrets)
            } else {
                if current != nil { defaults?.set(true, forKey: migratedKey) }
                requiresAuthorization = false
                cached = secrets
            }
            return secrets
        } catch let error as SecureStorageError {
            if case .keychain = error { requiresAuthorization = true }
            throw error
        }
    }

    // 调用方已经合并并校验留空字段。保存完整凭据无需再为旧值触发一次授权。
    public func save(_ secrets: WebDAVSecrets) throws {
        guard !secrets.username.isEmpty, !secrets.loginPassword.isEmpty, !secrets.encryptionPassword.isEmpty else {
            throw SecureStorageError.invalidStoredAccount
        }
        lock.lock()
        defer { lock.unlock() }
        guard cached != secrets || (readLegacy != nil && defaults?.bool(forKey: migratedKey) != true) else { return }
        try persistAndVerify(secrets)
    }

    // 仅在持有 lock 时调用。写入失败保留旧缓存，写入成功后必须绕开缓存按冷启动路径重新读取。
    private func persistAndVerify(_ secrets: WebDAVSecrets) throws {
        try write(try JSONEncoder().encode(secrets))
        cached = nil
        requiresAuthorization = true
        defaults?.set(true, forKey: migratedKey)
        guard let data = try? read(.automatic),
              (try? JSONDecoder().decode(WebDAVSecrets.self, from: data)) == secrets else {
            throw SecureStorageError.credentialVerificationFailed
        }
        requiresAuthorization = false
        cached = secrets
    }

    private static func writeData(_ data: Data) throws {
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
