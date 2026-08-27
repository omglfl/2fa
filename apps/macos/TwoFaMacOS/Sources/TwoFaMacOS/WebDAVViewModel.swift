import Foundation
import TwoFaCoreBridge
import TwoFaSecureStorage

@MainActor
final class WebDAVViewModel: ObservableObject {
    @Published var externalURL = ""
    @Published var internalURL = ""
    @Published var username = ""
    @Published var loginPassword = ""
    @Published var encryptionPassword = ""
    @Published var allowUntrustedHTTPS = false
    @Published var isWorking = false
    @Published var statusMessage: String?
    @Published var errorMessage: String?
    @Published var pendingOperationCount = 0
    @Published var outboxEntries: [SyncOutboxEntry] = []
    @Published var revealedLoginPassword: String?
    @Published var revealedEncryptionPassword: String?
    @Published var automaticSyncEnabled = false
    @Published var requiresCredentialReentry = false
    @Published var conflicts: [WebDAVConflict] = []
    @Published var conflictChoices: [String: String] = [:]
    @Published var pendingSnapshot: SyncSnapshot?
    @Published var plaintextBackupDirectories: [WebDAVBackupDirectory] = []

    private let bridge = TwoFaCoreBridge()
    private let credentialStore = WebDAVCredentialStore()
    private var repository: EncryptedOtpAccountRepository?
    private var vaultRepository: EncryptedVaultRepository?
    private var restoreRepository: AtomicRestoreRepository?
    private let defaults = UserDefaults.standard
    private let deviceID: String
    private var pendingLocalSnapshotJSON: String?
    private var pendingRemoteSnapshotJSON: String?

    init() {
        externalURL = defaults.string(forKey: "webdav.externalURL") ?? ""
        internalURL = defaults.string(forKey: "webdav.internalURL") ?? ""
        allowUntrustedHTTPS = defaults.bool(forKey: "webdav.allowUntrustedHTTPS")
        automaticSyncEnabled = defaults.bool(forKey: "webdav.automaticSyncEnabled")
        if let existing = defaults.string(forKey: "webdav.deviceID") {
            deviceID = existing
        } else {
            let value = UUID().uuidString
            defaults.set(value, forKey: "webdav.deviceID")
            deviceID = value
        }
        do {
            let stored = try credentialStore.load()
            username = stored.username.isEmpty
                ? defaults.string(forKey: "webdav.username") ?? ""
                : stored.username
            requiresCredentialReentry = username.isEmpty || stored.loginPassword.isEmpty
                || stored.encryptionPassword.isEmpty
            repository = try EncryptedOtpAccountRepository()
            vaultRepository = try EncryptedVaultRepository()
            restoreRepository = try AtomicRestoreRepository()
            Task {
                try await repository?.pruneExpiredTombstones()
                refreshOutbox()
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func saveConfiguration() {
        do {
            _ = try normalizedRoots()
            let secrets = try resolvedSecrets()
            try credentialStore.save(
                username: secrets.username,
                loginPassword: secrets.loginPassword,
                encryptionPassword: secrets.encryptionPassword
            )
            defaults.set(externalURL, forKey: "webdav.externalURL")
            defaults.set(internalURL, forKey: "webdav.internalURL")
            defaults.set(allowUntrustedHTTPS, forKey: "webdav.allowUntrustedHTTPS")
            defaults.set(automaticSyncEnabled, forKey: "webdav.automaticSyncEnabled")
            defaults.set(secrets.username, forKey: "webdav.username")
            loginPassword = ""
            encryptionPassword = ""
            requiresCredentialReentry = false
            statusMessage = "WebDAV 配置已保存"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func revealSavedPasswords() {
        do {
            let stored = try credentialStore.load()
            revealedLoginPassword = stored.loginPassword
            revealedEncryptionPassword = stored.encryptionPassword
            Task { @MainActor in
                try? await Task.sleep(for: .seconds(30))
                revealedLoginPassword = nil
                revealedEncryptionPassword = nil
            }
        } catch { errorMessage = error.localizedDescription }
    }

    func refreshOutbox() {
        Task {
            do {
                outboxEntries = try await repository?.listSyncOutbox() ?? []
                pendingOperationCount = outboxEntries.count
            } catch { errorMessage = error.localizedDescription }
        }
    }

    func clearExpiredOutbox() {
        Task {
            do {
                try await repository?.clearExpiredSyncOutbox()
                refreshOutbox()
            } catch { errorMessage = error.localizedDescription }
        }
    }

    func testConnection() {
        perform { roots, secrets in
            let (_, root) = try await self.withFallback(roots: roots, secrets: secrets) {
                try await $0.test(rootURL: $1)
            }
            self.statusMessage = "连接成功：\(root.absoluteString)"
        }
    }

    func uploadSnapshot() {
        perform { roots, secrets in
            guard let repository = self.repository else { throw WebDAVError.missingCredentials }
            let snapshot = try await self.makeLocalSnapshot()
            let document = try self.bridge.encodeEncryptedBackup(
                payloadJSON: try Self.jsonString(snapshot),
                password: secrets.encryptionPassword
            )
            let now = UInt64(Date().timeIntervalSince1970)
            let manifest = try self.bridge.createWebDAVManifest(
                deviceID: self.deviceID, appVersion: "0.1.0",
                accountCount: UInt64(snapshot.accounts.count),
                vaultLoginCount: UInt64(snapshot.vault.logins.count),
                updatedAtEpochSeconds: now
            )
            do {
                let (_, root) = try await self.withFallback(roots: roots, secrets: secrets) {
                    try await $0.upload(
                        rootURL: $1,
                        backup: Data(document.utf8),
                        manifest: Data(manifest.utf8)
                    )
                }
                try await repository.markSyncSucceeded()
                try await repository.pruneExpiredTombstones()
                self.defaults.set(now, forKey: "webdav.lastSyncedAt")
                self.pendingOperationCount = 0
                self.outboxEntries = []
                self.statusMessage = "已上传加密快照：\(root.absoluteString)"
            } catch {
                try? await repository.markSyncFailed(error.localizedDescription)
                self.pendingOperationCount = try await repository.listSyncOutbox().count
                self.refreshOutbox()
                throw error
            }
        }
    }

    func downloadSnapshot() {
        perform { roots, secrets in
            let (data, root) = try await self.withFallback(roots: roots, secrets: secrets) {
                try await $0.downloadBackup(rootURL: $1)
            }
            guard let document = String(data: data, encoding: .utf8) else {
                throw WebDAVError.invalidResponse
            }
            let payloadJSON = try self.bridge.decodeEncryptedBackup(
                documentJSON: document, password: secrets.encryptionPassword
            )
            try await self.prepareRemoteSnapshot(payloadJSON, source: "WebDAV 加密快照")
            self.statusMessage = "已下载并分析远端快照：\(root.absoluteString)"
        }
    }

    func chooseAllConflicts(_ choice: String) {
        conflictChoices = Dictionary(uniqueKeysWithValues: conflicts.map { ($0.key, choice) })
    }

    func resolveConflicts() {
        guard let local = pendingLocalSnapshotJSON,
              let remote = pendingRemoteSnapshotJSON else { return }
        do {
            let decisions = conflicts.map {
                WebDAVConflictDecision(
                    key: $0.key,
                    choice: conflictChoices[$0.key] ?? $0.defaultChoice
                )
            }
            let output = try bridge.mergeWebDAVSnapshots(
                localSnapshotJSON: local,
                remoteSnapshotJSON: remote,
                decisions: decisions,
                lastSyncedAtEpochSeconds: lastSyncedAt
            )
            pendingSnapshot = try JSONDecoder().decode(
                SyncSnapshot.self, from: Data(output.snapshotJSON.utf8)
            )
            conflicts = []
            conflictChoices = [:]
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func applyPendingSnapshot() {
        guard let pendingSnapshot, let restoreRepository else { return }
        isWorking = true
        Task {
            do {
                try await restoreRepository.replaceAtomically(with: pendingSnapshot)
                let now = UInt64(Date().timeIntervalSince1970)
                defaults.set(now, forKey: "webdav.lastSyncedAt")
                try? await repository?.markSyncSucceeded()
                pendingOperationCount = 0
                statusMessage = "远端合并快照已原子恢复到本地"
                clearPendingMerge()
                NotificationCenter.default.post(name: .syncSnapshotApplied, object: nil)
            } catch {
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    func createInternalPlaintextBackup() {
        performInternal { root, secrets in
            let snapshot = try await self.makeLocalSnapshot()
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.dateFormat = "yyyy-MM-dd_HHmmss'_bak'"
            let folder = root.appendingPathComponent(formatter.string(from: Date()))
            let otpText = try snapshot.accounts.map {
                try self.bridge.formatOtpAuthURI(for: $0)
            }.joined(separator: "\n")
            let accountsDocument = PlaintextAccountsDocument(accounts: snapshot.accounts)
            let fullDocument = PlaintextSyncDocument(payload: snapshot)
            let files = [
                "accounts.otpauth.txt": Data(otpText.utf8),
                "accounts.json": try JSONEncoder.pretty.encode(accountsDocument),
                "twofa-plaintext.json": try JSONEncoder.pretty.encode(fullDocument)
            ]
            let client = self.client(secrets)
            try await client.createDirectory(root)
            try await client.uploadFiles(files, directoryURL: folder)
            self.statusMessage = "已创建内网明文备份：\(folder.absoluteString)"
            await self.loadInternalBackupDirectories(root: root, secrets: secrets)
        }
    }

    func listInternalPlaintextBackups() {
        performInternal { root, secrets in
            await self.loadInternalBackupDirectories(root: root, secrets: secrets)
        }
    }

    func restoreInternalPlaintextBackup(_ directory: WebDAVBackupDirectory) {
        performInternal { _, secrets in
            let data = try await self.client(secrets).downloadFile(
                "twofa-plaintext.json", directoryURL: directory.url
            )
            guard let text = String(data: data, encoding: .utf8) else {
                throw WebDAVError.invalidResponse
            }
            let decoded = try self.bridge.decodePlaintextImport(text)
            guard decoded.format == "FULL_PLAINTEXT_JSON",
                  let snapshotJSON = decoded.snapshotJSON else {
                throw WebDAVError.invalidResponse
            }
            try await self.prepareRemoteSnapshot(
                snapshotJSON,
                source: "WebDAV 内网明文备份"
            )
            self.statusMessage = "已读取明文备份：\(directory.name)"
        }
    }

    private func prepareRemoteSnapshot(_ remoteJSON: String, source: String) async throws {
        let remote = try JSONDecoder().decode(SyncSnapshot.self, from: Data(remoteJSON.utf8))
        let local = try await makeLocalSnapshot()
        let localJSON = try Self.jsonString(local)
        let normalizedRemoteJSON = try Self.jsonString(remote)
        let found = try bridge.buildWebDAVConflicts(
            localSnapshotJSON: localJSON,
            remoteSnapshotJSON: normalizedRemoteJSON,
            lastSyncedAtEpochSeconds: lastSyncedAt
        )
        pendingLocalSnapshotJSON = localJSON
        pendingRemoteSnapshotJSON = normalizedRemoteJSON
        pendingSnapshot = nil
        conflicts = found
        conflictChoices = Dictionary(uniqueKeysWithValues: found.map {
            ($0.key, $0.defaultChoice)
        })
        if found.isEmpty {
            let output = try bridge.mergeWebDAVSnapshots(
                localSnapshotJSON: localJSON,
                remoteSnapshotJSON: normalizedRemoteJSON,
                decisions: [],
                lastSyncedAtEpochSeconds: lastSyncedAt
            )
            pendingSnapshot = try JSONDecoder().decode(
                SyncSnapshot.self, from: Data(output.snapshotJSON.utf8)
            )
        } else {
            statusMessage = "\(source)存在 \(found.count) 项冲突，请逐条选择"
        }
    }

    private func makeLocalSnapshot() async throws -> SyncSnapshot {
        guard let repository, let vaultRepository else {
            throw WebDAVError.missingCredentials
        }
        let accounts = try await repository.exportAccounts()
        let vault = try await vaultRepository.exportSnapshot()
        return SyncSnapshot(
            deviceID: deviceID,
            accounts: accounts,
            deletedOtpTombstones: try await repository.listDeletedOtpTombstones(),
            vault: SyncVaultSnapshot(
                groups: vault.groups,
                urls: vault.urls,
                logins: vault.logins,
                deletedVaultTombstones: try await repository.listDeletedVaultTombstones()
            )
        )
    }

    private func loadInternalBackupDirectories(root: URL, secrets: WebDAVSecrets) async {
        do {
            plaintextBackupDirectories = try await client(secrets).listBackupDirectories(
                rootURL: root
            )
            statusMessage = "找到 \(plaintextBackupDirectories.count) 个内网明文备份"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func clearPendingMerge() {
        pendingSnapshot = nil
        conflicts = []
        conflictChoices = [:]
        pendingLocalSnapshotJSON = nil
        pendingRemoteSnapshotJSON = nil
    }

    private func perform(
        _ operation: @escaping ([URL], WebDAVSecrets) async throws -> Void
    ) {
        isWorking = true
        Task {
            do {
                try await operation(try normalizedRoots(), try resolvedSecrets())
            } catch {
                errorMessage = Self.describe(error)
            }
            isWorking = false
        }
    }

    private func performInternal(
        _ operation: @escaping (URL, WebDAVSecrets) async throws -> Void
    ) {
        isWorking = true
        Task {
            do {
                guard let root = try normalizedInternalRoot() else {
                    throw WebDAVError.missingInternalURL
                }
                try await operation(root, try resolvedSecrets())
            } catch {
                errorMessage = Self.describe(error)
            }
            isWorking = false
        }
    }

    private func normalizedRoots() throws -> [URL] {
        let values = [internalURL, externalURL].filter {
            !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        guard !values.isEmpty else { throw WebDAVError.missingURL }
        return try values.map { try normalizedURL($0) }
    }

    private func normalizedInternalRoot() throws -> URL? {
        let value = internalURL.trimmingCharacters(in: .whitespacesAndNewlines)
        return value.isEmpty ? nil : try normalizedURL(value)
    }

    private func normalizedURL(_ value: String) throws -> URL {
        guard let url = URL(string: try bridge.normalizeWebDAVRootURL(value)) else {
            throw WebDAVError.missingURL
        }
        return url
    }

    private func resolvedSecrets() throws -> WebDAVSecrets {
        let stored = try credentialStore.load()
        let resolved = WebDAVSecrets(
            username: username.isEmpty ? stored.username : username,
            loginPassword: loginPassword.isEmpty ? stored.loginPassword : loginPassword,
            encryptionPassword: encryptionPassword.isEmpty
                ? stored.encryptionPassword : encryptionPassword
        )
        guard !resolved.username.isEmpty, !resolved.loginPassword.isEmpty,
              !resolved.encryptionPassword.isEmpty else {
            throw WebDAVError.missingCredentials
        }
        return resolved
    }

    private func withFallback<Value>(
        roots: [URL],
        secrets: WebDAVSecrets,
        operation: (WebDAVClient, URL) async throws -> Value
    ) async throws -> (Value, URL) {
        var failures: [String] = []
        for root in roots {
            do {
                return (try await operation(client(secrets), root), root)
            } catch {
                failures.append("\(root.host ?? root.absoluteString): \(error.localizedDescription)")
            }
        }
        throw WebDAVError.allEndpointsFailed(failures.joined(separator: "；"))
    }

    private func client(_ secrets: WebDAVSecrets) -> WebDAVClient {
        WebDAVClient(
            username: secrets.username,
            password: secrets.loginPassword,
            allowUntrustedHTTPS: allowUntrustedHTTPS
        )
    }

    private var lastSyncedAt: UInt64? {
        let value = defaults.object(forKey: "webdav.lastSyncedAt") as? NSNumber
        return value.map { UInt64(truncating: $0) }
    }

    private static func jsonString<T: Encodable>(_ value: T) throws -> String {
        let data = try JSONEncoder().encode(value)
        guard let text = String(data: data, encoding: .utf8) else {
            throw WebDAVError.invalidResponse
        }
        return text
    }

    private static func describe(_ error: Error) -> String {
        guard let decodingError = error as? DecodingError else {
            return error.localizedDescription
        }
        switch decodingError {
        case let .keyNotFound(key, context):
            return "备份缺少字段：\((context.codingPath + [key]).map(\.stringValue).joined(separator: "."))"
        case let .valueNotFound(_, context):
            return "备份字段为空：\(context.codingPath.map(\.stringValue).joined(separator: "."))"
        case let .typeMismatch(_, context), let .dataCorrupted(context):
            let path = context.codingPath.map(\.stringValue).joined(separator: ".")
            return path.isEmpty ? "备份 JSON 数据无效" : "备份字段格式错误：\(path)"
        @unknown default:
            return error.localizedDescription
        }
    }
}

extension Notification.Name {
    static let syncSnapshotApplied = Notification.Name("com.liaofl.twofa.syncSnapshotApplied")
}

private struct PlaintextAccountsDocument: Codable {
    let format = "com.liaofl.2fa.backup.plaintext"
    let version = 1
    let createdAt = ISO8601DateFormatter().string(from: Date())
    let payload: AccountsPayload

    init(accounts: [CoreOtpAccount]) {
        payload = AccountsPayload(accounts: accounts)
    }

    enum CodingKeys: String, CodingKey {
        case format, version, payload
        case createdAt = "created_at"
    }
}

private struct AccountsPayload: Codable {
    let accounts: [CoreOtpAccount]
    let exportedBy = ExportedBy()
    enum CodingKeys: String, CodingKey {
        case accounts
        case exportedBy = "exported_by"
    }
}

private struct ExportedBy: Codable {
    let platform = "macos"
    let appVersion = "0.1.0"
    enum CodingKeys: String, CodingKey {
        case platform
        case appVersion = "app_version"
    }
}

private struct PlaintextSyncDocument: Codable {
    let format = "com.liaofl.2fa.webdav-sync.plaintext"
    let version = 1
    let createdAt = ISO8601DateFormatter().string(from: Date())
    let payload: SyncSnapshot

    enum CodingKeys: String, CodingKey {
        case format, version, payload
        case createdAt = "created_at"
    }
}

private extension JSONEncoder {
    static var pretty: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}
