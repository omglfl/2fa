import Foundation
import Combine
import TwoFaCoreBridge
import TwoFaSecureStorage

@MainActor
final class WebDAVViewModel: ObservableObject {
    @Published var externalURL = ""
    @Published var internalURL = "" {
        didSet { if internalURL != oldValue { plaintextBackupDirectories = [] } }
    }
    @Published var username = "" {
        didSet { if username != oldValue { plaintextBackupDirectories = [] } }
    }
    @Published var loginPassword = ""
    @Published var encryptionPassword = ""
    @Published var allowUntrustedHTTPS = false
    @Published var isWorking = false
    @Published var statusMessage: String?
    @Published var errorMessage: String?
    var pendingOperationCount: Int { outboxEntries.filter { $0.status == "PENDING" }.count }
    @Published var outboxEntries: [SyncOutboxEntry] = []
    @Published var revealedLoginPassword: String?
    @Published var revealedEncryptionPassword: String?
    @Published var automaticSyncEnabled = false
    @Published var requiresCredentialReentry = false
    @Published var conflicts: [WebDAVConflict] = []
    @Published var conflictChoices: [String: String] = [:]
    @Published var pendingSnapshot: SyncSnapshot?
    @Published var plaintextBackupDirectories: [WebDAVBackupDirectory] = []

    private var hidePasswordTask: Task<Void, Never>?
    private var operationTask: Task<Void, Never>?
    private var lockObserver: AnyCancellable?
    private let bridge = TwoFaCoreBridge()
    private let credentialStore = WebDAVCredentialStore.shared
    private let automaticSync: Bool
    private var repository: EncryptedOtpAccountRepository?
    private var vaultRepository: EncryptedVaultRepository?
    private var restoreRepository: AtomicRestoreRepository?
    private let defaults = UserDefaults.standard
    private let deviceID: String
    private var pendingLocalSnapshotJSON: String?
    private var pendingRemoteSnapshotJSON: String?
    private var pendingVersion: [String: String]?
    private var pendingConfigurationRevision: Int?
    private let versionKey = "webdav.confirmedSnapshotVersion"
    // 手动和定时同步使用不同的 ViewModel，保存配置会使在途旧任务失效。
    private static var configurationRevision = 0

    init(automaticSync: Bool = false) {
        self.automaticSync = automaticSync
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
        // 锁定时清理所有手动同步预览与表单。独立的后台加密同步仍按已保存的配置运行。
        if !automaticSync {
            lockObserver = NotificationCenter.default.publisher(for: .libraryDidLock).sink { [weak self] _ in
                guard let self else { return }
                self.operationTask?.cancel()
                self.hidePasswords()
                self.clearPendingMerge()
                self.loginPassword = ""
                self.encryptionPassword = ""
                self.errorMessage = nil
            }
        }
        // 浏览设置只加载非敏感配置。需要使用或显示密码时才访问凭据项。
        username = defaults.string(forKey: "webdav.username") ?? ""
        requiresCredentialReentry = username.isEmpty || defaults.bool(forKey: "webdav.credentialsMissing")
        do {
            repository = try EncryptedOtpAccountRepository(automaticSync: automaticSync)
            vaultRepository = try EncryptedVaultRepository()
            if !automaticSync { restoreRepository = try AtomicRestoreRepository() }
        } catch {
            if automaticSync, let storageError = error as? SecureStorageError {
                // 资料库尚未授权与 WebDAV 密码授权分开处理。解锁本地资料库后重新调度。
                switch storageError {
                case .keychain, .missingMasterKey:
                    defaults.set(true, forKey: "webdav.waitingForUnlock")
                default: break
                }
            }
            errorMessage = error.localizedDescription
        }
    }

    // 密码框留空表示沿用原值。追踪草稿只比较非敏感配置，不额外读取钥匙串。
    var hasUnsavedChanges: Bool {
        !loginPassword.isEmpty || !encryptionPassword.isEmpty ||
            externalURL != (defaults.string(forKey: "webdav.externalURL") ?? "") ||
            internalURL != (defaults.string(forKey: "webdav.internalURL") ?? "") ||
            username != (defaults.string(forKey: "webdav.username") ?? "") ||
            allowUntrustedHTTPS != defaults.bool(forKey: "webdav.allowUntrustedHTTPS") ||
            automaticSyncEnabled != defaults.bool(forKey: "webdav.automaticSyncEnabled")
    }

    @discardableResult
    func saveConfiguration() -> Bool {
        guard !isWorking else { return false }
        statusMessage = nil
        errorMessage = nil
        do {
            _ = try normalizedRoots()
            if !encryptionPassword.isEmpty && encryptionPassword.utf8.count < 8 {
                throw TwoFaCoreError.core(code: "backup_password_too_short")
            }
            // 仅修改地址或同步选项时沿用已确认的凭据，不为配置写入访问钥匙串。
            let credentialsUnchanged = defaults.bool(forKey: "webdav.credentialsSaved") &&
                !requiresCredentialReentry && !username.isEmpty && defaults.string(forKey: "webdav.username") == username &&
                loginPassword.isEmpty && encryptionPassword.isEmpty
            if !credentialsUnchanged {
                let secrets = try resolvedSecrets()
                defer { MainWindowController.current?.bringToFront() }
                try credentialStore.save(secrets)
                username = secrets.username
                defaults.set(true, forKey: "webdav.credentialsSaved")
                defaults.removeObject(forKey: "webdav.credentialsMissing")
                defaults.removeObject(forKey: "webdav.authorizationRequired")
            }
            hidePasswords()
            Self.configurationRevision += 1
            if defaults.string(forKey: "webdav.externalURL") != externalURL ||
                defaults.string(forKey: "webdav.internalURL") != internalURL ||
                defaults.string(forKey: "webdav.username") != username {
                defaults.removeObject(forKey: versionKey)
                defaults.removeObject(forKey: "webdav.versionWarning")
                defaults.removeObject(forKey: "webdav.lastSyncedAt")
                clearPendingMerge()
            }
            defaults.set(externalURL, forKey: "webdav.externalURL")
            defaults.set(internalURL, forKey: "webdav.internalURL")
            defaults.set(allowUntrustedHTTPS, forKey: "webdav.allowUntrustedHTTPS")
            defaults.set(automaticSyncEnabled, forKey: "webdav.automaticSyncEnabled")
            defaults.set(username, forKey: "webdav.username")
            loginPassword = ""
            encryptionPassword = ""
            requiresCredentialReentry = false
            statusMessage = "WebDAV 配置已保存"
            return true
        } catch WebDAVError.authorizationRequired {
            statusMessage = WebDAVError.authorizationRequired.localizedDescription
        } catch {
            if error as? SecureStorageError == .credentialVerificationFailed {
                defaults.set(true, forKey: "webdav.authorizationRequired")
            }
            errorMessage = error.localizedDescription
        }
        return false
    }

    func authorizeAutomaticSync() {
        defer { MainWindowController.current?.bringToFront() }
        do {
            // 授权读取并迁移旧钥匙串项，不展示密码或上传未保存的表单内容。
            let saved = try savedCredentials(allowInteraction: true)
            if username.isEmpty { username = saved.username }
            statusMessage = "钥匙串已授权"
            if defaults.bool(forKey: "webdav.automaticSyncEnabled") {
                NotificationCenter.default.post(name: Notification.Name("com.liaofl.twofa.syncDataChanged"), object: nil)
            }
        } catch WebDAVError.authorizationRequired {
            statusMessage = "未获得授权，已保留原凭据"
        } catch { errorMessage = error.localizedDescription }
    }

    func revealSavedPasswords() {
        do {
            let stored = try savedCredentials()
            if username.isEmpty { username = stored.username }
            revealedLoginPassword = stored.loginPassword
            revealedEncryptionPassword = stored.encryptionPassword
            hidePasswordTask?.cancel()
            hidePasswordTask = Task { @MainActor [weak self] in
                try? await Task.sleep(for: .seconds(30))
                guard !Task.isCancelled else { return }
                self?.hidePasswords()
            }
        } catch WebDAVError.authorizationRequired {
            statusMessage = WebDAVError.authorizationRequired.localizedDescription
        } catch { errorMessage = error.localizedDescription }
    }

    func hidePasswords() {
        hidePasswordTask?.cancel()
        hidePasswordTask = nil
        revealedLoginPassword = nil
        revealedEncryptionPassword = nil
    }

    func refreshOutbox() {
        Task {
            do {
                try await repository?.pruneExpiredTombstones()
                outboxEntries = try await repository?.listSyncOutbox() ?? []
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
        // 连接测试只验证 WebDAV 登录，不依赖快照密码，也不保存表单。
        perform(requiresEncryptionPassword: false) { roots, secrets in
            let (_, root) = try await self.withFallback(roots: roots, secrets: secrets) {
                try await $0.test(rootURL: $1)
            }
            self.statusMessage = "连接成功：\(root.absoluteString)"
        }
    }

    func uploadSnapshot() {
        perform { roots, secrets in
            guard let repository = self.repository else { throw WebDAVError.missingCredentials }
            // 不得用另一任务刚刚确认的新版本，授权覆盖当前任务已经读取的旧快照。
            let revision = Self.configurationRevision
            let confirmed = self.defaults.dictionary(forKey: self.versionKey) as? [String: String]
            try await repository.pruneExpiredTombstones()
            let uploadedIDs = try await repository.listSyncOutbox().filter { $0.status == "PENDING" }.map(\.id)
            let snapshot = try await self.makeLocalSnapshot()
            guard !snapshot.accounts.isEmpty || !snapshot.deletedOtpTombstones.isEmpty ||
                    snapshot.vault != .empty else { throw WebDAVError.emptySnapshot }
            let document = try await self.bridge.encryptInBackground(
                payloadJSON: try Self.jsonString(snapshot), password: secrets.encryptionPassword
            )
            let now = UInt64(Date().timeIntervalSince1970)
            let manifest = try self.bridge.createWebDAVManifest(
                deviceID: self.deviceID, appVersion: "0.1.0",
                accountCount: UInt64(snapshot.accounts.count),
                vaultLoginCount: UInt64(snapshot.vault.logins.count),
                updatedAtEpochSeconds: now
            )
            do {
                let (etag, root) = try await self.withFallback(roots: roots, secrets: secrets) { client, url in
                    guard revision == Self.configurationRevision else { throw WebDAVError.stalePreview }
                    let sameTarget = confirmed?["root"] == url.absoluteString && confirmed?["username"] == secrets.username
                    return try await client.upload(
                        rootURL: url,
                        backup: Data(document.utf8),
                        manifest: Data(manifest.utf8),
                        expectedETag: sameTarget ? confirmed?["etag"] : nil
                    )
                }
                guard revision == Self.configurationRevision else { throw WebDAVError.stalePreview }
                self.defaults.removeObject(forKey: "webdav.versionWarning")
                self.defaults.set(["root": root.absoluteString, "username": secrets.username, "etag": etag],
                                  forKey: self.versionKey)
                self.defaults.set(now, forKey: "webdav.lastSyncedAt")
                try await repository.markSyncSucceeded(uploadedIDs: uploadedIDs)
                self.refreshOutbox()
                self.statusMessage = "已上传加密快照：\(root.absoluteString)"
            } catch {
                guard revision == Self.configurationRevision else { throw WebDAVError.stalePreview }
                try Task.checkCancellation()
                // 自动上传没有可见窗口，仍需在同步设置中提示用户先合并。
                if let versionError = error as? WebDAVError {
                    switch versionError {
                    case .remoteChanged, .missingStrongETag:
                        self.defaults.set(versionError.localizedDescription, forKey: "webdav.versionWarning")
                    default: break
                    }
                }
                try? await repository.markSyncFailed(error.localizedDescription, attemptedIDs: uploadedIDs)
                self.refreshOutbox()
                throw error
            }
        }
    }

    func downloadSnapshot() {
        perform { roots, secrets in
            self.clearPendingMerge()
            let revision = Self.configurationRevision
            let (download, root) = try await self.withFallback(roots: roots, secrets: secrets) {
                try await $0.downloadBackup(rootURL: $1)
            }
            guard let document = String(data: download.data, encoding: .utf8) else {
                throw WebDAVError.invalidResponse
            }
            let payloadJSON = try await self.bridge.decryptInBackground(
                documentJSON: document, password: secrets.encryptionPassword
            )
            try await self.prepareRemoteSnapshot(payloadJSON, source: "WebDAV 加密快照")
            guard revision == Self.configurationRevision else {
                self.clearPendingMerge()
                throw WebDAVError.stalePreview
            }
            // 预览、取消或恢复失败都不授予覆盖远端快照的权限。
            self.pendingConfigurationRevision = revision
            self.pendingVersion = ["root": root.absoluteString, "username": secrets.username, "etag": download.etag ?? ""]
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
        guard !isWorking, let pendingSnapshot, let pendingLocalSnapshotJSON, let restoreRepository else { return }
        isWorking = true
        statusMessage = nil
        errorMessage = nil
        operationTask = Task {
            defer { isWorking = false }
            guard !Task.isCancelled else { return }
            do {
                let original = try JSONDecoder().decode(SyncSnapshot.self, from: Data(pendingLocalSnapshotJSON.utf8))
                guard try await makeLocalSnapshot() == original else { throw WebDAVError.stalePreview }
                if let pendingVersion {
                    let roots = try normalizedRoots()
                    // 预览期间不能编辑连接表单。用下载时的配置版本和账号校验来源，恢复时不再读取密码。
                    guard pendingConfigurationRevision == Self.configurationRevision,
                          roots.contains(where: { $0.absoluteString == pendingVersion["root"] }),
                          username.isEmpty || username == pendingVersion["username"] else { throw WebDAVError.stalePreview }
                }
                try Task.checkCancellation()
                try await restoreRepository.replaceAtomically(with: pendingSnapshot)
                if let pendingVersion {
                    if pendingVersion["etag"]?.isEmpty == false {
                        defaults.removeObject(forKey: "webdav.versionWarning")
                    } else {
                        defaults.set(WebDAVError.missingStrongETag.localizedDescription, forKey: "webdav.versionWarning")
                    }
                    defaults.set(pendingVersion, forKey: versionKey)
                    defaults.set(UInt64(Date().timeIntervalSince1970), forKey: "webdav.lastSyncedAt")
                }
                // 拉取合并并未上传本机修改，仍由下一次成功上传确认待同步任务。
                refreshOutbox()
                statusMessage = "远端合并快照已原子恢复到本地"
                clearPendingMerge()
                NotificationCenter.default.post(name: .syncSnapshotApplied, object: nil)
            } catch {
                if !Task.isCancelled { errorMessage = error.localizedDescription }
            }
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
        performInternal { root, secrets in
            // 切换服务器后不能把新凭据发送给上一次列目录时缓存的地址。
            guard self.plaintextBackupDirectories.contains(directory),
                  root.appendingPathComponent(directory.name) == directory.url else {
                throw WebDAVError.staleDirectory
            }
            self.clearPendingMerge()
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
        try VaultBackupLogin.validateLinksForRestore(remote.vault.logins)
        let local = try await makeLocalSnapshot()
        try Task.checkCancellation()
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
        try Task.checkCancellation()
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
        plaintextBackupDirectories = []
        do {
            let directories = try await client(secrets).listBackupDirectories(rootURL: root)
            guard !Task.isCancelled, try normalizedInternalRoot() == root else { return }
            plaintextBackupDirectories = directories
            statusMessage = "找到 \(plaintextBackupDirectories.count) 个内网明文备份"
        } catch {
            if !Task.isCancelled { errorMessage = error.localizedDescription }
        }
    }

    func clearPendingMerge() {
        pendingSnapshot = nil
        conflicts = []
        conflictChoices = [:]
        pendingLocalSnapshotJSON = nil
        pendingRemoteSnapshotJSON = nil
        pendingVersion = nil
        pendingConfigurationRevision = nil
    }

    private func perform(
        requiresEncryptionPassword: Bool = true,
        _ operation: @escaping ([URL], WebDAVSecrets) async throws -> Void
    ) {
        guard !isWorking else { return }
        isWorking = true
        statusMessage = nil
        errorMessage = nil
        operationTask = Task {
            defer { isWorking = false }
            guard !Task.isCancelled else { return }
            do {
                try await operation(try normalizedRoots(), try resolvedSecrets(requiresEncryptionPassword: requiresEncryptionPassword))
            } catch WebDAVError.authorizationRequired {
                // 连接设置已显示授权入口，不再叠加一个“操作失败”弹窗。
                statusMessage = WebDAVError.authorizationRequired.localizedDescription
            } catch {
                if !Task.isCancelled { errorMessage = Self.describe(error) }
            }
        }
    }

    private func performInternal(
        _ operation: @escaping (URL, WebDAVSecrets) async throws -> Void
    ) {
        guard !isWorking else { return }
        isWorking = true
        statusMessage = nil
        errorMessage = nil
        operationTask = Task {
            defer { isWorking = false }
            guard !Task.isCancelled else { return }
            do {
                guard let root = try normalizedInternalRoot() else {
                    throw WebDAVError.missingInternalURL
                }
                try await operation(root, try resolvedSecrets(requiresEncryptionPassword: false))
            } catch WebDAVError.authorizationRequired {
                // 连接设置已显示授权入口，不再叠加一个“操作失败”弹窗。
                statusMessage = WebDAVError.authorizationRequired.localizedDescription
            } catch {
                if !Task.isCancelled { errorMessage = Self.describe(error) }
            }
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

    private func savedCredentials(allowInteraction: Bool = false) throws -> WebDAVSecrets {
        let stored: WebDAVSecrets
        do {
            stored = try credentialStore.load(allowInteraction: allowInteraction && !automaticSync)
        } catch SecureStorageError.keychain {
            defaults.set(true, forKey: "webdav.authorizationRequired")
            throw WebDAVError.authorizationRequired
        } catch SecureStorageError.credentialVerificationFailed {
            defaults.set(true, forKey: "webdav.authorizationRequired")
            throw SecureStorageError.credentialVerificationFailed
        }
        defaults.removeObject(forKey: "webdav.authorizationRequired")
        guard !stored.username.isEmpty, !stored.loginPassword.isEmpty, !stored.encryptionPassword.isEmpty else {
            // 旧版没有合并凭据，需要填写密码，不重复发起系统授权。
            requiresCredentialReentry = true
            defaults.set(true, forKey: "webdav.credentialsMissing")
            defaults.removeObject(forKey: "webdav.credentialsSaved")
            throw WebDAVError.missingCredentials
        }
        defaults.set(true, forKey: "webdav.credentialsSaved")
        defaults.removeObject(forKey: "webdav.credentialsMissing")
        requiresCredentialReentry = false
        return stored
    }

    private func resolvedSecrets(requiresEncryptionPassword: Bool = true) throws -> WebDAVSecrets {
        if !username.isEmpty && !loginPassword.isEmpty && (!requiresEncryptionPassword || !encryptionPassword.isEmpty) {
            return WebDAVSecrets(username: username, loginPassword: loginPassword, encryptionPassword: encryptionPassword)
        }
        let stored = try savedCredentials()
        return WebDAVSecrets(
            username: username.isEmpty ? stored.username : username,
            loginPassword: loginPassword.isEmpty ? stored.loginPassword : loginPassword,
            encryptionPassword: encryptionPassword.isEmpty ? stored.encryptionPassword : encryptionPassword
        )
    }

    private func withFallback<Value>(
        roots: [URL],
        secrets: WebDAVSecrets,
        operation: (WebDAVClient, URL) async throws -> Value
    ) async throws -> (Value, URL) {
        var failures: [String] = []
        for root in roots {
            try Task.checkCancellation()
            do {
                return (try await operation(client(secrets), root), root)
            } catch {
                try Task.checkCancellation()
                // 版本冲突不能通过切换地址绕过。
                if let versionError = error as? WebDAVError {
                    switch versionError {
                    case .remoteChanged, .missingStrongETag, .stalePreview: throw versionError
                    default: break
                    }
                }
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
