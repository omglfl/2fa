import AppKit
import Combine
import Foundation
import TwoFaCoreBridge
import TwoFaSecureStorage
import UniformTypeIdentifiers

// 本地备份和 WebDAV 都需要多轮密码派生，不能阻塞主线程上的输入与验证码刷新。
extension TwoFaCoreBridge {
    func encryptInBackground(payloadJSON: String, password: String) async throws -> String {
        try await Task.detached(priority: Task.currentPriority) {
            try encodeEncryptedBackup(payloadJSON: payloadJSON, password: password)
        }.value
    }

    func decryptInBackground(documentJSON: String, password: String) async throws -> String {
        try await Task.detached(priority: Task.currentPriority) {
            try decodeEncryptedBackup(documentJSON: documentJSON, password: password)
        }.value
    }
}

struct BackupImportPreview: Identifiable {
    let id = UUID()
    let source: String
    let accounts: [CoreOtpAccount]
    let vault: VaultBackupSnapshot
    let skippedCount: Int
}

@MainActor
final class BackupViewModel: ObservableObject {
    @Published var password = ""
    @Published var passwordConfirmation = ""
    @Published var importPassword = ""
    @Published var importFileName: String?
    @Published var pendingEncryptedDocument: String?
    @Published var preview: BackupImportPreview?
    @Published var statusMessage: String?
    @Published var errorMessage: String?
    @Published var isWorking = false

    private let bridge = TwoFaCoreBridge()
    private var operationTask: Task<Void, Never>?
    private var lockObserver: AnyCancellable?
    private var repository: EncryptedOtpAccountRepository?
    private var vaultRepository: EncryptedVaultRepository?
    private var atomicRestoreRepository: AtomicRestoreRepository?

    init() {
        // 关闭页面的动画可能晚于锁定，立即丢弃密码与待导入的明文，并禁止旧任务继续写入。
        lockObserver = NotificationCenter.default.publisher(for: .libraryDidLock).sink { [weak self] _ in
            guard let self else { return }
            self.operationTask?.cancel()
            self.password = ""
            self.passwordConfirmation = ""
            self.importPassword = ""
            self.pendingEncryptedDocument = nil
            self.preview = nil
            self.importFileName = nil
            self.errorMessage = nil
        }
        do {
            repository = try EncryptedOtpAccountRepository()
            vaultRepository = try EncryptedVaultRepository()
            atomicRestoreRepository = try AtomicRestoreRepository()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    // 和共享 core 一致，按 UTF-8 字节数校验新密码。
    var passwordTooShort: Bool { password.utf8.count < 8 }

    private func perform(_ operation: @escaping @MainActor () async throws -> Void) {
        guard !isWorking else { return }
        isWorking = true
        statusMessage = nil
        errorMessage = nil
        operationTask = Task {
            defer { isWorking = false }
            guard !Task.isCancelled else { return }
            do {
                try await operation()
            } catch {
                if !Task.isCancelled { errorMessage = error.localizedDescription }
            }
        }
    }

    func exportEncrypted() {
        guard !passwordTooShort else { errorMessage = "备份密码至少需要 8 个字节"; return }
        guard password == passwordConfirmation else { errorMessage = "两次输入的密码不一致"; return }
        perform {
            guard let destination = await self.saveURL(defaultName: "2fa-backup.json") else { return }
            let payload = try await self.exportPayload()
            let document = try await self.bridge.encryptInBackground(
                payloadJSON: try Self.encode(payload), password: self.password
            )
            try Task.checkCancellation()
            try Data(document.utf8).write(to: destination, options: .atomic)
            self.password = ""
            self.passwordConfirmation = ""
            self.statusMessage = Self.exportMessage(payload)
        }
    }

    func exportPlaintext() {
        perform {
            guard let destination = await self.saveURL(defaultName: "2fa-backup-plaintext.json") else { return }
            let payload = try await self.exportPayload()
            try Task.checkCancellation()
            try Self.prettyEncoder.encode(PlaintextBackupDocument(payload: payload))
                .write(to: destination, options: .atomic)
            self.statusMessage = Self.exportMessage(payload)
        }
    }

    func chooseImportFile() {
        perform {
            let panel = NSOpenPanel()
            panel.title = "导入 2FA 备份"
            panel.allowedContentTypes = [.json, .plainText]
            panel.allowsMultipleSelection = false
            guard let url = await panel.selectURL() else { return }
            // 先撤销旧文件的预览，避免新文件读取失败后误导入上一份备份。
            self.pendingEncryptedDocument = nil
            self.importPassword = ""
            self.preview = nil
            self.importFileName = nil
            let (text, encrypted) = try await Task.detached(priority: .userInitiated) {
                let text = try String(contentsOf: url, encoding: .utf8)
                return (text, TwoFaCoreBridge.isEncryptedDocument(text))
            }.value
            try Task.checkCancellation()
            self.importFileName = url.lastPathComponent
            if encrypted {
                self.pendingEncryptedDocument = text
                return
            }
            let decoded = try await Task.detached(priority: .userInitiated) { [bridge = self.bridge] in
                try bridge.decodePlaintextImport(text)
            }.value
            try Task.checkCancellation()
            // 完整快照必须整体解析，密码库异常时禁止降级成仅导入 OTP。
            let payload: BackupPayload
            if let snapshot = decoded.snapshotJSON {
                payload = try JSONDecoder().decode(BackupPayload.self, from: Data(snapshot.utf8))
            } else {
                payload = BackupPayload(accounts: decoded.accounts, vault: .empty)
            }
            try await self.preparePreview(payload: payload, source: decoded.format)
        }
    }

    func decryptPendingImport() {
        guard let document = pendingEncryptedDocument else { return }
        guard !importPassword.isEmpty else { errorMessage = "请输入备份密码"; return }
        perform {
            let payloadJSON = try await self.bridge.decryptInBackground(
                documentJSON: document, password: self.importPassword
            )
            try Task.checkCancellation()
            let payload = try JSONDecoder().decode(BackupPayload.self, from: Data(payloadJSON.utf8))
            try await self.preparePreview(payload: payload, source: "加密 JSON")
            self.pendingEncryptedDocument = nil
            self.importPassword = ""
        }
    }

    func commitImport() {
        guard let preview, !preview.accounts.isEmpty || !preview.vault.isEmpty else { return }
        perform {
            guard let repository = self.atomicRestoreRepository else { throw BackupError.repositoryUnavailable }
            try await repository.importAtomically(accounts: preview.accounts, vault: preview.vault)
            self.statusMessage = "已导入 \(preview.accounts.count) 个 OTP 账号和 \(preview.vault.logins.count) 个密码登录项"
            self.preview = nil
            self.importFileName = nil
            NotificationCenter.default.post(name: .syncSnapshotApplied, object: nil)
        }
    }

    private func exportPayload() async throws -> BackupPayload {
        let accounts = try await requiredRepository().exportAccounts()
        let vault = try await requiredVaultRepository().exportSnapshot()
        try Task.checkCancellation()
        guard !accounts.isEmpty || !vault.isEmpty else { throw BackupError.noData }
        return BackupPayload(accounts: accounts, vault: vault)
    }

    private func preparePreview(payload: BackupPayload, source: String) async throws {
        guard !payload.accounts.isEmpty || !payload.vault.isEmpty else {
            throw BackupError.noImportableData
        }
        try VaultBackupLogin.validateLinksForRestore(payload.vault.logins)
        let existing = try await requiredRepository().exportAccounts()
        let existingVault = try await requiredVaultRepository().exportSnapshot()
        try Task.checkCancellation()
        let now = ISO8601DateFormatter().string(from: Date())

        var accountsBySignature = Dictionary(
            existing.map { (Self.signature($0), $0.id) }, uniquingKeysWith: { first, _ in first }
        )
        var usedAccountIDs = Set(existing.map(\.id))
        var accountIDMap: [String: String] = [:]
        var accounts: [CoreOtpAccount] = []
        var skipped = 0
        for account in payload.accounts {
            let signature = Self.signature(account)
            if let existingID = accountsBySignature[signature] {
                accountIDMap[account.id] = existingID
                skipped += 1
                continue
            }
            let id = usedAccountIDs.insert(account.id).inserted ? account.id : UUID().uuidString
            accountIDMap[account.id] = id
            accountsBySignature[signature] = id
            accounts.append(account.copyForImport(
                id: id, sortIndex: existing.count + accounts.count, timestamp: now
            ))
        }

        var groupIDs = Set(existingVault.groups.map(\.id))
        var groupIDMap: [String: String] = [:]
        var groups: [VaultBackupGroup] = []
        for group in payload.vault.groups {
            // 同名分组可有不同 ID，不能把其中的密码合并到另一个分组。
            if groupIDs.contains(group.id) {
                groupIDMap[group.id] = group.id
                skipped += 1
                continue
            }
            let id = group.id
            groupIDs.insert(id)
            groupIDMap[group.id] = id
            groups.append(VaultBackupGroup(
                id: id, name: group.name, sortIndex: existingVault.groups.count + groups.count,
                createdAt: group.createdAt, updatedAt: now
            ))
        }

        var urlIDs = Set(existingVault.urls.map(\.id))
        var urlSignatures = Set(existingVault.urls.map {
            Self.urlSignature(groupID: $0.groupID, url: $0.url)
        })
        var urls: [VaultBackupURL] = []
        for url in payload.vault.urls {
            guard let groupID = groupIDMap[url.groupID] else { skipped += 1; continue }
            guard urlSignatures.insert(
                Self.urlSignature(groupID: groupID, url: url.url)
            ).inserted else { skipped += 1; continue }
            let id = urlIDs.insert(url.id).inserted ? url.id : UUID().uuidString
            urls.append(VaultBackupURL(
                id: id, groupID: groupID, label: url.label, url: url.url, sortIndex: url.sortIndex
            ))
        }

        var loginIDs = Set(existingVault.logins.map(\.id))
        var loginSignatures = Set(existingVault.logins.map(Self.loginSignature))
        var logins: [VaultBackupLogin] = []
        for login in payload.vault.logins {
            guard let groupID = groupIDMap[login.groupID] else { skipped += 1; continue }
            let id = loginIDs.insert(login.id).inserted ? login.id : UUID().uuidString
            let mapped = VaultBackupLogin(
                id: id, groupID: groupID, title: login.title, username: login.username,
                password: login.password, note: login.note,
                linkedOtpAccountIDs: login.linkedOtpAccountIDs.compactMap { accountIDMap[$0] },
                sortIndex: login.sortIndex, createdAt: login.createdAt, updatedAt: now
            )
            guard loginSignatures.insert(Self.loginSignature(mapped)).inserted else {
                skipped += 1
                continue
            }
            logins.append(mapped)
        }

        preview = BackupImportPreview(
            source: source, accounts: accounts,
            vault: VaultBackupSnapshot(groups: groups, urls: urls, logins: logins),
            skippedCount: skipped
        )
    }

    private func requiredRepository() throws -> EncryptedOtpAccountRepository {
        guard let repository else { throw BackupError.repositoryUnavailable }
        return repository
    }

    private func requiredVaultRepository() throws -> EncryptedVaultRepository {
        guard let vaultRepository else { throw BackupError.repositoryUnavailable }
        return vaultRepository
    }

    private func saveURL(defaultName: String) async -> URL? {
        let panel = NSSavePanel()
        panel.title = "导出 2FA 备份"
        panel.nameFieldStringValue = defaultName
        panel.allowedContentTypes = [.json]
        return await panel.selectURL()
    }

    private static func signature(_ account: CoreOtpAccount) -> String {
        "\(account.issuer.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())\u{0}"
            + "\(account.accountName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())\u{0}"
            + account.secretBase32.uppercased()
    }

    private static func urlSignature(groupID: String, url: String) -> String {
        "\(groupID)\u{0}\(url.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())"
    }

    private static func loginSignature(_ login: VaultBackupLogin) -> String {
        "\(login.groupID)\u{0}\(login.title.lowercased())\u{0}"
            + "\(login.username.lowercased())\u{0}\(login.password)"
    }

    private static func encode<T: Encodable>(_ value: T) throws -> String {
        let data = try JSONEncoder().encode(value)
        guard let text = String(data: data, encoding: .utf8) else {
            throw BackupError.invalidEncoding
        }
        return text
    }

    private static func exportMessage(_ payload: BackupPayload) -> String {
        "已导出 \(payload.accounts.count) 个 OTP 账号和 \(payload.vault.logins.count) 个密码登录项"
    }

    private static let prettyEncoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()
}

private struct BackupPayload: Codable {
    // Rust 通过 schema_version 区分完整备份和仅含 OTP 的备份。
    let schemaVersion: Int
    let accounts: [CoreOtpAccount]
    let vault: VaultBackupSnapshot
    let exportedBy: ExportedBy?

    init(accounts: [CoreOtpAccount], vault: VaultBackupSnapshot) {
        schemaVersion = 1
        self.accounts = accounts
        self.vault = vault
        exportedBy = ExportedBy(platform: "macos", appVersion: "0.1.0")
    }

    enum CodingKeys: String, CodingKey {
        case accounts, vault
        case schemaVersion = "schema_version"
        case exportedBy = "exported_by"
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try values.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 1
        guard schemaVersion == 1 else { throw BackupError.invalidEncoding }
        accounts = try values.decode([CoreOtpAccount].self, forKey: .accounts)
        vault = values.contains(.vault) ? try values.decode(VaultBackupSnapshot.self, forKey: .vault) : .empty
        exportedBy = try values.decodeIfPresent(ExportedBy.self, forKey: .exportedBy)
    }
}

private struct ExportedBy: Codable {
    let platform: String
    let appVersion: String
    enum CodingKeys: String, CodingKey { case platform; case appVersion = "app_version" }
}

private struct PlaintextBackupDocument: Encodable {
    let format = "com.liaofl.2fa.webdav-sync.plaintext"
    let version = 1
    let createdAt = ISO8601DateFormatter().string(from: Date())
    let payload: BackupPayload
    enum CodingKeys: String, CodingKey {
        case format, version, payload
        case createdAt = "created_at"
    }
}

private enum BackupError: LocalizedError {
    case repositoryUnavailable, noData, noImportableData, invalidEncoding

    var errorDescription: String? {
        switch self {
        case .repositoryUnavailable: "安全存储不可用"
        case .noData: "没有可导出的 OTP 或密码库数据"
        case .noImportableData: "文件中没有可导入的 OTP 或密码库数据"
        case .invalidEncoding: "无法编码备份内容"
        }
    }
}

private extension CoreOtpAccount {
    func copyForImport(id: String, sortIndex: Int, timestamp: String) -> CoreOtpAccount {
        CoreOtpAccount(
            id: id, issuer: issuer, accountName: accountName, secretBase32: secretBase32,
            tokenType: tokenType, algorithm: algorithm, digits: digits,
            periodSeconds: periodSeconds, counter: counter, favorite: favorite,
            sortIndex: sortIndex, createdAt: createdAt.isEmpty ? timestamp : createdAt,
            updatedAt: timestamp
        )
    }
}

private extension VaultBackupSnapshot {
    static let empty = VaultBackupSnapshot(groups: [], urls: [], logins: [])
    var isEmpty: Bool { groups.isEmpty && urls.isEmpty && logins.isEmpty }
}
