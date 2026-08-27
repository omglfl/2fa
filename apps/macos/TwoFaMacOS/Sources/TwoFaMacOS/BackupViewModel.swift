import AppKit
import Foundation
import TwoFaCoreBridge
import TwoFaSecureStorage
import UniformTypeIdentifiers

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
    @Published var pendingEncryptedDocument: String?
    @Published var preview: BackupImportPreview?
    @Published var statusMessage: String?
    @Published var errorMessage: String?
    @Published var isWorking = false

    private let bridge = TwoFaCoreBridge()
    private var repository: EncryptedOtpAccountRepository?
    private var vaultRepository: EncryptedVaultRepository?
    private var atomicRestoreRepository: AtomicRestoreRepository?

    init() {
        do {
            repository = try EncryptedOtpAccountRepository()
            vaultRepository = try EncryptedVaultRepository()
            atomicRestoreRepository = try AtomicRestoreRepository()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func exportEncrypted() {
        guard !password.isEmpty else { errorMessage = "请输入备份密码"; return }
        guard password == passwordConfirmation else { errorMessage = "两次输入的密码不一致"; return }
        guard let destination = saveURL(defaultName: "2fa-backup.json") else { return }
        isWorking = true
        Task {
            do {
                let payload = try await exportPayload()
                let document = try bridge.encodeEncryptedBackup(
                    payloadJSON: try Self.encode(payload), password: password
                )
                try Data(document.utf8).write(to: destination, options: .atomic)
                password = ""
                passwordConfirmation = ""
                statusMessage = Self.exportMessage(payload)
            } catch {
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    func exportPlaintext() {
        guard let destination = saveURL(defaultName: "2fa-backup-plaintext.json") else { return }
        isWorking = true
        Task {
            do {
                let payload = try await exportPayload()
                try Self.prettyEncoder.encode(PlaintextBackupDocument(payload: payload))
                    .write(to: destination, options: .atomic)
                statusMessage = Self.exportMessage(payload)
            } catch {
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    func chooseImportFile() {
        let panel = NSOpenPanel()
        panel.title = "导入 2FA 备份"
        panel.allowedContentTypes = [.json, .plainText]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let text = try String(contentsOf: url, encoding: .utf8)
            if Self.isEncryptedDocument(text) {
                pendingEncryptedDocument = text
                importPassword = ""
                preview = nil
            } else {
                preparePlaintext(text)
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func decryptPendingImport() {
        guard let document = pendingEncryptedDocument else { return }
        guard !importPassword.isEmpty else { errorMessage = "请输入备份密码"; return }
        isWorking = true
        Task {
            do {
                let payloadJSON = try bridge.decodeEncryptedBackup(
                    documentJSON: document, password: importPassword
                )
                let payload = try JSONDecoder().decode(BackupPayload.self, from: Data(payloadJSON.utf8))
                try await preparePreview(payload: payload, source: "加密 JSON")
                pendingEncryptedDocument = nil
                importPassword = ""
            } catch {
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    func commitImport() {
        guard let preview, !preview.accounts.isEmpty || !preview.vault.isEmpty else { return }
        isWorking = true
        Task {
            do {
                guard let atomicRestoreRepository else { throw BackupError.repositoryUnavailable }
                try await atomicRestoreRepository.importAtomically(
                    accounts: preview.accounts, vault: preview.vault
                )
                statusMessage = "已导入 \(preview.accounts.count) 个 OTP 账号和 \(preview.vault.logins.count) 个密码登录项"
                self.preview = nil
                NotificationCenter.default.post(name: .syncSnapshotApplied, object: nil)
            } catch {
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    func prepareDecryptedPayloadJSON(_ payloadJSON: String, source: String) {
        isWorking = true
        Task {
            do {
                let payload = try JSONDecoder().decode(
                    BackupPayload.self, from: Data(payloadJSON.utf8)
                )
                try await preparePreview(payload: payload, source: source)
            } catch {
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    private func preparePlaintext(_ text: String) {
        isWorking = true
        Task {
            do {
                // Rust core 先验证格式；本应用自己的 JSON 再读取可选的密码库快照。
                let decoded = try bridge.decodePlaintextImport(text)
                let ownPayload = try? JSONDecoder().decode(
                    BackupDocumentEnvelope.self, from: Data(text.utf8)
                ).payload
                try await preparePreview(
                    payload: ownPayload ?? BackupPayload(accounts: decoded.accounts, vault: .empty),
                    source: decoded.format
                )
            } catch {
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    private func exportPayload() async throws -> BackupPayload {
        let accounts = try await requiredRepository().exportAccounts()
        let vault = try await requiredVaultRepository().exportSnapshot()
        guard !accounts.isEmpty || !vault.isEmpty else { throw BackupError.noData }
        return BackupPayload(accounts: accounts, vault: vault)
    }

    private func preparePreview(payload: BackupPayload, source: String) async throws {
        guard !payload.accounts.isEmpty || !payload.vault.isEmpty else {
            throw BackupError.noImportableData
        }
        let existing = try await requiredRepository().exportAccounts()
        let existingVault = try await requiredVaultRepository().exportSnapshot()
        let now = ISO8601DateFormatter().string(from: Date())

        var accountsBySignature = Dictionary(
            uniqueKeysWithValues: existing.map { (Self.signature($0), $0.id) }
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
        var groupsByName = Dictionary(uniqueKeysWithValues: existingVault.groups.map {
            ($0.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), $0.id)
        })
        var groupIDMap: [String: String] = [:]
        var groups: [VaultBackupGroup] = []
        for group in payload.vault.groups {
            let key = group.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if let existingID = groupsByName[key] {
                groupIDMap[group.id] = existingID
                skipped += 1
                continue
            }
            let id = groupIDs.insert(group.id).inserted ? group.id : UUID().uuidString
            groupIDMap[group.id] = id
            groupsByName[key] = id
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

    private func saveURL(defaultName: String) -> URL? {
        let panel = NSSavePanel()
        panel.title = "导出 2FA 备份"
        panel.nameFieldStringValue = defaultName
        panel.allowedContentTypes = [.json]
        return panel.runModal() == .OK ? panel.url : nil
    }

    private static func isEncryptedDocument(_ text: String) -> Bool {
        guard let object = try? JSONSerialization.jsonObject(
            with: Data(text.utf8)
        ) as? [String: Any], let format = object["format"] as? String else { return false }
        return format == "com.liaofl.2fa.backup.encrypted"
            || format == "com.liaofl.2fa.webdav-sync.encrypted"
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
    let accounts: [CoreOtpAccount]
    let vault: VaultBackupSnapshot
    let exportedBy: ExportedBy?

    init(accounts: [CoreOtpAccount], vault: VaultBackupSnapshot) {
        self.accounts = accounts
        self.vault = vault
        exportedBy = ExportedBy(platform: "macos", appVersion: "0.1.0")
    }

    enum CodingKeys: String, CodingKey {
        case accounts, vault
        case exportedBy = "exported_by"
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        accounts = try values.decode([CoreOtpAccount].self, forKey: .accounts)
        vault = try values.decodeIfPresent(VaultBackupSnapshot.self, forKey: .vault) ?? .empty
        exportedBy = try values.decodeIfPresent(ExportedBy.self, forKey: .exportedBy)
    }
}

private struct BackupDocumentEnvelope: Decodable {
    let payload: BackupPayload
}

private struct ExportedBy: Codable {
    let platform: String
    let appVersion: String
    enum CodingKeys: String, CodingKey { case platform; case appVersion = "app_version" }
}

private struct PlaintextBackupDocument: Encodable {
    let format = "com.liaofl.2fa.backup.plaintext"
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
