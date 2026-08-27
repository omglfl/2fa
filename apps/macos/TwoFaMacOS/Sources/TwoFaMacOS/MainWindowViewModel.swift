import AppKit
import Combine
import Foundation
import TwoFaCoreBridge
import TwoFaSecureStorage
import UniformTypeIdentifiers

@MainActor
final class MainWindowViewModel: ObservableObject {
    @Published private(set) var accounts: [AccountListEntry] = []
    @Published private(set) var trashedAccounts: [TrashAccountEntry] = []
    @Published private(set) var isLoading = false
    @Published private(set) var isLoadingTrash = false
    @Published var errorMessage: String?
    @Published var editorDraft: AccountEditorDraft?
    @Published var importPreview: OtpImportPreview?
    @Published var qrCodeExport: AccountQRCodeExport?

    private let bridge = TwoFaCoreBridge()
    private var repository: EncryptedOtpAccountRepository?
    private var isUnlocked = false
    private var visibleAccountIDs: Set<String> = []
    private var decryptedAccounts: [String: CoreOtpAccount] = [:]

    func setUnlocked(_ unlocked: Bool) {
        isUnlocked = unlocked
        if unlocked {
            do {
                if repository == nil {
                    repository = try EncryptedOtpAccountRepository()
                }
                loadMetadata()
            } catch {
                errorMessage = error.localizedDescription
            }
        } else {
            visibleAccountIDs.removeAll()
            decryptedAccounts.removeAll()
            accounts.removeAll()
            trashedAccounts.removeAll()
            editorDraft = nil
            importPreview = nil
            qrCodeExport = nil
        }
    }

    func reloadAfterExternalRestore() {
        guard isUnlocked else { return }
        visibleAccountIDs.removeAll()
        decryptedAccounts.removeAll()
        loadMetadata()
    }

    func accountBecameVisible(id: String) {
        guard isUnlocked, visibleAccountIDs.insert(id).inserted else { return }
        loadDecryptedAccount(id: id)
    }

    func accountBecameHidden(id: String) {
        visibleAccountIDs.remove(id)
        decryptedAccounts.removeValue(forKey: id)
        updateEntry(id: id) {
            $0.code = "••• •••"
            $0.secondsRemaining = nil
        }
    }

    func refreshVisibleCodes(at date: Date = Date()) {
        guard isUnlocked else { return }
        for id in visibleAccountIDs {
            guard let account = decryptedAccounts[id] else { continue }
            updateCode(for: account, at: date)
        }
    }

    func copyCode(id: String) {
        guard let code = accounts.first(where: { $0.id == id })?.code,
              !code.contains("•"), !code.isEmpty else { return }
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(code, forType: .string)

        // 只清理由本 App 写入且仍未被用户替换的验证码，避免覆盖后续剪贴板内容。
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(30))
            if NSPasteboard.general.string(forType: .string) == code {
                NSPasteboard.general.clearContents()
            }
        }
    }

    func advanceHOTP(id: String) {
        guard isUnlocked else { return }
        Task {
            do {
                guard let repository else { throw MainWindowError.repositoryUnavailable }
                let account: CoreOtpAccount?
                if let cached = decryptedAccounts[id] {
                    account = cached
                } else {
                    account = try await repository.loadAccount(id: id)
                }
                guard let account, account.tokenType == .hotp, account.counter < UInt64.max else { return }
                let nextCounter = account.counter + 1
                try await repository.updateCounter(id: id, counter: nextCounter)
                guard isUnlocked else { return }
                let updated = account.copy(counter: nextCounter, updatedAt: Self.timestamp())
                decryptedAccounts[id] = updated
                updateEntry(id: id) { $0.counter = nextCounter }
                updateCode(for: updated, at: Date())
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func toggleFavorite(id: String) {
        guard let entry = accounts.first(where: { $0.id == id }) else { return }
        Task {
            do {
                guard let repository else { throw MainWindowError.repositoryUnavailable }
                try await repository.updateFavorite(id: id, favorite: !entry.favorite)
                try await reloadMetadata()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func moveToTrash(id: String) {
        guard isUnlocked else { return }
        Task {
            do {
                guard let repository else { throw MainWindowError.repositoryUnavailable }
                try await repository.moveToTrash(id: id)
                visibleAccountIDs.remove(id)
                decryptedAccounts.removeValue(forKey: id)
                try await reloadMetadata()
                try await reloadTrash()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func loadTrash() {
        guard isUnlocked else { return }
        isLoadingTrash = true
        Task {
            do {
                try await reloadTrash()
            } catch {
                errorMessage = error.localizedDescription
            }
            isLoadingTrash = false
        }
    }

    func restoreFromTrash(ids: Set<String>) {
        guard isUnlocked, !ids.isEmpty else { return }
        Task {
            do {
                guard let repository else { throw MainWindowError.repositoryUnavailable }
                for id in ids {
                    try await repository.restore(id: id)
                }
                try await reloadTrash()
                try await reloadMetadata()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func permanentlyDeleteFromTrash(ids: Set<String>) {
        guard isUnlocked, !ids.isEmpty else { return }
        Task {
            do {
                guard let repository else { throw MainWindowError.repositoryUnavailable }
                for id in ids {
                    try await repository.permanentlyDelete(id: id)
                }
                try await reloadTrash()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func moveAccount(id: String, offset: Int) {
        guard offset == -1 || offset == 1,
              let currentIndex = accounts.firstIndex(where: { $0.id == id }) else { return }
        let group = accounts.indices.filter { accounts[$0].favorite == accounts[currentIndex].favorite }
        guard let position = group.firstIndex(of: currentIndex) else { return }
        let targetPosition = position + offset
        guard group.indices.contains(targetPosition) else { return }

        var reordered = accounts
        reordered.swapAt(currentIndex, group[targetPosition])
        accounts = reordered
        Task {
            do {
                guard let repository else { throw MainWindowError.repositoryUnavailable }
                try await repository.updateSortOrder(ids: reordered.map(\.id))
                try await reloadMetadata()
            } catch {
                errorMessage = error.localizedDescription
                loadMetadata()
            }
        }
    }

    func beginNewAccount() {
        editorDraft = AccountEditorDraft(sortIndex: accounts.count)
    }

    func beginEditingAccount(id: String) {
        guard isUnlocked else { return }
        Task {
            do {
                guard let repository,
                      let account = try await repository.loadAccount(id: id) else {
                    throw MainWindowError.accountNotFound
                }
                guard isUnlocked else { return }
                editorDraft = AccountEditorDraft(account: account)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func prepareAccountQRCode(id: String) {
        guard isUnlocked else { return }
        Task {
            do {
                guard let repository,
                      let account = try await repository.loadAccount(id: id) else {
                    throw MainWindowError.accountNotFound
                }
                guard isUnlocked else { return }
                let uri = try bridge.formatOtpAuthURI(for: account)
                let image = try AccountQRCodeRenderer.render(uri)
                guard isUnlocked else { return }
                qrCodeExport = AccountQRCodeExport(
                    issuer: account.issuer,
                    accountName: account.accountName,
                    image: image
                )
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func clearAccountQRCode() {
        qrCodeExport = nil
    }

    func dismissEditor() {
        editorDraft = nil
    }

    func saveEditor(_ draft: AccountEditorDraft) -> Bool {
        guard isUnlocked else { return false }
        let account: CoreOtpAccount
        do {
            account = try draft.makeAccount()
            _ = try bridge.generateCode(for: account, at: Date())
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
        editorDraft = nil
        Task {
            do {
                guard let repository else { throw MainWindowError.repositoryUnavailable }
                try await repository.save(account)
                try await reloadMetadata()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
        return true
    }

    func importFromClipboard() {
        guard let text = NSPasteboard.general.string(forType: .string) else {
            errorMessage = "剪贴板中没有文本"
            return
        }
        importOtpAuthURI(text)
    }

    func importFromFile() {
        let panel = NSOpenPanel()
        panel.title = "导入 otpauth URI"
        panel.allowedContentTypes = [.plainText]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            importOtpAuthURI(try String(contentsOf: url, encoding: .utf8))
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func importQRCodeFromImage() {
        let panel = NSOpenPanel()
        panel.title = "从图片扫描二维码"
        panel.allowedContentTypes = [.image]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task {
            do {
                let payloads = try await QRCodeImageScanner.scan(url: url)
                guard !payloads.isEmpty else { throw MainWindowError.noQRCode }
                try await prepareQRCodePayloads(payloads)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func prepareQRCodePayload(_ payload: String) {
        Task {
            do {
                try await prepareQRCodePayloads([payload])
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func handleExternalImportURI(_ uri: String) {
        if uri.lowercased().hasPrefix("otpauth-migration://") {
            prepareQRCodePayload(uri)
        } else {
            importOtpAuthURI(uri)
        }
    }

    func commitImport(_ importedAccounts: [CoreOtpAccount]) {
        guard isUnlocked, !importedAccounts.isEmpty else { return }
        importPreview = nil
        Task {
            do {
                guard let repository else { throw MainWindowError.repositoryUnavailable }
                for account in importedAccounts {
                    try await repository.save(account)
                }
                try await reloadMetadata()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func importOtpAuthURI(_ text: String) {
        guard isUnlocked else { return }
        Task {
            do {
                guard let repository else { throw MainWindowError.repositoryUnavailable }
                let uri = text.trimmingCharacters(in: .whitespacesAndNewlines)
                let parsed = try bridge.parseOtpAuthURI(uri)
                let now = Self.timestamp()
                let account = CoreOtpAccount(
                    issuer: parsed.issuer,
                    accountName: parsed.accountName,
                    secretBase32: parsed.secretBase32,
                    tokenType: parsed.tokenType,
                    algorithm: parsed.algorithm,
                    digits: parsed.digits,
                    periodSeconds: parsed.periodSeconds,
                    counter: parsed.counter,
                    sortIndex: accounts.count,
                    createdAt: now,
                    updatedAt: now
                )
                try await repository.save(account)
                try await reloadMetadata()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func prepareQRCodePayloads(_ payloads: [String]) async throws {
        guard isUnlocked, let repository else { throw MainWindowError.repositoryUnavailable }
        var parsedAccounts: [CoreOtpAccount] = []
        for payload in payloads {
            let uri = payload.trimmingCharacters(in: .whitespacesAndNewlines)
            if uri.lowercased().hasPrefix("otpauth-migration://") {
                parsedAccounts.append(contentsOf: try bridge.parseGoogleMigrationURI(uri))
            } else if uri.lowercased().hasPrefix("otpauth://") {
                parsedAccounts.append(try bridge.parseOtpAuthURI(uri))
            }
        }
        guard !parsedAccounts.isEmpty else { throw MainWindowError.unsupportedQRCode }

        let existing = try await repository.listMetadata()
        guard isUnlocked else { return }
        var knownIdentities = Set(existing.map {
            Self.identity(issuer: $0.issuer, accountName: $0.accountName, tokenType: $0.tokenType)
        })
        let now = Self.timestamp()
        var pending: [PendingOtpImport] = []
        for (index, parsed) in parsedAccounts.enumerated() {
            let identity = Self.identity(
                issuer: parsed.issuer,
                accountName: parsed.accountName,
                tokenType: parsed.tokenType
            )
            let duplicate = !knownIdentities.insert(identity).inserted
            let account = CoreOtpAccount(
                issuer: parsed.issuer,
                accountName: parsed.accountName,
                secretBase32: parsed.secretBase32,
                tokenType: parsed.tokenType,
                algorithm: parsed.algorithm,
                digits: parsed.digits,
                periodSeconds: parsed.periodSeconds,
                counter: parsed.counter,
                sortIndex: accounts.count + index,
                createdAt: now,
                updatedAt: now
            )
            pending.append(PendingOtpImport(account: account, isDuplicate: duplicate))
        }
        importPreview = OtpImportPreview(accounts: pending)
    }

    private func loadMetadata() {
        guard isUnlocked else { return }
        isLoading = true
        Task {
            do {
                try await reloadMetadata()
            } catch {
                errorMessage = error.localizedDescription
            }
            isLoading = false
        }
    }

    private func reloadMetadata() async throws {
        guard isUnlocked, let repository else { throw MainWindowError.repositoryUnavailable }
        let metadata = try await repository.listMetadata()
        guard isUnlocked else { return }
        let previous = Dictionary(uniqueKeysWithValues: accounts.map { ($0.id, $0) })
        accounts = metadata.map { item in
            var entry = AccountListEntry(metadata: item)
            if let existing = previous[item.id], visibleAccountIDs.contains(item.id) {
                entry.code = existing.code
                entry.secondsRemaining = existing.secondsRemaining
            }
            return entry
        }
        refreshVisibleCodes()
    }

    private func reloadTrash() async throws {
        guard isUnlocked, let repository else { throw MainWindowError.repositoryUnavailable }
        let metadata = try await repository.listDeletedMetadata()
        guard isUnlocked else { return }
        trashedAccounts = metadata.map(TrashAccountEntry.init)
    }

    private func loadDecryptedAccount(id: String) {
        Task {
            do {
                guard isUnlocked, let repository,
                      let account = try await repository.loadAccount(id: id) else { return }
                guard isUnlocked, visibleAccountIDs.contains(id) else { return }
                decryptedAccounts[id] = account
                updateCode(for: account, at: Date())
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func updateCode(for account: CoreOtpAccount, at date: Date) {
        do {
            let code = try bridge.generateCode(for: account, at: date)
            let remaining = account.tokenType == .hotp
                ? nil
                : try bridge.secondsRemaining(for: account, at: date)
            updateEntry(id: account.id) {
                $0.code = code
                $0.secondsRemaining = remaining
            }
        } catch {
            updateEntry(id: account.id) {
                $0.code = "错误"
                $0.secondsRemaining = nil
            }
        }
    }

    private func updateEntry(id: String, change: (inout AccountListEntry) -> Void) {
        guard let index = accounts.firstIndex(where: { $0.id == id }) else { return }
        change(&accounts[index])
    }

    private static func timestamp() -> String {
        ISO8601DateFormatter().string(from: Date())
    }

    private static func identity(issuer: String, accountName: String, tokenType: CoreOtpType) -> String {
        "\(issuer.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())\u{0}"
            + "\(accountName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())\u{0}"
            + tokenType.rawValue
    }
}

private enum MainWindowError: LocalizedError {
    case repositoryUnavailable
    case accountNotFound
    case noQRCode
    case unsupportedQRCode

    var errorDescription: String? {
        switch self {
        case .repositoryUnavailable: "安全存储不可用"
        case .accountNotFound: "账号不存在或已被删除"
        case .noQRCode: "图片中没有识别到二维码"
        case .unsupportedQRCode: "二维码不是受支持的 otpauth 或 Google Authenticator 迁移格式"
        }
    }
}

private extension CoreOtpAccount {
    func copy(counter: UInt64, updatedAt: String) -> CoreOtpAccount {
        CoreOtpAccount(
            id: id,
            issuer: issuer,
            accountName: accountName,
            secretBase32: secretBase32,
            tokenType: tokenType,
            algorithm: algorithm,
            digits: digits,
            periodSeconds: periodSeconds,
            counter: counter,
            favorite: favorite,
            sortIndex: sortIndex,
            createdAt: createdAt,
            updatedAt: updatedAt
        )
    }
}
