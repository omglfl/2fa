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
    @Published private(set) var copiedID: String?
    @Published var errorMessage: String?
    @Published private(set) var storageError: String?
    private var copyTask: Task<Void, Never>?
    private var copyFeedback: Task<Void, Never>?
    private var advancingIDs: Set<String> = []
    @Published var editorDraft: AccountEditorDraft?
    @Published var importPreview: OtpImportPreview?
    @Published var qrCodeExport: AccountQRCodeExport?

    private let bridge = TwoFaCoreBridge()
    private var repository: EncryptedOtpAccountRepository?
    private var isUnlocked = false
    private var codesHidden = false
    private var presentationTask: Task<Void, Never>?
    private var visibleAccountIDs: Set<String> = []
    private var decryptedAccounts: [String: CoreOtpAccount] = [:]

    func setUnlocked(_ unlocked: Bool) {
        isUnlocked = unlocked
        storageError = nil
        if unlocked {
            do {
                if repository == nil {
                    repository = try EncryptedOtpAccountRepository()
                }
                loadMetadata()
                let defaults = UserDefaults.standard
                var resumeSync = defaults.bool(forKey: "webdav.waitingForUnlock")
                // 登录后后台任务可能早于钥匙串解锁。静默复查上次失败的凭据，不让旧标记永久阻断自动同步。
                if defaults.bool(forKey: "webdav.authorizationRequired") || defaults.bool(forKey: "webdav.credentialsMissing"),
                   let saved = try? WebDAVCredentialStore.shared.load(retryAfterUnlock: true), !saved.username.isEmpty {
                    defaults.removeObject(forKey: "webdav.authorizationRequired")
                    defaults.removeObject(forKey: "webdav.credentialsMissing")
                    defaults.set(true, forKey: "webdav.credentialsSaved")
                    if (defaults.string(forKey: "webdav.username") ?? "").isEmpty {
                        defaults.set(saved.username, forKey: "webdav.username")
                    }
                    resumeSync = true
                }
                if resumeSync {
                    defaults.removeObject(forKey: "webdav.waitingForUnlock")
                    NotificationCenter.default.post(name: Notification.Name("com.liaofl.twofa.syncDataChanged"), object: nil)
                }
            } catch {
                // 钥匙串拒绝访问时不要展示空库，避免逐页创建仓储并重复申请授权。
                storageError = error.localizedDescription
            }
        } else {
            presentationTask?.cancel()
            presentationTask = nil
            errorMessage = nil
            visibleAccountIDs.removeAll()
            decryptedAccounts.removeAll()
            copyTask?.cancel()
            copyFeedback?.cancel()
            copiedID = nil
            accounts.removeAll()
            trashedAccounts.removeAll()
            editorDraft = nil
            importPreview = nil
            qrCodeExport = nil
        }
    }

    func setCodesHidden(_ hidden: Bool) {
        guard codesHidden != hidden else { return }
        codesHidden = hidden
        guard isUnlocked else { return }
        // 切换应用时只遮住验证码，不触发重复解锁。回到前台后重新取当前值，包含 HOTP。
        if hidden {
            clearVisibleCodes()
        } else {
            for id in visibleAccountIDs { loadDecryptedAccount(id: id) }
        }
    }

    private func clearVisibleCodes() {
        decryptedAccounts.removeAll()
        for id in visibleAccountIDs {
            updateEntry(id: id) {
                $0.code = "••• •••"
                $0.secondsRemaining = nil
            }
        }
    }

    func reloadAfterExternalRestore() {
        guard isUnlocked else { return }
        // 同 ID 的恢复不会触发列表重新显示，显式使旧密钥失效并重读可见行。
        copyTask?.cancel()
        clearVisibleCodes()
        loadMetadata()
        for id in visibleAccountIDs { loadDecryptedAccount(id: id) }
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
            // HOTP 仅在加载、修改密钥或递增计数器时变化。
            guard let account = decryptedAccounts[id], account.tokenType != .hotp else { continue }
            updateCode(for: account, at: date)
        }
    }

    func copyCode(id: String) {
        guard isUnlocked, !advancingIDs.contains(id) else { return }
        copyTask?.cancel()
        copyTask = Task {
            do {
                try Task.checkCancellation()
                let code = try await codeForCopy(id: id)
                guard isUnlocked, !Task.isCancelled, !advancingIDs.contains(id) else { return }
                guard ExpiringClipboard.copy(code) else { errorMessage = "无法写入剪贴板"; return }
                copyFeedback?.cancel()
                if let copiedID { updateEntry(id: copiedID) { $0.copied = false } }
                copiedID = id
                updateEntry(id: id) { $0.copied = true }
                copyFeedback = Task { @MainActor [weak self] in
                    try? await Task.sleep(for: .seconds(2))
                    guard !Task.isCancelled else { return }
                    self?.copiedID = nil
                    self?.updateEntry(id: id) { $0.copied = false }
                }
            } catch {
                if isUnlocked && !Task.isCancelled { errorMessage = error.localizedDescription }
            }
        }
    }

    func codeForCopy(id: String) async throws -> String {
        guard isUnlocked, !advancingIDs.contains(id) else { throw MainWindowError.accountNotFound }
        // 点击时重算原始值。快速回车或密码库关联复制可能早于列表加载，按需读取且不缓存隐藏行。
        if let account = decryptedAccounts[id] {
            return try bridge.generateCode(for: account, at: Date())
        }
        guard accounts.contains(where: { $0.id == id }),
              let account = try await repository?.loadAccount(id: id), isUnlocked,
              !advancingIDs.contains(id) else {
            throw MainWindowError.accountNotFound
        }
        return try bridge.generateCode(for: account, at: Date())
    }

    func advanceHOTP(id: String) {
        // 防止同一行连续点击时并发读取旧计数器。
        guard isUnlocked, advancingIDs.insert(id).inserted else { return }
        updateEntry(id: id) { $0.advancing = true }
        Task {
            defer {
                advancingIDs.remove(id)
                updateEntry(id: id) { $0.advancing = false }
            }
            do {
                guard let repository else { throw MainWindowError.repositoryUnavailable }
                let account: CoreOtpAccount?
                if let cached = decryptedAccounts[id] {
                    account = cached
                } else {
                    account = try await repository.loadAccount(id: id)
                }
                guard let account, account.tokenType == .hotp, account.counter < StoredOtpAccountMetadata.maximumCounter else { return }
                let nextCounter = account.counter + 1
                try await repository.updateCounter(id: id, counter: nextCounter)
                guard isUnlocked else { return }
                let updated = account.copy(counter: nextCounter, updatedAt: Self.timestamp())
                updateEntry(id: id) { $0.counter = nextCounter }
                if !codesHidden, visibleAccountIDs.contains(id) {
                    decryptedAccounts[id] = updated
                    updateCode(for: updated, at: Date())
                }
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

    func updateTrash(ids: Set<String>, permanentlyDelete: Bool) {
        guard isUnlocked, !isLoadingTrash, !ids.isEmpty, let repository else { return }
        isLoadingTrash = true
        Task {
            defer { isLoadingTrash = false }
            do {
                if permanentlyDelete {
                    try await repository.permanentlyDelete(ids: ids)
                } else {
                    try await repository.restore(ids: ids)
                }
                guard isUnlocked else { return }
                try await reloadTrash()
                if !permanentlyDelete { try await reloadMetadata() }
            } catch {
                guard isUnlocked else { return }
                try? await reloadTrash()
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

    // 一个窗口只能有一个待展示的编辑器或导入预览。锁定和后续操作都会使旧任务失效。
    private func preparePresentation(_ operation: @escaping @MainActor () async throws -> Void) {
        guard isUnlocked else { return }
        presentationTask?.cancel()
        presentationTask = Task {
            guard !Task.isCancelled, isUnlocked else { return }
            do {
                try await operation()
            } catch {
                if isUnlocked && !Task.isCancelled { errorMessage = error.localizedDescription }
            }
        }
    }

    func beginNewAccount(favorite: Bool = false) {
        guard isUnlocked else { return }
        presentationTask?.cancel()
        var draft = AccountEditorDraft(sortIndex: accounts.count)
        draft.favorite = favorite
        editorDraft = draft
    }

    func beginEditingAccount(id: String) {
        preparePresentation {
            guard let account = try await self.repository?.loadAccount(id: id) else {
                throw MainWindowError.accountNotFound
            }
            try Task.checkCancellation()
            self.editorDraft = AccountEditorDraft(account: account)
        }
    }

    func prepareAccountQRCode(id: String) {
        preparePresentation {
            guard let account = try await self.repository?.loadAccount(id: id) else {
                throw MainWindowError.accountNotFound
            }
            try Task.checkCancellation()
            let uri = try self.bridge.formatOtpAuthURI(for: account)
            let image = try AccountQRCodeRenderer.render(uri)
            self.qrCodeExport = AccountQRCodeExport(issuer: account.issuer, accountName: account.accountName, image: image)
        }
    }

    func clearAccountQRCode() {
        qrCodeExport = nil
    }

    func dismissEditor() {
        editorDraft = nil
    }

    func saveEditor(_ draft: AccountEditorDraft) async throws {
        guard isUnlocked, let repository else { throw MainWindowError.repositoryUnavailable }
        let account = try draft.makeAccount()
        do {
            _ = try bridge.generateCode(for: account, at: Date())
        } catch {
            throw MainWindowError.invalidConfiguration
        }
        try await repository.save(account)
        guard isUnlocked, !Task.isCancelled else { return }
        // 编辑可见行后立即换用新配置，避免仍复制旧密钥生成的验证码。
        if !codesHidden, visibleAccountIDs.contains(account.id) {
            decryptedAccounts[account.id] = account
            updateCode(for: account, at: Date())
        }
        loadMetadata()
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
        preparePresentation {
            guard let url = await panel.selectURL() else { return }
            try Task.checkCancellation()
            let text = try await Task.detached(priority: .userInitiated) {
                try String(contentsOf: url, encoding: .utf8)
            }.value
            try await self.prepareImportPreview(text)
        }
    }

    func importQRCodeFromImage() {
        let panel = NSOpenPanel()
        panel.title = "从图片扫描二维码"
        panel.allowedContentTypes = [.image]
        panel.allowsMultipleSelection = false
        preparePresentation {
            guard let url = await panel.selectURL() else { return }
            try Task.checkCancellation()
            let payloads = try await QRCodeImageScanner.scan(url: url)
            guard !payloads.isEmpty else { throw MainWindowError.noQRCode }
            try await self.prepareQRCodePayloads(payloads)
        }
    }

    func prepareQRCodePayload(_ payload: String) {
        preparePresentation { try await self.prepareQRCodePayloads([payload]) }
    }

    func commitImport(_ importedAccounts: [CoreOtpAccount]) async throws {
        guard isUnlocked, let repository, !importedAccounts.isEmpty else { throw MainWindowError.repositoryUnavailable }
        try await repository.importAccounts(importedAccounts)
        if isUnlocked { loadMetadata() }
    }

    func importOtpAuthURI(_ text: String) {
        preparePresentation { try await self.prepareImportPreview(text) }
    }

    private func prepareQRCodePayloads(_ payloads: [String]) async throws {
        // 一张图片可能含有普通网页二维码，忽略无关内容后再交给共享解析器。
        let supported = payloads.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter {
            $0.lowercased().hasPrefix("otpauth://") || $0.lowercased().hasPrefix("otpauth-migration://")
        }
        guard !supported.isEmpty else { throw MainWindowError.unsupportedQRCode }
        try await prepareImportPreview(supported.joined(separator: "\n"))
    }

    private func prepareImportPreview(_ text: String) async throws {
        guard isUnlocked, !Task.isCancelled, let repository else { return }
        // 侧栏导入只接收 URI 文本，完整备份必须走“备份与恢复”，不能丢弃密码库数据。
        let decoded = try await Task.detached(priority: .userInitiated) { [bridge] in
            do {
                return try bridge.decodePlaintextImport(text)
            } catch TwoFaCoreError.core(code: "unsupported_plaintext_format"),
                    TwoFaCoreError.core(code: "unsupported_backup_format") {
                throw MainWindowError.unsupportedImport
            }
        }.value
        guard isUnlocked, !Task.isCancelled else { return }
        guard decoded.format == "OTPAUTH_TEXT", !decoded.accounts.isEmpty else {
            throw MainWindowError.unsupportedImport
        }
        let duplicates = try await repository.duplicateImportIndices(in: decoded.accounts)
        guard isUnlocked, !Task.isCancelled else { return }
        let now = Self.timestamp()
        let pending = decoded.accounts.enumerated().map { index, parsed in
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
            return PendingOtpImport(account: account, isDuplicate: duplicates.contains(index))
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
                entry.advancing = advancingIDs.contains(item.id)
                entry.copied = copiedID == item.id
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
                guard isUnlocked, !codesHidden, let repository,
                      let account = try await repository.loadAccount(id: id) else { return }
                guard isUnlocked, !codesHidden, visibleAccountIDs.contains(id) else { return }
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
        var entry = accounts[index]
        change(&entry)
        if accounts[index] != entry { accounts[index] = entry }
    }

    private static func timestamp() -> String {
        ISO8601DateFormatter().string(from: Date())
    }
}

private enum MainWindowError: LocalizedError {
    case repositoryUnavailable
    case accountNotFound
    case noQRCode
    case unsupportedImport
    case unsupportedQRCode
    case invalidConfiguration

    var errorDescription: String? {
        switch self {
        case .repositoryUnavailable: "安全存储不可用"
        case .accountNotFound: "账号不存在或已被删除"
        case .noQRCode: "图片中没有识别到二维码"
        case .invalidConfiguration: "无法生成验证码，请核对 Base32 密钥和验证码设置。"
        case .unsupportedImport: "请每行提供一个 otpauth:// 或 otpauth-migration:// 链接。JSON 文件请通过“备份与恢复”导入。"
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
