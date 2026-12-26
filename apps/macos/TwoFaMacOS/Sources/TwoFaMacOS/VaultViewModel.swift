import AppKit
import Combine
import Foundation
import TwoFaSecureStorage

@MainActor
final class VaultViewModel: ObservableObject {
    @Published private(set) var groups: [StoredVaultGroup] = []
    @Published private(set) var deletedGroups: [StoredVaultGroup] = []
    @Published private(set) var urls: [StoredVaultURL] = []
    @Published private(set) var logins: [StoredVaultLoginMetadata] = []
    @Published private(set) var deletedLogins: [StoredVaultLoginMetadata] = []
    @Published var selectedGroupID: String?
    @Published var loginDraft: VaultLoginDraft?
    @Published var urlDraft: VaultURLDraft?
    @Published var searchText = ""
    @Published var errorMessage: String?
    @Published private(set) var copyNotice: String?
    @Published private(set) var isLoading = true
    private var copyTask: Task<Void, Never>?
    private var lockObserver: AnyCancellable?
    private var active = false

    private var repository: EncryptedVaultRepository?

    init() {
        // 锁定通知早于 SwiftUI 移除页面，避免异步读取的密码在剪贴板清理后又被写回。
        lockObserver = NotificationCenter.default.publisher(for: .libraryDidLock).sink { [weak self] _ in
            self?.leave()
        }
        do { repository = try EncryptedVaultRepository() }
        catch { errorMessage = error.localizedDescription }
    }

    func load() {
        active = true
        Task { await refreshAll(); isLoading = false }
    }

    func leave() {
        active = false
        copyTask?.cancel()
        copyTask = nil
        copyNotice = nil
        loginDraft = nil
        urlDraft = nil
    }

    func selectGroup(_ id: String?) {
        guard id != selectedGroupID else { return }
        selectedGroupID = id
        searchText = ""
        urls = []
        logins = []
        deletedLogins = []
        Task { await refreshDetails() }
    }

    func saveGroup(id: String, existing: StoredVaultGroup?, name: String, firstURL: String) async throws {
        guard let repository else { throw VaultUIError.repositoryUnavailable }
        let savedID = try await repository.saveGroup(
            id: id, name: name, sortIndex: existing?.sortIndex ?? groups.count,
            createdAt: existing?.createdAt, firstURL: existing == nil ? firstURL : nil
        )
        if existing == nil {
            selectedGroupID = savedID
            searchText = ""
        }
        await refreshAll()
    }

    func beginNewLogin() {
        guard let groupID = selectedGroupID else { return }
        loginDraft = VaultLoginDraft(groupID: groupID, sortIndex: logins.count)
    }

    func beginNewURL() {
        guard let groupID = selectedGroupID else { return }
        urlDraft = VaultURLDraft(groupID: groupID, sortIndex: (urls.map(\.sortIndex).max() ?? -1) + 1)
    }

    func beginEditingURL(_ url: StoredVaultURL) {
        urlDraft = VaultURLDraft(url: url)
    }

    func saveURL(_ draft: VaultURLDraft) async throws {
        let label = draft.label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let repository, let group = groups.first(where: { $0.id == draft.groupID }) else {
            throw VaultUIError.repositoryUnavailable
        }
        try await repository.saveURL(id: draft.urlID, groupID: draft.groupID,
            label: label.isEmpty ? group.name : label, url: draft.url, sortIndex: draft.sortIndex)
        searchText = ""
        await refreshAll()
    }

    func deleteURL(id: String) { mutate { try await $0.deleteURL(id: id) } }
    func moveLoginToTrash(id: String) { mutate { try await $0.moveLoginToTrash(id: id) } }
    func restoreLogin(id: String) { mutate { try await $0.restoreLogin(id: id) } }
    func permanentlyDeleteLogin(id: String) { mutate { try await $0.permanentlyDeleteLogin(id: id) } }

    var filteredURLs: [StoredVaultURL] {
        guard !searchText.isEmpty else { return urls }
        return urls.filter { $0.label.localizedCaseInsensitiveContains(searchText) || $0.url.localizedCaseInsensitiveContains(searchText) }
    }

    var filteredLogins: [StoredVaultLoginMetadata] {
        guard !searchText.isEmpty else { return logins }
        return logins.filter { $0.title.localizedCaseInsensitiveContains(searchText) || $0.username.localizedCaseInsensitiveContains(searchText) || $0.notes.localizedCaseInsensitiveContains(searchText) }
    }

    func beginEditingLogin(id: String) {
        Task {
            do {
                guard let repository, let login = try await repository.loadLogin(id: id) else {
                    throw VaultUIError.loginNotFound
                }
                guard active, login.groupID == selectedGroupID else { return }
                loginDraft = VaultLoginDraft(login: login)
            } catch { errorMessage = error.localizedDescription }
        }
    }

    func saveLogin(_ draft: VaultLoginDraft) async throws {
        guard let repository else { throw VaultUIError.repositoryUnavailable }
        try await repository.saveLogin(draft.makeLogin())
        searchText = ""
        await refreshAll()
    }

    func copy(_ label: String, value: @escaping @MainActor () async throws -> String) {
        guard active else { return }
        // 连续点击时以后一次为准，慢速读取不能覆盖后来复制的值。
        copyTask?.cancel()
        copyNotice = nil
        copyTask = Task {
            do {
                try Task.checkCancellation()
                let text = try await value()
                guard active, !Task.isCancelled else { return }
                guard ExpiringClipboard.copy(text) else { errorMessage = "无法写入剪贴板"; return }
                copyNotice = "\(label)已复制，30 秒后自动清理"
                try await Task.sleep(for: .seconds(2))
                copyNotice = nil
            } catch {
                if active && !Task.isCancelled { errorMessage = error.localizedDescription }
            }
        }
    }

    func copyPassword(id: String) {
        copy("密码") { [repository] in
            guard let login = try await repository?.loadLogin(id: id) else { throw VaultUIError.loginNotFound }
            return login.password
        }
    }

    func moveGroupToTrash(id: String) { mutate { try await $0.moveGroupToTrash(id: id) } }
    func restoreGroup(id: String) { mutate { try await $0.restoreGroup(id: id) } }
    func permanentlyDeleteGroup(id: String) { mutate { try await $0.permanentlyDeleteGroup(id: id) } }

    private func mutate(_ operation: @escaping (EncryptedVaultRepository) async throws -> Void) {
        Task {
            do {
                guard let repository else { throw VaultUIError.repositoryUnavailable }
                try await operation(repository)
                await refreshAll()
            } catch { errorMessage = error.localizedDescription }
        }
    }

    private func refreshAll() async {
        do {
            guard let repository else { throw VaultUIError.repositoryUnavailable }
            groups = try await repository.listGroups(); deletedGroups = try await repository.listDeletedGroups()
            if selectedGroupID == nil || !groups.contains(where: { $0.id == selectedGroupID }) {
                selectedGroupID = groups.first?.id
            }
            await refreshDetails()
        } catch { errorMessage = error.localizedDescription }
    }

    private func refreshDetails() async {
        guard let selectedGroupID else { urls = []; logins = []; deletedLogins = []; return }
        do {
            // 快速切换分组时只显示最后一次选择的内容，避免上一组的登录项短暂出现在新组中。
            let sites = try await repository?.listURLs(groupID: selectedGroupID) ?? []
            let entries = try await repository?.listLoginMetadata(groupID: selectedGroupID) ?? []
            let deleted = try await repository?.listDeletedLoginMetadata(groupID: selectedGroupID) ?? []
            guard selectedGroupID == self.selectedGroupID else { return }
            urls = sites
            logins = entries
            deletedLogins = deleted
        } catch { errorMessage = error.localizedDescription }
    }
}

struct VaultURLDraft: Identifiable {
    let id = UUID()
    let isNew: Bool
    let urlID: String
    let groupID: String
    let sortIndex: Int
    var label = ""
    var url = ""

    init(groupID: String, sortIndex: Int) {
        isNew = true
        urlID = UUID().uuidString; self.groupID = groupID; self.sortIndex = sortIndex
    }

    init(url: StoredVaultURL) {
        isNew = false
        urlID = url.id; groupID = url.groupID; sortIndex = url.sortIndex
        label = url.label; self.url = url.url
    }
}

struct VaultLoginDraft: Identifiable {
    let isNew: Bool
    let id = UUID(); let loginID: String; let groupID: String; let sortIndex: Int; let createdAt: String
    var title = ""; var username = ""; var password = ""; var notes = ""; var linkedOtpAccountID: String?

    init(groupID: String, sortIndex: Int) {
        isNew = true
        loginID = UUID().uuidString; self.groupID = groupID; self.sortIndex = sortIndex
        createdAt = ISO8601DateFormatter().string(from: Date())
    }
    init(login: StoredVaultLogin) {
        isNew = false
        loginID = login.id; groupID = login.groupID; sortIndex = login.sortIndex; createdAt = login.createdAt
        title = login.title; username = login.username; password = login.password; notes = login.notes
        linkedOtpAccountID = login.linkedOtpAccountID
    }
    func makeLogin() throws -> StoredVaultLogin {
        let cleanTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanUsername = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanTitle.isEmpty, !cleanUsername.isEmpty, !password.isEmpty else { throw VaultUIError.invalidLogin }
        return StoredVaultLogin(id: loginID, groupID: groupID, title: cleanTitle, username: cleanUsername,
            password: password, notes: notes.trimmingCharacters(in: .whitespacesAndNewlines), sortIndex: sortIndex,
            linkedOtpAccountID: linkedOtpAccountID, createdAt: createdAt,
            updatedAt: ISO8601DateFormatter().string(from: Date()))
    }
}

private enum VaultUIError: LocalizedError {
    case repositoryUnavailable, loginNotFound, invalidLogin
    var errorDescription: String? {
        switch self {
        case .repositoryUnavailable: "密码库不可用"
        case .loginNotFound: "登录项不存在"
        case .invalidLogin: "名称、用户名和密码不能为空"
        }
    }
}
