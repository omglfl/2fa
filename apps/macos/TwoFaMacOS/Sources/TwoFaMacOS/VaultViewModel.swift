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

    private var repository: EncryptedVaultRepository?

    init() {
        do { repository = try EncryptedVaultRepository() }
        catch { errorMessage = error.localizedDescription }
    }

    func load() { Task { await refreshAll() } }

    func selectGroup(_ id: String?) {
        selectedGroupID = id
        Task { await refreshDetails() }
    }

    func addGroup(name: String, firstURL: String) {
        Task {
            do {
                guard let repository else { throw VaultUIError.repositoryUnavailable }
                let id = try await repository.saveGroup(name: name, sortIndex: groups.count)
                if !firstURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    try await repository.saveURL(groupID: id, label: name, url: firstURL, sortIndex: 0)
                }
                await refreshAll(); selectGroup(id)
            } catch { errorMessage = error.localizedDescription }
        }
    }

    func renameGroup(_ group: StoredVaultGroup, name: String) {
        Task {
            do {
                _ = try await repository?.saveGroup(
                    id: group.id,
                    name: name,
                    sortIndex: group.sortIndex,
                    createdAt: group.createdAt
                )
                await refreshAll()
            } catch { errorMessage = error.localizedDescription }
        }
    }

    func beginNewLogin() {
        guard let groupID = selectedGroupID else { return }
        loginDraft = VaultLoginDraft(groupID: groupID, sortIndex: logins.count)
    }

    func beginNewURL() {
        guard let groupID = selectedGroupID else { return }
        urlDraft = VaultURLDraft(groupID: groupID, sortIndex: urls.count)
    }

    func beginEditingURL(_ url: StoredVaultURL) {
        urlDraft = VaultURLDraft(url: url)
    }

    func saveURL(_ draft: VaultURLDraft) -> Bool {
        let label = draft.label.trimmingCharacters(in: .whitespacesAndNewlines)
        let value = draft.url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { errorMessage = "网址不能为空"; return false }
        Task {
            do {
                try await repository?.saveURL(id: draft.urlID, groupID: draft.groupID,
                    label: label, url: value, sortIndex: draft.sortIndex)
                await refreshDetails()
            } catch { errorMessage = error.localizedDescription }
        }
        return true
    }

    func deleteURL(id: String) { mutateDetail { try await $0.deleteURL(id: id) } }
    func moveLoginToTrash(id: String) { mutateDetail { try await $0.moveLoginToTrash(id: id) } }
    func restoreLogin(id: String) { mutateDetail { try await $0.restoreLogin(id: id) } }
    func permanentlyDeleteLogin(id: String) { mutateDetail { try await $0.permanentlyDeleteLogin(id: id) } }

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
                loginDraft = VaultLoginDraft(login: login)
            } catch { errorMessage = error.localizedDescription }
        }
    }

    func saveLogin(_ draft: VaultLoginDraft) -> Bool {
        do {
            let login = try draft.makeLogin()
            loginDraft = nil
            Task {
                do { try await repository?.saveLogin(login); await refreshAll(); await refreshDetails() }
                catch { errorMessage = error.localizedDescription }
            }
            return true
        } catch { errorMessage = error.localizedDescription; return false }
    }

    func copyPassword(id: String) {
        Task {
            do {
                guard let password = try await repository?.loadLogin(id: id)?.password else {
                    throw VaultUIError.loginNotFound
                }
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(password, forType: .string)
                Task { @MainActor in
                    try? await Task.sleep(for: .seconds(30))
                    if NSPasteboard.general.string(forType: .string) == password { NSPasteboard.general.clearContents() }
                }
            } catch { errorMessage = error.localizedDescription }
        }
    }

    func moveGroupToTrash(id: String) { mutateGroup { try await $0.moveGroupToTrash(id: id) } }
    func restoreGroup(id: String) { mutateGroup { try await $0.restoreGroup(id: id) } }
    func permanentlyDeleteGroup(id: String) { mutateGroup { try await $0.permanentlyDeleteGroup(id: id) } }

    private func mutateGroup(_ operation: @escaping (EncryptedVaultRepository) async throws -> Void) {
        Task {
            do {
                guard let repository else { throw VaultUIError.repositoryUnavailable }
                try await operation(repository)
                if selectedGroupID != nil && !groups.contains(where: { $0.id == selectedGroupID }) { selectedGroupID = nil }
                await refreshAll(); await refreshDetails()
            } catch { errorMessage = error.localizedDescription }
        }
    }

    private func mutateDetail(_ operation: @escaping (EncryptedVaultRepository) async throws -> Void) {
        Task {
            do {
                guard let repository else { throw VaultUIError.repositoryUnavailable }
                try await operation(repository)
                await refreshAll(); await refreshDetails()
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
            urls = try await repository?.listURLs(groupID: selectedGroupID) ?? []
            logins = try await repository?.listLoginMetadata(groupID: selectedGroupID) ?? []
            deletedLogins = try await repository?.listDeletedLoginMetadata(groupID: selectedGroupID) ?? []
        } catch { errorMessage = error.localizedDescription }
    }
}

struct VaultURLDraft: Identifiable {
    let id = UUID()
    let urlID: String
    let groupID: String
    let sortIndex: Int
    var label = ""
    var url = ""

    init(groupID: String, sortIndex: Int) {
        urlID = UUID().uuidString; self.groupID = groupID; self.sortIndex = sortIndex
    }

    init(url: StoredVaultURL) {
        urlID = url.id; groupID = url.groupID; sortIndex = url.sortIndex
        label = url.label; self.url = url.url
    }
}

struct VaultLoginDraft: Identifiable {
    let id = UUID(); let loginID: String; let groupID: String; let sortIndex: Int; let createdAt: String
    var title = ""; var username = ""; var password = ""; var notes = ""; var linkedOtpAccountID: String?

    init(groupID: String, sortIndex: Int) {
        loginID = UUID().uuidString; self.groupID = groupID; self.sortIndex = sortIndex
        createdAt = ISO8601DateFormatter().string(from: Date())
    }
    init(login: StoredVaultLogin) {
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
