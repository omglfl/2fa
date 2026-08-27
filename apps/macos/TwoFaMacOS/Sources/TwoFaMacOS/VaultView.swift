import SwiftUI
import TwoFaSecureStorage

struct VaultView: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model = VaultViewModel()
    @State private var showsDeleted = false
    @State private var showsGroupEditor = false
    @State private var groupName = ""
    @State private var firstURL = ""
    @State private var editingGroup: StoredVaultGroup?
    @State private var pendingDelete: StoredVaultGroup?
    @State private var pendingPermanentDelete: StoredVaultGroup?
    @State private var pendingLoginDelete: StoredVaultLoginMetadata?
    let otpAccounts: [AccountListEntry]
    let authenticate: (String, @escaping (Result<Void, Error>) -> Void) -> Void

    var body: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                Picker("", selection: $showsDeleted) {
                    Text("分组").tag(false); Text("回收站").tag(true)
                }
                .pickerStyle(.segmented).padding(12)
                Divider()
                if showsDeleted {
                    deletedGroupList
                } else {
                    List(model.groups, selection: $model.selectedGroupID) { group in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(group.name)
                            Text("\(group.loginCount) 个登录 · \(group.urlCount) 个网址")
                                .font(.system(size: 10)).foregroundStyle(.secondary)
                        }.tag(group.id)
                    }
                }
                Divider()
                HStack {
                    Button { editingGroup = nil; groupName = ""; firstURL = ""; showsGroupEditor = true } label: { Image(systemName: "plus") }
                        .disabled(showsDeleted)
                    Spacer()
                    Button("关闭") { dismiss() }
                }.padding(10)
            }.frame(width: 220)
            Divider()
            groupDetail
        }
        .frame(width: 760, height: 520)
        .onAppear(perform: model.load)
        .onChange(of: model.selectedGroupID) { model.selectGroup($0) }
        .sheet(isPresented: $showsGroupEditor) { groupEditor }
        .sheet(item: $model.loginDraft) { draft in
            VaultLoginEditor(draft: draft, otpAccounts: otpAccounts, onSave: model.saveLogin)
        }
        .sheet(item: $model.urlDraft) { draft in
            VaultURLEditor(draft: draft, onSave: model.saveURL)
        }
        .confirmationDialog("将分组移入回收站？", isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } })) {
            Button("移入回收站", role: .destructive) { performGroupDeletion() }
            Button("取消", role: .cancel) { pendingDelete = nil }
        } message: { Text("分组内的网址、登录和 OTP 关联将一同隐藏。") }
        .confirmationDialog("彻底删除分组？", isPresented: Binding(get: { pendingPermanentDelete != nil }, set: { if !$0 { pendingPermanentDelete = nil } })) {
            Button("彻底删除", role: .destructive) { performPermanentDeletion() }
            Button("取消", role: .cancel) { pendingPermanentDelete = nil }
        } message: { Text("分组内的密码密文、网址和关联将永久删除，无法恢复。") }
        .confirmationDialog("将登录项移入回收站？", isPresented: Binding(get: { pendingLoginDelete != nil }, set: { if !$0 { pendingLoginDelete = nil } })) {
            Button("移入回收站", role: .destructive) {
                guard let login = pendingLoginDelete else { return }
                pendingLoginDelete = nil
                authenticate("验证身份以删除密码登录项") {
                    if case .success = $0 { model.moveLoginToTrash(id: login.id) }
                }
            }
            Button("取消", role: .cancel) { pendingLoginDelete = nil }
        }
        .alert("操作失败", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })) {
            Button("好") { model.errorMessage = nil }
        } message: { Text(model.errorMessage ?? "未知错误") }
    }

    private var deletedGroupList: some View {
        List(model.deletedGroups) { group in
            HStack {
                VStack(alignment: .leading) { Text(group.name); Text("\(group.loginCount) 个登录").font(.caption).foregroundStyle(.secondary) }
                Spacer()
                Button("恢复") { model.restoreGroup(id: group.id) }
                Button(role: .destructive) { pendingPermanentDelete = group } label: { Image(systemName: "trash.slash") }
            }
        }
    }

    @ViewBuilder private var groupDetail: some View {
        if let group = model.groups.first(where: { $0.id == model.selectedGroupID }) {
            VStack(spacing: 0) {
                HStack {
                    Text(group.name).font(.system(size: 18, weight: .semibold)); Spacer()
                    TextField("搜索网址或登录", text: $model.searchText).textFieldStyle(.roundedBorder).frame(width: 180)
                    Button { editingGroup = group; groupName = group.name; firstURL = ""; showsGroupEditor = true } label: { Image(systemName: "pencil") }
                    Button { model.beginNewURL() } label: { Label("添加网址", systemImage: "link.badge.plus") }
                    Button { model.beginNewLogin() } label: { Label("添加登录", systemImage: "person.badge.plus") }
                    Button(role: .destructive) { pendingDelete = group } label: { Image(systemName: "trash") }
                }.padding(16)
                Divider()
                List {
                    if !model.filteredURLs.isEmpty {
                        Section("网站") { ForEach(model.filteredURLs) { url in
                            HStack {
                                Link(url.label, destination: URL(string: url.url) ?? URL(fileURLWithPath: "/"))
                                Spacer()
                                Button { model.beginEditingURL(url) } label: { Image(systemName: "pencil") }
                                Button(role: .destructive) { model.deleteURL(id: url.id) } label: { Image(systemName: "trash") }
                            }
                        } }
                    }
                    Section("登录") {
                        if model.filteredLogins.isEmpty { Text("暂无匹配登录项").foregroundStyle(.secondary) }
                        ForEach(model.filteredLogins) { login in
                            HStack {
                                VStack(alignment: .leading) { Text(login.title); Text(login.username).font(.caption).foregroundStyle(.secondary) }
                                Spacer()
                                Button { model.copyPassword(id: login.id) } label: { Image(systemName: "doc.on.doc") }.help("复制密码，30 秒后清理")
                                Button { model.beginEditingLogin(id: login.id) } label: { Image(systemName: "pencil") }
                                Button(role: .destructive) { pendingLoginDelete = login } label: { Image(systemName: "trash") }
                            }
                        }
                    }
                    if !model.deletedLogins.isEmpty {
                        Section("登录回收站") {
                            ForEach(model.deletedLogins) { login in
                                HStack {
                                    VStack(alignment: .leading) { Text(login.title); Text(login.username).font(.caption).foregroundStyle(.secondary) }
                                    Spacer()
                                    Button("恢复") { model.restoreLogin(id: login.id) }
                                    Button(role: .destructive) {
                                        authenticate("验证身份以彻底删除密码登录项") {
                                            if case .success = $0 { model.permanentlyDeleteLogin(id: login.id) }
                                        }
                                    } label: { Image(systemName: "trash.slash") }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            VStack(spacing: 10) {
                Image(systemName: "folder.badge.key").font(.system(size: 30)).foregroundStyle(.secondary)
                Text("选择一个密码库分组").foregroundStyle(.secondary)
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var groupEditor: some View {
        VStack(spacing: 14) {
            Text(editingGroup == nil ? "新建密码库分组" : "编辑密码库分组").font(.headline)
            TextField("分组名称", text: $groupName)
            if editingGroup == nil { TextField("首个网站地址（可选）", text: $firstURL) }
            HStack { Spacer(); Button("取消") { showsGroupEditor = false }; Button("保存") {
                if let editingGroup { model.renameGroup(editingGroup, name: groupName) }
                else { model.addGroup(name: groupName, firstURL: firstURL) }
                groupName = ""; firstURL = ""; self.editingGroup = nil; showsGroupEditor = false
            }.buttonStyle(.borderedProminent).disabled(groupName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty) }
        }.padding(20).frame(width: 400)
    }

    private func performGroupDeletion() {
        guard let group = pendingDelete else { return }; pendingDelete = nil
        guard group.loginCount > 0 else { model.moveGroupToTrash(id: group.id); return }
        authenticate("验证身份以删除包含密码的分组") { result in
            if case .success = result { model.moveGroupToTrash(id: group.id) }
            if case let .failure(error) = result { model.errorMessage = error.localizedDescription }
        }
    }

    private func performPermanentDeletion() {
        guard let group = pendingPermanentDelete else { return }; pendingPermanentDelete = nil
        guard group.loginCount > 0 else { model.permanentlyDeleteGroup(id: group.id); return }
        authenticate("验证身份以彻底删除包含密码的分组") { result in
            if case .success = result { model.permanentlyDeleteGroup(id: group.id) }
            if case let .failure(error) = result { model.errorMessage = error.localizedDescription }
        }
    }
}

private struct VaultURLEditor: View {
    @Environment(\.dismiss) private var dismiss
    @State var draft: VaultURLDraft
    let onSave: (VaultURLDraft) -> Bool

    var body: some View {
        Form {
            TextField("名称", text: $draft.label)
            TextField("网址", text: $draft.url)
            HStack { Spacer(); Button("取消") { dismiss() }; Button("保存") { if onSave(draft) { dismiss() } }.buttonStyle(.borderedProminent) }
        }
        .formStyle(.grouped).padding().frame(width: 440, height: 210)
    }
}

private struct VaultLoginEditor: View {
    @Environment(\.dismiss) private var dismiss
    @State var draft: VaultLoginDraft
    let otpAccounts: [AccountListEntry]
    let onSave: (VaultLoginDraft) -> Bool
    var body: some View {
        Form {
            TextField("名称", text: $draft.title); TextField("用户名", text: $draft.username)
            SecureField("密码", text: $draft.password); TextField("备注", text: $draft.notes, axis: .vertical)
            Picker("关联 OTP", selection: $draft.linkedOtpAccountID) {
                Text("无").tag(String?.none)
                ForEach(otpAccounts) { Text("\($0.issuer) · \($0.accountName)").tag(Optional($0.id)) }
            }
            HStack { Spacer(); Button("取消") { dismiss() }; Button("保存") { if onSave(draft) { dismiss() } }.buttonStyle(.borderedProminent) }
        }.formStyle(.grouped).padding().frame(width: 440, height: 380)
    }
}
