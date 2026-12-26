import SwiftUI
import TwoFaSecureStorage

struct VaultView: View {
    @StateObject private var model = VaultViewModel()
    @State private var showsDeleted = false
    @State private var showsGroupEditor = false
    @State private var groupID = ""
    @State private var groupName = ""
    @State private var firstURL = ""
    @State private var editingGroup: StoredVaultGroup?
    @State private var pendingDelete: StoredVaultGroup?
    @State private var pendingPermanentDelete: StoredVaultGroup?
    @State private var pendingLoginDelete: StoredVaultLoginMetadata?
    @State private var pendingURLDelete: StoredVaultURL?
    @State private var pendingPermanentLogin: StoredVaultLoginMetadata?
    let otpAccounts: [AccountListEntry]
    let linkedCode: (String) async throws -> String
    let authenticate: (String, @escaping (Result<Void, Error>) -> Void) -> Void

    private var group: StoredVaultGroup? {
        model.groups.first { $0.id == model.selectedGroupID }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Text(showsDeleted ? "密码库回收站" : "密码库").font(.system(size: 22, weight: .bold)).fixedSize()
                Spacer(minLength: 0)
                if !showsDeleted {
                    LibrarySearch(placeholder: "搜索当前分组", text: $model.searchText)
                        .disabled(group == nil)
                    LibraryAddMenu(primaryTitle: group == nil ? "新建分组" : "添加登录项", primaryAction: {
                        if group == nil { editGroup(nil) } else { model.beginNewLogin() }
                    }) {
                        Button("添加登录项", systemImage: "person.badge.plus") { model.beginNewLogin() }
                            .disabled(group == nil)
                        Button("添加网址", systemImage: "link.badge.plus") { model.beginNewURL() }
                            .disabled(group == nil)
                        Divider()
                        Button("新建分组", systemImage: "folder.badge.plus") { editGroup(nil) }
                    }
                } else {
                    Button("返回密码库", systemImage: "chevron.left") { showsDeleted = false }
                        .buttonStyle(.borderless)
                        .keyboardShortcut("[")
                }
            }
            .padding(.horizontal, 22)
            .frame(height: 62)
            Divider()
            if model.isLoading {
                ProgressView().controlSize(.small).frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                groupBar
                if showsDeleted {
                    trash
                } else if group == nil {
                    LibraryEmptyState(symbol: "folder.badge.plus", title: "新建密码库分组",
                                      message: "按工作、个人或项目整理网站和登录信息。") {
                        Button("新建分组") { editGroup(nil) }.buttonStyle(.borderedProminent)
                    }
                } else if model.filteredLogins.isEmpty && model.filteredURLs.isEmpty {
                    if model.searchText.isEmpty {
                        LibraryEmptyState(symbol: "key", title: "这个分组还是空的",
                                          message: "添加登录信息后，可以在这里复制密码和关联的验证码。") {
                            Button("添加网址") { model.beginNewURL() }
                            Button("添加登录项") { model.beginNewLogin() }.buttonStyle(.borderedProminent)
                        }
                    } else {
                        LibraryEmptyState(symbol: "magnifyingglass", title: "没有找到匹配项",
                                          message: "试试其他用户名、登录名称或网址。") {
                            Button("清除搜索") { model.searchText = "" }
                        }
                    }
                } else {
                    groupDetail
                }
                Divider()
                HStack {
                    if let notice = model.copyNotice {
                        Label(notice, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                    } else if showsDeleted {
                        Text("已删除的分组和当前分组内的登录项")
                    } else {
                        Text("\(model.filteredLogins.count) 个登录项 · \(model.filteredURLs.count) 个网址")
                    }
                    Spacer()
                    if !showsDeleted {
                        Button { showsDeleted = true } label: {
                            Label("密码库回收站", systemImage: "trash")
                        }
                        .buttonStyle(.plain)
                    }
                }
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .frame(height: 36)
                .padding(.horizontal, 22)
            }
        }
        .onAppear(perform: model.load)
        .onDisappear(perform: model.leave)
        .onReceive(NotificationCenter.default.publisher(for: .syncSnapshotApplied)) { _ in model.load() }
        .sheet(isPresented: $showsGroupEditor) { groupEditor }
        .sheet(item: $model.loginDraft) { draft in
            VaultLoginEditor(draft: draft, otpAccounts: otpAccounts, onSave: model.saveLogin)
        }
        .sheet(item: $model.urlDraft) { draft in
            VaultURLEditor(draft: draft, onSave: model.saveURL)
        }
        .confirmationDialog("将分组移入回收站？", isPresented: Binding(
            get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }
        ), titleVisibility: .visible, presenting: pendingDelete) { group in
            Button("移入回收站", role: .destructive) { performGroupDeletion(group, permanent: false) }
            Button("取消", role: .cancel) {}
        } message: { group in
            Text("“\(group.name)”内的网址、登录项和验证码关联将一同移入回收站。")
        }
        .confirmationDialog("彻底删除分组？", isPresented: Binding(
            get: { pendingPermanentDelete != nil }, set: { if !$0 { pendingPermanentDelete = nil } }
        ), titleVisibility: .visible, presenting: pendingPermanentDelete) { group in
            Button("彻底删除", role: .destructive) { performGroupDeletion(group, permanent: true) }
            Button("取消", role: .cancel) {}
        } message: { group in
            Text("“\(group.name)”内的密码、网址和关联将永久删除，无法恢复。")
        }
        .confirmationDialog("将登录项移入回收站？", isPresented: Binding(
            get: { pendingLoginDelete != nil }, set: { if !$0 { pendingLoginDelete = nil } }
        ), titleVisibility: .visible, presenting: pendingLoginDelete) { login in
            Button("移入回收站", role: .destructive) {
                authenticate("验证身份以删除密码登录项") {
                    if case .success = $0 { model.moveLoginToTrash(id: login.id) }
                }
            }
            Button("取消", role: .cancel) {}
        } message: { login in
            Text("“\(login.title) · \(login.username)”可稍后从密码库回收站恢复。")
        }
        .confirmationDialog("删除网址？", isPresented: Binding(
            get: { pendingURLDelete != nil }, set: { if !$0 { pendingURLDelete = nil } }
        ), titleVisibility: .visible, presenting: pendingURLDelete) { site in
            Button("删除网址", role: .destructive) { model.deleteURL(id: site.id) }
            Button("取消", role: .cancel) {}
        } message: { site in
            Text("“\(site.label)”将直接删除，不进入回收站。此操作不会删除登录项。")
        }
        .confirmationDialog("彻底删除登录项？", isPresented: Binding(
            get: { pendingPermanentLogin != nil }, set: { if !$0 { pendingPermanentLogin = nil } }
        ), titleVisibility: .visible, presenting: pendingPermanentLogin) { login in
            Button("彻底删除", role: .destructive) {
                authenticate("验证身份以彻底删除密码登录项") {
                    if case .success = $0 { model.permanentlyDeleteLogin(id: login.id) }
                }
            }
            Button("取消", role: .cancel) {}
        } message: { login in
            Text("“\(login.title)”及其密码将被永久删除，无法恢复。")
        }
        .alert("操作失败", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })) {
            Button("好") { model.errorMessage = nil }
        } message: { Text(model.errorMessage ?? "未知错误") }
    }

    private var groupBar: some View {
        HStack(spacing: 10) {
            Image(systemName: "folder.fill").foregroundStyle(LibraryStyle.blue)
            Menu {
                ForEach(model.groups) { item in
                    Button {
                        model.selectGroup(item.id)
                    } label: {
                        if item.id == model.selectedGroupID {
                            Label(item.name, systemImage: "checkmark")
                        } else {
                            Text(item.name)
                        }
                    }
                }
                if !showsDeleted {
                    Divider()
                    Button("新建分组…", systemImage: "folder.badge.plus") { editGroup(nil) }
                }
            } label: {
                HStack(spacing: 5) {
                    Text(group?.name ?? "选择分组").lineLimit(1)
                    Image(systemName: "chevron.down").font(.caption)
                }
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .font(.system(size: 14, weight: .semibold))
            .frame(maxWidth: 210, alignment: .leading)
            .disabled(model.groups.isEmpty && showsDeleted)
            .help(group.map { "切换分组，当前为\($0.name)" } ?? "切换分组")
            Spacer()
            if !showsDeleted, let group {
                Menu {
                    Button("编辑分组", systemImage: "pencil") { editGroup(group) }
                    Divider()
                    Button("移入回收站…", systemImage: "trash", role: .destructive) { pendingDelete = group }
                } label: {
                    Text("管理分组")
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
            }
        }
        .padding(.horizontal, 22)
        .frame(height: 46)
        .background(LibraryStyle.subtle.opacity(0.65))
    }

    private var groupDetail: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 0) {
                if !model.filteredLogins.isEmpty {
                    Text("登录项").font(.headline).padding(.top, 20).padding(.bottom, 4)
                    ForEach(model.filteredLogins) { login in
                        HStack(spacing: 12) {
                            Image(systemName: "person.fill")
                                .foregroundStyle(LibraryStyle.blue)
                                .frame(width: 36, height: 36)
                                .background(LibraryStyle.blue.opacity(0.11), in: RoundedRectangle(cornerRadius: 11))
                            VStack(alignment: .leading, spacing: 4) {
                                Text(login.title).font(.system(size: 14, weight: .semibold))
                                    .lineLimit(1).help(login.title)
                                Button { model.copy("用户名") { login.username } } label: {
                                    Text(login.username).lineLimit(1).truncationMode(.middle)
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .help("复制用户名")
                                .accessibilityLabel("复制用户名 \(login.username)")
                            }
                            Spacer(minLength: 2)
                            if let linkedID = login.linkedOtpAccountID, otpAccounts.contains(where: { $0.id == linkedID }) {
                                Button { model.copy("验证码") { try await linkedCode(linkedID) } } label: {
                                    Label("验证码", systemImage: "number.square")
                                }
                                .buttonStyle(.borderless)
                                .help("复制关联的验证码")
                            }
                            Button { model.copyPassword(id: login.id) } label: {
                                Label("复制密码", systemImage: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                            .help("复制密码，30 秒后自动清理")
                            Menu {
                                Button("复制用户名", systemImage: "person") { model.copy("用户名") { login.username } }
                                Button("编辑登录项", systemImage: "pencil") { model.beginEditingLogin(id: login.id) }
                                Divider()
                                Button("移入回收站…", systemImage: "trash", role: .destructive) { pendingLoginDelete = login }
                            } label: { Image(systemName: "ellipsis") }
                            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                            .accessibilityLabel("登录项操作")
                        }
                        .frame(height: 66)
                        Divider().padding(.leading, 48)
                    }
                }
                if !model.filteredURLs.isEmpty {
                    Text("网站").font(.headline).padding(.top, 24).padding(.bottom, 4)
                    ForEach(model.filteredURLs) { site in
                        HStack(spacing: 12) {
                            Image(systemName: "globe")
                                .foregroundStyle(.secondary)
                                .frame(width: 36, height: 36)
                                .background(LibraryStyle.subtle, in: RoundedRectangle(cornerRadius: 11))
                            VStack(alignment: .leading, spacing: 4) {
                                if let url = URL(string: site.url), ["https", "http"].contains(url.scheme?.lowercased()) {
                                    Link(destination: url) {
                                        Label(site.label, systemImage: "arrow.up.right").lineLimit(1)
                                    }
                                    .help("打开 \(site.url)")
                                } else {
                                    Text(site.label).lineLimit(1)
                                }
                                Text(site.url).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                            }
                            Spacer()
                            Button { model.copy("网址") { site.url } } label: {
                                Image(systemName: "doc.on.doc").frame(width: 26, height: 28)
                            }
                            .accessibilityLabel("复制网址").help("复制网址")
                            .buttonStyle(.plain).foregroundStyle(.secondary)
                            Menu {
                                Button("编辑网址", systemImage: "pencil") { model.beginEditingURL(site) }
                                Button("删除网址…", systemImage: "trash", role: .destructive) { pendingURLDelete = site }
                            } label: { Image(systemName: "ellipsis") }
                            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                            .accessibilityLabel("网址操作")
                        }
                        .frame(height: 62)
                        Divider().padding(.leading, 48)
                    }
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 20)
        }
        .id(model.selectedGroupID)
    }

    @ViewBuilder private var trash: some View {
        if model.deletedGroups.isEmpty && model.deletedLogins.isEmpty {
            LibraryEmptyState(symbol: "trash", title: "回收站为空",
                              message: "这里会显示已删除的分组和当前分组内已删除的登录项。") {
                EmptyView()
            }
        } else {
            List {
                if !model.deletedGroups.isEmpty {
                    Section("已删除的分组") {
                        ForEach(model.deletedGroups) { item in
                            HStack {
                                Image(systemName: "folder.fill").foregroundStyle(LibraryStyle.blue)
                                    .frame(width: 36, height: 36)
                                    .background(LibraryStyle.blue.opacity(0.11), in: RoundedRectangle(cornerRadius: 10))
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.name).fontWeight(.semibold).lineLimit(1)
                                    Text("\(item.loginCount) 个登录项 · \(item.urlCount) 个网址")
                                        .font(.callout).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("恢复") { model.restoreGroup(id: item.id) }
                                Button("彻底删除…", role: .destructive) { pendingPermanentDelete = item }
                            }.padding(.vertical, 6)
                        }
                    }
                }
                if !model.deletedLogins.isEmpty {
                    Section("当前分组已删除的登录项") {
                        ForEach(model.deletedLogins) { login in
                            HStack {
                                Image(systemName: "person.fill").foregroundStyle(LibraryStyle.blue)
                                    .frame(width: 36, height: 36)
                                    .background(LibraryStyle.blue.opacity(0.11), in: RoundedRectangle(cornerRadius: 10))
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(login.title).fontWeight(.semibold)
                                    Text(login.username).font(.callout).foregroundStyle(.secondary)
                                }
                                .lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Button("恢复") { model.restoreLogin(id: login.id) }
                                Button("彻底删除…", role: .destructive) { pendingPermanentLogin = login }
                            }.padding(.vertical, 6)
                        }
                    }
                }
            }
            .listStyle(.inset)
        }
    }

    private func editGroup(_ group: StoredVaultGroup?) {
        editingGroup = group
        groupID = group?.id ?? UUID().uuidString
        groupName = group?.name ?? ""
        firstURL = ""
        showsGroupEditor = true
    }

    private var groupEditor: some View {
        LibraryEditor(title: editingGroup == nil ? "新建密码库分组" : "编辑密码库分组",
                      symbol: "folder", height: editingGroup == nil ? 280 : 240,
                      canSave: !groupName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      onSave: {
                          try await model.saveGroup(id: groupID, existing: editingGroup,
                                                    name: groupName, firstURL: firstURL)
                      }) {
            LibraryPanel {
                LibraryField(title: "分组名称") {
                    TextField("分组名称", text: $groupName, prompt: Text("例如工作账号"))
                }
                if editingGroup == nil {
                    LibraryField(title: "首个网址") {
                        TextField("首个网址", text: $firstURL, prompt: Text("可选"))
                    }
                }
            }
        }
    }

    private func performGroupDeletion(_ group: StoredVaultGroup, permanent: Bool) {
        let remove = permanent ? model.permanentlyDeleteGroup : model.moveGroupToTrash
        guard group.loginCount > 0 else { remove(group.id); return }
        let reason = permanent ? "验证身份以彻底删除包含密码的分组" : "验证身份以删除包含密码的分组"
        authenticate(reason) { result in
            switch result {
            case .success: remove(group.id)
            case let .failure(error): model.errorMessage = error.localizedDescription
            }
        }
    }
}

private struct VaultURLEditor: View {
    @State var draft: VaultURLDraft
    let onSave: (VaultURLDraft) async throws -> Void

    var body: some View {
        LibraryEditor(title: draft.isNew ? "添加网址" : "编辑网址", symbol: "link", height: 280,
                      canSave: !draft.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      onSave: { try await onSave(draft) }) {
            LibraryPanel {
                LibraryField(title: "网站名称") {
                    TextField("网站名称", text: $draft.label, prompt: Text("默认使用分组名称"))
                }
                LibraryField(title: "网址") {
                    TextField("网址", text: $draft.url, prompt: Text("https://example.com"))
                }
            }
        }
    }
}

private struct VaultLoginEditor: View {
    @State var draft: VaultLoginDraft
    let otpAccounts: [AccountListEntry]
    let onSave: (VaultLoginDraft) async throws -> Void

    var body: some View {
        LibraryEditor(title: draft.isNew ? "添加登录项" : "编辑登录项", symbol: "key", height: 428,
                      canSave: !draft.title.isEmpty && !draft.username.isEmpty && !draft.password.isEmpty,
                      onSave: { try await onSave(draft) }) {
            LibraryPanel {
                LibraryField(title: "名称") {
                    TextField("名称", text: $draft.title, prompt: Text("服务或网站名称"))
                }
                LibraryField(title: "用户名") {
                    TextField("用户名", text: $draft.username, prompt: Text("邮箱或用户名"))
                }
                LibraryField(title: "密码") {
                    SecureField("密码", text: $draft.password, prompt: Text("输入密码"))
                }
                LibraryField(title: "关联验证码") {
                    Picker("关联验证码", selection: $draft.linkedOtpAccountID) {
                        Text("无").tag(String?.none)
                        if let id = draft.linkedOtpAccountID, !otpAccounts.contains(where: { $0.id == id }) {
                            Text("原账号不可用").tag(Optional(id))
                        }
                        ForEach(otpAccounts) { Text("\($0.issuer) · \($0.accountName)").tag(Optional($0.id)) }
                    }
                }
                LibraryField(title: "备注") {
                    TextField("备注", text: $draft.notes, prompt: Text("可选"), axis: .vertical).lineLimit(1...2)
                }
            }
        }
    }
}
