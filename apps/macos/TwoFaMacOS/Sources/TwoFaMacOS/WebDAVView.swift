import SwiftUI
import TwoFaCoreBridge

enum WebDAVInitialAction: String, Identifiable {
    case configure
    case upload
    case download

    var id: String { rawValue }
}

struct WebDAVView: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model = WebDAVViewModel()
    @AppStorage("webdav.versionWarning") private var versionWarning = ""
    @AppStorage("webdav.credentialsMissing") private var credentialsMissing = false
    @AppStorage("webdav.authorizationRequired") private var needsAuthorization = false
    @State private var tab: SyncTab = .connection
    @State private var confirmsPlaintextBackup = false
    @State private var confirmingClose = false
    @State private var didRunInitialAction = false
    private enum SyncTab: Hashable { case connection, queue, localBackup }

    let initialAction: WebDAVInitialAction?
    let authenticate: (String, @escaping (Result<Void, Error>) -> Void) -> Void

    init(
        initialAction: WebDAVInitialAction? = nil,
        authenticate: @escaping (String, @escaping (Result<Void, Error>) -> Void) -> Void
    ) {
        self.initialAction = initialAction
        self.authenticate = authenticate
    }

    var body: some View {
        VStack(spacing: 0) {
            LibrarySheetHeader(title: "WebDAV 同步", symbol: "arrow.triangle.2.circlepath",
                               subtitle: model.hasUnsavedChanges ? "连接设置有未保存的更改" : "优先连接内网，连接失败时尝试外网") {
                if model.hasUnsavedChanges || model.isWorking {
                    confirmingClose = true
                } else {
                    dismiss()
                }
            }
            Divider()
            if model.conflicts.isEmpty && model.pendingSnapshot == nil {
                Picker("同步选项", selection: $tab) {
                    Text("连接设置").tag(SyncTab.connection)
                    Text(model.pendingOperationCount > 0 ? "同步队列 (\(model.pendingOperationCount))" : "同步队列")
                        .tag(SyncTab.queue)
                    Text("内网备份").tag(SyncTab.localBackup)
                }
                .labelsHidden().pickerStyle(.segmented).controlSize(.large)
                .frame(width: 380).padding(.top, 18)
                .disabled(model.isWorking)
            }

            ScrollView {
                VStack(spacing: 14) {
                    if !model.conflicts.isEmpty {
                        conflictResolution
                    } else if let snapshot = model.pendingSnapshot {
                        LibraryPanel(title: "确认合并结果", symbol: "arrow.triangle.merge") {
                            Text("合并后，本地资料库将包含以下内容。恢复前会验证你的身份。")
                                .foregroundStyle(.secondary)
                            Divider()
                            HStack {
                                Text("验证码账号"); Spacer(); Text("\(snapshot.accounts.count)")
                            }
                            HStack {
                                Text("密码库分组"); Spacer(); Text("\(snapshot.vault.groups.count)")
                            }
                            HStack {
                                Text("登录项"); Spacer(); Text("\(snapshot.vault.logins.count)")
                            }
                            HStack {
                                Text("删除标记"); Spacer()
                                Text("\(snapshot.deletedOtpTombstones.count + snapshot.vault.deletedVaultTombstones.count)")
                            }
                        }
                    } else {
                        switch tab {
                        case .connection:
                            if needsAuthorization {
                                HStack(spacing: 10) {
                                    Image(systemName: "key.fill").foregroundStyle(.orange)
                                    Text(model.automaticSyncEnabled ? "自动同步已暂停。请重新授权读取钥匙串，无需重输 WebDAV 密码。" : "请重新授权读取钥匙串，无需重输 WebDAV 密码。").font(.callout)
                                    Spacer()
                                    Button("重新授权") { model.authorizeAutomaticSync() }
                                }
                                .padding(12)
                                .background(Color.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
                            }
                            if credentialsMissing && !needsAuthorization {
                                HStack {
                                    Label("未读取到已保存的密码。", systemImage: "key").foregroundStyle(.secondary)
                                    Spacer()
                                    Button("从钥匙串恢复") { model.authorizeAutomaticSync() }
                                }.font(.callout)
                            }
                            if !versionWarning.isEmpty {
                                Label(versionWarning, systemImage: "exclamationmark.triangle")
                                    .foregroundStyle(.orange).font(.callout)
                            }
                            connectionPanel
                        case .queue: queuePanel
                        case .localBackup: localBackupPanel
                        }
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 20)
                .padding(.vertical, 16)
                .disabled(model.isWorking)
            }
            .id(model.pendingSnapshot != nil || !model.conflicts.isEmpty ? nil : tab)

            LibraryFooter {
                if model.isWorking {
                    ProgressView().controlSize(.small)
                    Text("正在处理…").font(.callout).foregroundStyle(.secondary)
                } else if let message = model.statusMessage {
                    Text(message).font(.callout).foregroundStyle(.secondary).lineLimit(2).help(message)
                } else {
                    Label(tab == .localBackup ? "仅限内网" : "加密同步",
                          systemImage: tab == .localBackup ? "network" : "lock.fill")
                        .font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                if !model.conflicts.isEmpty || model.pendingSnapshot != nil {
                    Button("取消合并") { model.clearPendingMerge(); model.statusMessage = nil }
                    if model.pendingSnapshot != nil {
                        Button("恢复到本地") {
                            authenticate("验证身份以应用合并后的 WebDAV 快照") {
                                if case .success = $0 { model.applyPendingSnapshot() }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else if tab == .localBackup {
                    Button("刷新目录", systemImage: "arrow.clockwise") { model.listInternalPlaintextBackups() }
                    Button("新建明文备份…", role: .destructive) { confirmsPlaintextBackup = true }
                } else {
                    // 已解锁的资料库中只预览合并结果，实际替换本地数据前再验证身份。
                    Button("从远程同步", systemImage: "icloud.and.arrow.down", action: model.downloadSnapshot)
                        .fixedSize()
                    Button("同步到远程", systemImage: "icloud.and.arrow.up", action: authenticateAndUploadSnapshot)
                        .buttonStyle(.borderedProminent)
                        .fixedSize()
                }
            }
            .disabled(model.isWorking)
        }
        .frame(width: 632, height: 644)
        .background(LibraryStyle.sheetBackground)
        .interactiveDismissDisabled(model.hasUnsavedChanges || model.isWorking)
        .onChange(of: model.hasUnsavedChanges) { modified in
            if modified { model.statusMessage = nil }
        }
        .onChange(of: tab) { _ in
            model.statusMessage = nil
            model.hidePasswords()
        }
        .onChange(of: needsAuthorization) { required in
            if required { tab = .connection }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            model.hidePasswords()
        }
        .onDisappear { model.hidePasswords() }
        .onAppear {
            model.refreshOutbox()
            runInitialActionIfNeeded()
        }
        .confirmationDialog(
            model.isWorking ? "操作仍在进行，确定关闭？" : "保存 WebDAV 连接设置？",
            isPresented: $confirmingClose, titleVisibility: .visible
        ) {
            if !model.isWorking && model.hasUnsavedChanges {
                Button("保存并关闭") {
                    if model.saveConfiguration() { dismiss() } else { tab = .connection }
                }
            }
            if model.hasUnsavedChanges {
                Button("放弃更改并关闭", role: .destructive) { dismiss() }
            } else {
                Button("关闭窗口") { dismiss() }
            }
            Button(model.isWorking ? "继续等待" : "继续编辑", role: .cancel) {}
        } message: {
            Text(model.isWorking ? "关闭后当前操作会继续，下载的预览将不再显示。" : "测试连接和手动同步不会自动保存设置。")
        }
        .confirmationDialog(
            "创建内网明文备份？",
            isPresented: $confirmsPlaintextBackup,
            titleVisibility: .visible
        ) {
            Button("验证身份并上传明文", role: .destructive) {
                authenticate("验证身份以向内网 WebDAV 上传明文密钥和密码") {
                    if case .success = $0 { model.createInternalPlaintextBackup() }
                }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将创建 accounts.otpauth.txt、accounts.json 和 twofa-plaintext.json。任何能访问该目录的人都可以读取其中的密钥和密码。")
        }
        .alert("WebDAV 操作失败", isPresented: Binding(
            get: { model.errorMessage != nil },
            set: { if !$0 { model.errorMessage = nil } }
        )) {
            Button("好") { model.errorMessage = nil }
        } message: {
            Text(model.errorMessage ?? "未知错误")
        }
    }

    private var connectionPanel: some View {
        LibraryPanel(title: "服务器与凭据", symbol: "network") {
            LibraryField(title: "内网地址") {
                TextField("内网地址", text: $model.internalURL, prompt: Text("http://192.168.1.2/webdav/"))
            }
            LibraryField(title: "外网地址") {
                TextField("外网地址", text: $model.externalURL, prompt: Text("https://example.com/webdav/"))
            }
            Divider()
            LibraryField(title: "用户名") {
                TextField("用户名", text: $model.username, prompt: Text("WebDAV 用户名"))
            }
            LibraryField(title: "登录密码") {
                SecureField("登录密码", text: $model.loginPassword,
                            prompt: Text(model.requiresCredentialReentry ? "WebDAV 登录密码" : "留空保留已保存密码"))
            }
            LibraryField(title: "同步加密密码") {
                SecureField("同步加密密码", text: $model.encryptionPassword,
                            prompt: Text(model.requiresCredentialReentry ? "用于加密和解密同步数据" : "留空保留已保存密码"))
            }
            Divider()
            HStack(spacing: 18) {
                Toggle("数据变化后自动同步", isOn: $model.automaticSyncEnabled)
                Spacer()
                Toggle("允许不受信任的 HTTPS 证书", isOn: $model.allowUntrustedHTTPS)
            }
            .toggleStyle(.switch)
            if model.allowUntrustedHTTPS {
                Label("仅适用于可信内网的自签名服务。启用后无法验证服务器身份。", systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange)
            }
            Divider()
            HStack {
                if model.revealedLoginPassword != nil {
                    Button("隐藏密码", systemImage: "eye.slash") { model.hidePasswords() }
                        .buttonStyle(.borderless)
                } else {
                    Button("查看已保存密码", systemImage: "eye") {
                        authenticate("验证身份以查看 WebDAV 密码") {
                            if case .success = $0 { model.revealSavedPasswords() }
                        }
                    }
                    .buttonStyle(.borderless)
                }
                Spacer()
                Button("测试连接") { model.testConnection() }
                Button("保存配置") { model.saveConfiguration() }
                    .keyboardShortcut("s")
            }
            .controlSize(.large)
            if let login = model.revealedLoginPassword, let encryption = model.revealedEncryptionPassword {
                Divider()
                Label("已保存的密码将在 30 秒后隐藏", systemImage: "clock").foregroundStyle(.secondary)
                LibraryField(title: "登录密码") { Text(login).textSelection(.enabled) }
                LibraryField(title: "同步加密密码") { Text(encryption).textSelection(.enabled) }
            }
        }
    }

    private var localBackupPanel: some View {
        VStack(spacing: 14) {
            LibraryPanel(title: "内网明文备份", symbol: "exclamationmark.shield") {
                Text("只使用内网地址。文件中的验证码密钥和登录密码可直接读取，请确保目录仅供可信人员访问。")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if model.plaintextBackupDirectories.isEmpty {
                LibraryEmptyState(symbol: "externaldrive", title: "未列出备份",
                                  message: "点击“刷新目录”读取内网服务器上的备份。") { EmptyView() }
            } else {
                LazyVStack(spacing: 10) {
                    ForEach(model.plaintextBackupDirectories) { directory in
                        LibraryPanel {
                            HStack {
                                Label(directory.name, systemImage: "folder").lineLimit(1)
                                Spacer()
                                Button("预览恢复…") {
                                    authenticate("验证身份以读取内网明文备份") {
                                        if case .success = $0 { model.restoreInternalPlaintextBackup(directory) }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private var queuePanel: some View {
        VStack(spacing: 14) {
            HStack {
                Text("失败任务保留 7 天，已同步的删除标记保留 90 天。")
                    .font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button("刷新") { model.refreshOutbox() }
                if model.outboxEntries.contains(where: { $0.status == "EXPIRED" }) {
                    Button("清除已过期") { model.clearExpiredOutbox() }
                }
                if model.pendingOperationCount > 0 {
                    Button("立即重试") { authenticateAndUploadSnapshot() }
                }
            }
            if model.outboxEntries.isEmpty {
                LibraryEmptyState(symbol: "checkmark.icloud", title: "没有待同步的任务",
                                  message: "未完成的同步任务和错误信息会显示在这里。") { EmptyView() }
                    .padding(.top, 48)
            } else {
                LazyVStack(spacing: 10) {
                    ForEach(model.outboxEntries) { entry in
                        LibraryPanel {
                            HStack {
                                Text((try? TwoFaCoreBridge().syncOperationLabel(entry.operation)) ?? entry.operation)
                                    .fontWeight(.medium)
                                Spacer()
                                Text(entry.status == "EXPIRED" ? "已过期" : "待同步")
                                    .foregroundStyle(entry.status == "EXPIRED" ? Color.secondary : LibraryStyle.blue)
                                Text("已尝试 \(entry.attemptCount) 次").foregroundStyle(.secondary)
                            }
                            HStack {
                                Text(entry.entityID).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                                Spacer()
                                if let updated = try? Date(entry.updatedAt, strategy: .iso8601) {
                                    Text(updated, format: .dateTime.month().day().hour().minute())
                                }
                            }
                            .font(.caption).foregroundStyle(.secondary)
                            if let error = entry.lastError {
                                Text(error).font(.callout).foregroundStyle(.red).textSelection(.enabled)
                            }
                        }
                    }
                }
            }
        }
    }

    private func runInitialActionIfNeeded() {
        guard !didRunInitialAction, let initialAction else { return }
        didRunInitialAction = true
        switch initialAction {
        case .configure: break
        case .upload:
            authenticateAndUploadSnapshot()
        case .download:
            model.downloadSnapshot()
        }
    }

    private func authenticateAndUploadSnapshot() {
        authenticate("验证身份以上传包含验证码密钥和密码的加密快照") {
            if case .success = $0 { model.uploadSnapshot() }
        }
    }

    private var conflictResolution: some View {
        LibraryPanel(title: "需要处理 \(model.conflicts.count) 项冲突", symbol: "arrow.triangle.branch") {
            VStack(spacing: 6) {
                HStack {
                    Button("全部选本地") { model.chooseAllConflicts("LOCAL") }
                    Button("全部选远端") { model.chooseAllConflicts("REMOTE") }
                    Spacer()
                    Button("生成合并预览") { model.resolveConflicts() }
                        .buttonStyle(.borderedProminent)
                }
                List(model.conflicts) { conflict in
                    HStack(alignment: .top, spacing: 12) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(conflict.title).fontWeight(.medium)
                            Text("本地：\(conflict.localSummary)")
                                .font(.caption).foregroundStyle(.secondary)
                            Text("远端：\(conflict.remoteSummary)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Picker("", selection: Binding(
                            get: {
                                model.conflictChoices[conflict.key] ?? conflict.defaultChoice
                            },
                            set: { model.conflictChoices[conflict.key] = $0 }
                        )) {
                            Text("保留本地").tag("LOCAL")
                            Text("保留远端").tag("REMOTE")
                        }
                        .pickerStyle(.segmented)
                        .frame(width: 190)
                    }
                }
                .frame(height: 320)
            }
            .padding(6)
        }
    }
}
