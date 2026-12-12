import SwiftUI

enum WebDAVInitialAction: String, Identifiable {
    case upload
    case download

    var id: String { rawValue }
}

struct WebDAVView: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model = WebDAVViewModel()
    @State private var confirmsPlaintextBackup = false
    @State private var didRunInitialAction = false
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
            HStack(spacing: 10) {
                Image(systemName: "icloud")
                    .font(.system(size: 18, weight: .medium))
                    .foregroundStyle(.secondary)
                Text("WebDAV 同步")
                    .font(.title2.weight(.semibold))
                Spacer()
                Button { dismiss() } label: {
                    Image(systemName: "xmark.circle.fill")
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .help("关闭")
            }
            .padding(.horizontal, 20)
            .frame(height: 56)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Label("连接配置", systemImage: "network")
                        .font(.headline)

                    Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                        GridRow {
                            Text("内网地址")
                            TextField("http://192.168.1.2/webdav/", text: $model.internalURL)
                                .textFieldStyle(.roundedBorder)
                        }
                        GridRow {
                            Text("外网地址")
                            TextField("https://example.com/webdav/", text: $model.externalURL)
                                .textFieldStyle(.roundedBorder)
                        }
                        GridRow {
                            Text("用户名")
                            TextField("WebDAV 用户名", text: $model.username)
                                .textFieldStyle(.roundedBorder)
                        }
                        GridRow {
                            Text("登录密码")
                            SecureField("留空保留已保存密码", text: $model.loginPassword)
                                .textFieldStyle(.roundedBorder)
                        }
                        GridRow {
                            Text("同步加密密码")
                            SecureField("留空保留已保存密码", text: $model.encryptionPassword)
                                .textFieldStyle(.roundedBorder)
                        }
                    }
                    .gridColumnAlignment(.leading)

                    HStack(spacing: 18) {
                        Toggle("数据变化后自动同步", isOn: $model.automaticSyncEnabled)
                        Toggle("允许不受信任的 HTTPS 证书", isOn: $model.allowUntrustedHTTPS)
                    }

                    if model.allowUntrustedHTTPS {
                        Label("仅应为自己的内网或自签名 WebDAV 开启，连接可能被中间人攻击。", systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    if model.requiresCredentialReentry {
                        Label("请重新输入一次用户名、登录密码和同步加密密码并保存。", systemImage: "key.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    HStack(spacing: 10) {
                        Button("保存配置") { model.saveConfiguration() }
                        Button("测试连接") { model.testConnection() }
                        Button("查看已保存密码") {
                            authenticate("验证身份以查看 WebDAV 密码") {
                                if case .success = $0 { model.revealSavedPasswords() }
                            }
                        }
                        Spacer()
                        Button("从远程同步", systemImage: "icloud.and.arrow.down") {
                            authenticateAndDownloadSnapshot()
                        }
                        Button("同步到远程", systemImage: "icloud.and.arrow.up") {
                            authenticateAndUploadSnapshot()
                        }
                        .buttonStyle(.borderedProminent)
                    }

                    if let login = model.revealedLoginPassword,
                       let encryption = model.revealedEncryptionPassword {
                        GroupBox("已保存密码（30 秒后隐藏）") {
                            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                                GridRow { Text("登录密码"); Text(login).textSelection(.enabled) }
                                GridRow { Text("加密密码"); Text(encryption).textSelection(.enabled) }
                            }
                            .padding(6)
                        }
                    }

                    if !model.conflicts.isEmpty {
                        conflictResolution
                    } else if let snapshot = model.pendingSnapshot {
                        GroupBox("合并结果预览") {
                            HStack {
                                Text("\(snapshot.accounts.count) 个 OTP 账号、\(snapshot.vault.groups.count) 个分组、\(snapshot.vault.logins.count) 个登录项、\(snapshot.deletedOtpTombstones.count + snapshot.vault.deletedVaultTombstones.count) 个 tombstone")
                                    .font(.caption)
                                Spacer()
                                Button("恢复到本地") {
                                    authenticate("验证身份以应用合并后的 WebDAV 快照") {
                                        if case .success = $0 { model.applyPendingSnapshot() }
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                            }
                            .padding(6)
                        }
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Label("内网明文备份", systemImage: "exclamationmark.shield")
                                .font(.headline)
                            Spacer()
                            Button("刷新目录", systemImage: "arrow.clockwise") {
                                model.listInternalPlaintextBackups()
                            }
                            Button("新建明文备份…") { confirmsPlaintextBackup = true }
                                .foregroundStyle(.red)
                        }
                        Text("仅使用内网地址，文件包含可直接读取的 OTP secret 和登录密码。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if !model.plaintextBackupDirectories.isEmpty {
                            List(model.plaintextBackupDirectories) { directory in
                                HStack {
                                    Text(directory.name)
                                    Spacer()
                                    Button("恢复") {
                                        authenticate("验证身份以读取并恢复内网明文备份") {
                                            if case .success = $0 {
                                                model.restoreInternalPlaintextBackup(directory)
                                            }
                                        }
                                    }
                                }
                            }
                            .frame(height: 105)
                        }
                    }

                    if !model.outboxEntries.isEmpty {
                        Divider()
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Label("同步队列", systemImage: "list.bullet.rectangle")
                                    .font(.headline)
                                Spacer()
                                Button("立即重试") { authenticateAndUploadSnapshot() }
                                Button("清除已过期") { model.clearExpiredOutbox() }
                            }
                            Text("失败任务保留 7 天；删除标记成功同步后保留 90 天。")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            List(model.outboxEntries) { entry in
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("\(entry.operation) · \(entry.entityType)")
                                        Text(entry.entityID)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .textSelection(.enabled)
                                        if let error = entry.lastError {
                                            Text(error)
                                                .font(.caption)
                                                .foregroundStyle(.red)
                                                .textSelection(.enabled)
                                        }
                                    }
                                    Spacer()
                                    Text("\(entry.status) · \(entry.attemptCount) 次")
                                        .font(.caption)
                                }
                            }
                            .frame(height: 105)
                        }
                    }

                    HStack {
                        if let message = model.statusMessage {
                            Text(message)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if model.pendingOperationCount > 0 {
                            Text("待同步 \(model.pendingOperationCount) 项")
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
                        Spacer()
                        if model.isWorking { ProgressView().controlSize(.small) }
                    }
                }
                .padding(20)
            }
        }
        .frame(width: 780, height: 640, alignment: .topLeading)
        .onAppear {
            model.refreshOutbox()
            runInitialActionIfNeeded()
        }
        .confirmationDialog(
            "创建内网明文备份？",
            isPresented: $confirmsPlaintextBackup,
            titleVisibility: .visible
        ) {
            Button("验证身份并上传明文", role: .destructive) {
                authenticate("验证身份以向内网 WebDAV 上传明文 secret 和密码") {
                    if case .success = $0 { model.createInternalPlaintextBackup() }
                }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将创建 accounts.otpauth.txt、accounts.json 和 twofa-plaintext.json。任何能访问该目录的人都可以读取其中的 secret 和密码。")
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

    private func runInitialActionIfNeeded() {
        guard !didRunInitialAction, let initialAction else { return }
        didRunInitialAction = true
        switch initialAction {
        case .upload:
            authenticateAndUploadSnapshot()
        case .download:
            authenticateAndDownloadSnapshot()
        }
    }

    private func authenticateAndUploadSnapshot() {
        authenticate("验证身份以上传包含 OTP secret 和密码的加密快照") {
            if case .success = $0 { model.uploadSnapshot() }
        }
    }

    private func authenticateAndDownloadSnapshot() {
        authenticate("验证身份以下载并解密 WebDAV 快照") {
            if case .success = $0 { model.downloadSnapshot() }
        }
    }

    private var conflictResolution: some View {
        GroupBox("需要处理 \(model.conflicts.count) 项冲突") {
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
                .frame(height: 170)
            }
            .padding(6)
        }
    }
}
