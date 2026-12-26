import SwiftUI

struct BackupView: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model = BackupViewModel()
    @State private var showingWebDAV = false
    @State private var confirmPlaintext = false
    @State private var importing = false
    let authenticate: (String, @escaping (Result<Void, Error>) -> Void) -> Void

    var body: some View {
        VStack(spacing: 0) {
            LibrarySheetHeader(title: "备份与恢复", symbol: "externaldrive", subtitle: "验证码、密码库与关联信息") { dismiss() }
                .disabled(model.isWorking)
            Divider()
            Picker("备份操作", selection: $importing) {
                Text("导出备份").tag(false)
                Text("从文件恢复").tag(true)
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .controlSize(.large)
            .frame(width: 296)
            .padding(.top, 20)
            .disabled(model.isWorking)

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if importing {
                        importPanel
                    } else {
                        exportPanel
                    }
                }
                .disabled(model.isWorking)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(20)
            }
            LibraryFooter {
                Button("WebDAV 同步…", systemImage: "icloud") { showingWebDAV = true }
                    .buttonStyle(.borderless)
                    .disabled(model.isWorking)
                Spacer()
                if model.isWorking {
                    ProgressView().controlSize(.small)
                    Text(importing ? "正在处理备份…" : "正在导出备份…").font(.callout).foregroundStyle(.secondary)
                } else if let message = model.statusMessage {
                    Label(message, systemImage: "checkmark.circle.fill")
                        .font(.caption).foregroundStyle(.green)
                }
            }
        }
        .frame(width: 564, height: 470)
        .background(LibraryStyle.sheetBackground)
        .interactiveDismissDisabled(model.isWorking)
        .onChange(of: importing) { _ in model.statusMessage = nil }
        .sheet(isPresented: $showingWebDAV) { WebDAVView(authenticate: authenticate) }
        .confirmationDialog("导出未加密的备份？", isPresented: $confirmPlaintext, titleVisibility: .visible) {
            Button("验证身份并导出明文", role: .destructive) {
                authenticate("验证身份以导出明文密钥和密码") {
                    if case .success = $0 { model.exportPlaintext() }
                }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("任何能打开该文件的人都能读取全部验证码密钥和登录密码。请只保存在可信位置。")
        }
        .alert("备份与恢复失败", isPresented: Binding(
            get: { model.errorMessage != nil },
            set: { if !$0 { model.errorMessage = nil } }
        )) {
            Button("好") { model.errorMessage = nil }
        } message: {
            Text(model.errorMessage ?? "未知错误")
        }
    }

    @ViewBuilder private var exportPanel: some View {
        LibraryPanel(title: "加密备份", symbol: "lock.doc") {
            Text("恢复时需要输入此密码。请妥善保管，2FA 不会保存备份密码。")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                SecureField("输入备份密码", text: $model.password)
                SecureField("再次输入密码", text: $model.passwordConfirmation)
            }
            .textFieldStyle(.roundedBorder)
            .controlSize(.large)
            HStack {
                if !model.password.isEmpty && model.passwordTooShort {
                    Text("密码至少需要 8 个字节，例如 8 个英文字母").font(.callout).foregroundStyle(.red)
                } else if !model.passwordConfirmation.isEmpty && model.passwordConfirmation != model.password {
                    Text("两次输入的密码不一致").font(.callout).foregroundStyle(.red)
                }
                Spacer()
                Button("导出加密备份…") {
                    authenticate("验证身份以导出包含密钥和密码的加密备份") {
                        if case .success = $0 { model.exportEncrypted() }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.passwordTooShort || model.passwordConfirmation != model.password)
            }
        }
        LibraryPanel {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 3) {
                    Text("明文备份").font(.headline)
                    Text("文件中的密钥和密码可直接读取。").font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                Button("导出明文 JSON…") { confirmPlaintext = true }
            }
        }
    }

    @ViewBuilder private var importPanel: some View {
        LibraryPanel(title: "从文件恢复", symbol: "square.and.arrow.down") {
            Text("支持加密或明文 JSON、otpauth 文本与 2FAS。预览后再确认导入。")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                if let name = model.importFileName {
                    Label(name, systemImage: "doc").lineLimit(1).truncationMode(.middle)
                }
                Spacer()
                Button(model.importFileName == nil ? "选择备份文件…" : "重新选择…") {
                    model.chooseImportFile()
                }
                .controlSize(.large)
            }
            if model.pendingEncryptedDocument != nil {
                Divider()
                HStack {
                    SecureField("输入备份密码", text: $model.importPassword).textFieldStyle(.roundedBorder)
                    Button("解密并预览") { model.decryptPendingImport() }
                        .buttonStyle(.borderedProminent).disabled(model.importPassword.isEmpty)
                }
            }
            if let preview = model.preview {
                Divider()
                Text("可导入 \(preview.accounts.count) 个验证码、\(preview.vault.groups.count) 个分组、\(preview.vault.urls.count) 个网址和 \(preview.vault.logins.count) 个登录项")
                HStack {
                    Text("已跳过 \(preview.skippedCount) 个重复项").font(.callout).foregroundStyle(.secondary)
                    Spacer()
                    Button("确认导入") { model.commitImport() }
                        .buttonStyle(.borderedProminent)
                        .disabled(preview.accounts.isEmpty && preview.vault.groups.isEmpty &&
                                  preview.vault.urls.isEmpty && preview.vault.logins.isEmpty)
                }
            }
        }
        if model.importFileName == nil {
            LibraryPanel(title: "导入前会检查重复项", symbol: "checkmark.shield") {
                Text("已有账号和登录项会保留。加密文件需要先输入备份密码才能预览。")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}
