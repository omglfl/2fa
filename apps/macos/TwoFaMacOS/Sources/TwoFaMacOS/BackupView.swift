import SwiftUI

struct BackupView: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model = BackupViewModel()
    @State private var showingWebDAV = false
    let authenticate: (String, @escaping (Result<Void, Error>) -> Void) -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "externaldrive.badge.timemachine")
                    .font(.system(size: 18, weight: .medium))
                    .foregroundStyle(.secondary)
                Text("备份与恢复")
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

            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 10) {
                    Label("加密备份", systemImage: "lock.doc")
                        .font(.headline)
                    HStack(spacing: 10) {
                        SecureField("备份密码", text: $model.password)
                            .textFieldStyle(.roundedBorder)
                        SecureField("再次输入密码", text: $model.passwordConfirmation)
                            .textFieldStyle(.roundedBorder)
                        Button("导出加密 JSON") {
                            authenticate("验证身份以导出包含 OTP secret 和密码的加密备份") {
                                if case .success = $0 { model.exportEncrypted() }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    Text("密码只用于本次导出，不会保存。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Divider()

                VStack(alignment: .leading, spacing: 10) {
                    Label("导入备份", systemImage: "square.and.arrow.down")
                        .font(.headline)
                    HStack(spacing: 10) {
                        Button("选择备份文件…") { model.chooseImportFile() }
                        Text("支持加密/明文 JSON、otpauth 文本和 2FAS JSON")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if model.pendingEncryptedDocument != nil {
                        HStack(spacing: 10) {
                            SecureField("备份密码", text: $model.importPassword)
                                .textFieldStyle(.roundedBorder)
                                .frame(maxWidth: 300)
                            Button("解密并预览") { model.decryptPendingImport() }
                        }
                    }
                    if let preview = model.preview {
                        VStack(alignment: .leading, spacing: 5) {
                            Text("可导入 \(preview.accounts.count) 个 OTP 账号、\(preview.vault.groups.count) 个分组和 \(preview.vault.logins.count) 个登录项")
                                .fontWeight(.medium)
                            Text("来源：\(preview.source)；跳过重复 \(preview.skippedCount) 个")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Button("确认导入") { model.commitImport() }
                                .buttonStyle(.borderedProminent)
                                .disabled(preview.accounts.isEmpty && preview.vault.groups.isEmpty && preview.vault.logins.isEmpty)
                        }
                    }
                }

                Divider()

                HStack(spacing: 10) {
                    Button("WebDAV 同步…", systemImage: "icloud") { showingWebDAV = true }
                    Button("导出明文 JSON…", systemImage: "exclamationmark.triangle") {
                        authenticate("验证身份以导出明文 OTP secret 和密码") {
                            if case .success = $0 { model.exportPlaintext() }
                        }
                    }
                    .foregroundStyle(.red)
                    Spacer()
                    if model.isWorking { ProgressView().controlSize(.small) }
                }
                Text("明文文件包含可直接读取的 secret 和密码，请仅在受控环境使用。")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                if let message = model.statusMessage {
                    Label(message, systemImage: "checkmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                }

                Spacer(minLength: 0)
            }
            .padding(20)
        }
        .frame(width: 680, height: 440, alignment: .topLeading)
        .sheet(isPresented: $showingWebDAV) {
            WebDAVView(authenticate: authenticate)
        }
        .alert("操作失败", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })) {
            Button("好") { model.errorMessage = nil }
        } message: { Text(model.errorMessage ?? "未知错误") }
    }
}
