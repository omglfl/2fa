import SwiftUI

struct BackupView: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model = BackupViewModel()
    @State private var showingWebDAV = false
    let authenticate: (String, @escaping (Result<Void, Error>) -> Void) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack { Text("备份与恢复").font(.title2.weight(.semibold)); Spacer(); Button("关闭") { dismiss() } }

            GroupBox("加密备份（推荐）") {
                VStack(alignment: .leading, spacing: 10) {
                    SecureField("备份密码", text: $model.password)
                    SecureField("再次输入密码", text: $model.passwordConfirmation)
                    HStack { Text("密码只用于本次导出，不会保存。").font(.caption).foregroundStyle(.secondary); Spacer()
                        Button("导出加密 JSON") { authenticate("验证身份以导出包含 OTP secret 和密码的加密备份") { if case .success = $0 { model.exportEncrypted() } } }
                    }
                }.padding(8)
            }

            GroupBox("导入") {
                VStack(alignment: .leading, spacing: 10) {
                    HStack { Button("选择备份文件…") { model.chooseImportFile() }; Text("支持加密/明文 JSON、otpauth 文本和 2FAS JSON").font(.caption).foregroundStyle(.secondary) }
                    if model.pendingEncryptedDocument != nil {
                        HStack { SecureField("备份密码", text: $model.importPassword); Button("解密并预览") { model.decryptPendingImport() } }
                    }
                    if let preview = model.preview {
                        VStack(alignment: .leading, spacing: 5) {
                            Text("可导入 \(preview.accounts.count) 个 OTP 账号、\(preview.vault.groups.count) 个分组和 \(preview.vault.logins.count) 个登录项").fontWeight(.medium)
                            Text("来源：\(preview.source)；跳过重复 \(preview.skippedCount) 个").font(.caption).foregroundStyle(.secondary)
                            Button("确认导入") { model.commitImport() }
                                .disabled(preview.accounts.isEmpty && preview.vault.groups.isEmpty && preview.vault.logins.isEmpty)
                        }
                    }
                }.padding(8)
            }

            HStack {
                Button("WebDAV 同步…") { showingWebDAV = true }
                Button("导出明文 JSON…") { authenticate("验证身份以导出明文 OTP secret 和密码") { if case .success = $0 { model.exportPlaintext() } } }
                    .foregroundStyle(.red)
                Text("明文文件包含可直接读取的 secret 和密码，请仅在受控环境使用。").font(.caption).foregroundStyle(.secondary)
                Spacer()
                if model.isWorking { ProgressView().controlSize(.small) }
            }
            if let message = model.statusMessage { Text(message).font(.caption).foregroundStyle(.green) }
        }
        .padding(20).frame(width: 600, height: 470)
        .sheet(isPresented: $showingWebDAV) {
            WebDAVView(authenticate: authenticate)
        }
        .alert("操作失败", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })) {
            Button("好") { model.errorMessage = nil }
        } message: { Text(model.errorMessage ?? "未知错误") }
    }
}
