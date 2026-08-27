import ServiceManagement
import SwiftUI

struct SettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @AppStorage("webdav.automaticSyncEnabled") private var automaticSyncEnabled = false
    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var showingBackup = false
    @State private var showingWebDAV = false
    @State private var errorMessage: String?
    let authenticate: (String, @escaping (Result<Void, Error>) -> Void) -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack { Text("设置").font(.title2.weight(.semibold)); Spacer(); Button("关闭") { dismiss() } }.padding(16)
            Divider()
            TabView {
                Form {
                    Toggle("登录时启动 2FA", isOn: Binding(get: { launchAtLogin }, set: updateLaunchAtLogin))
                    Toggle("数据变化后自动同步 WebDAV", isOn: $automaticSyncEnabled)
                    Text("自动同步会在数据变化后延迟 5 秒执行，并每 15 分钟重试待处理任务。")
                        .font(.caption).foregroundStyle(.secondary)
                }.formStyle(.grouped).tabItem { Label("通用", systemImage: "gear") }

                Form {
                    LabeledContent("本地数据", value: "SQLite + AES-GCM")
                    LabeledContent("主密钥", value: "macOS Keychain")
                    LabeledContent("敏感操作", value: "Touch ID / 系统密码")
                    Text("OTP secret、密码库密码和同步加密密码不会以明文写入本地数据库。")
                        .font(.caption).foregroundStyle(.secondary)
                }.formStyle(.grouped).tabItem { Label("安全", systemImage: "lock.shield") }

                VStack(spacing: 16) {
                    Button("本地备份与恢复…") { showingBackup = true }
                    Button("WebDAV 同步设置…") { showingWebDAV = true }
                    Text("加密备份、明文导入导出、WebDAV 双地址和冲突合并统一从这里进入。")
                        .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
                    .tabItem { Label("备份与同步", systemImage: "arrow.triangle.2.circlepath") }

                VStack(spacing: 8) {
                    Image(systemName: "lock.shield.fill").font(.system(size: 36))
                    Text("2FA for macOS").font(.headline)
                    Text("版本 0.1.0（1）").foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
                    .tabItem { Label("关于", systemImage: "info.circle") }
            }.padding(12)
        }
        .frame(width: 650, height: 470)
        .sheet(isPresented: $showingBackup) { BackupView(authenticate: authenticate) }
        .sheet(isPresented: $showingWebDAV) { WebDAVView(authenticate: authenticate) }
        .alert("设置失败", isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })) {
            Button("好") { errorMessage = nil }
        } message: { Text(errorMessage ?? "未知错误") }
    }

    private func updateLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled { try SMAppService.mainApp.register() }
            else { try SMAppService.mainApp.unregister() }
            launchAtLogin = enabled
        } catch {
            launchAtLogin = SMAppService.mainApp.status == .enabled
            errorMessage = error.localizedDescription
        }
    }
}
