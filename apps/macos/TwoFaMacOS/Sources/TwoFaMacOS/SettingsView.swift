import ServiceManagement
import SwiftUI

struct SettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @AppStorage("webdav.automaticSyncEnabled") private var automaticSyncEnabled = false
    @AppStorage("webdav.authorizationRequired") private var needsAuthorization = false
    @AppStorage("webdav.credentialsMissing") private var credentialsMissing = false
    @AppStorage("webdav.internalURL") private var internalURL = ""
    @AppStorage("webdav.externalURL") private var externalURL = ""
    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var showingBackup = false
    @State private var showingWebDAV = false
    @State private var errorMessage: String?
    let authenticate: (String, @escaping (Result<Void, Error>) -> Void) -> Void

    var body: some View {
        VStack(spacing: 0) {
            LibrarySheetHeader(title: "设置", symbol: "gearshape", subtitle: "启动、同步与安全") { dismiss() }
            Divider()
            ScrollView {
                VStack(spacing: 14) {
                    LibraryPanel(title: "通用", symbol: "switch.2") {
                        Toggle(isOn: Binding(get: { launchAtLogin }, set: updateLaunchAtLogin)) {
                            HStack { Text("登录时启动 2FA"); Spacer() }
                        }
                        Divider()
                        Toggle(isOn: Binding(get: { automaticSyncEnabled }, set: { enabled in
                            if enabled && (credentialsMissing || needsAuthorization || (internalURL.isEmpty && externalURL.isEmpty)) {
                                showingWebDAV = true
                            } else {
                                automaticSyncEnabled = enabled
                            }
                        })) {
                            HStack { Text("自动同步到 WebDAV"); Spacer() }
                        }
                    }
                    .toggleStyle(.switch)
                    LibraryPanel(title: "数据管理", symbol: "externaldrive") {
                        Button { showingBackup = true } label: {
                            HStack {
                                Text("备份与恢复")
                                Spacer()
                                Text("本地文件").foregroundStyle(.secondary)
                                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                            }.contentShape(Rectangle())
                        }
                        Divider()
                        Button { showingWebDAV = true } label: {
                            HStack {
                                Text("WebDAV 同步")
                                Spacer()
                                if needsAuthorization {
                                    Label("等待授权", systemImage: "key").foregroundStyle(.orange)
                                } else {
                                    Text(credentialsMissing || (internalURL.isEmpty && externalURL.isEmpty) ? "未配置" : "连接设置")
                                        .foregroundStyle(.secondary)
                                }
                                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                            }.contentShape(Rectangle())
                        }
                    }
                    .buttonStyle(.plain)
                    LibraryPanel(title: "安全", symbol: "lock.shield") {
                        HStack { Text("本地数据加密"); Spacer(); Text("AES-GCM · macOS 钥匙串").foregroundStyle(.secondary) }
                        HStack { Text("敏感操作验证"); Spacer(); Text("触控 ID 或系统密码").foregroundStyle(.secondary) }
                        Divider()
                        HStack { Text("闲置自动锁定"); Spacer(); Text("5 分钟").foregroundStyle(.secondary) }
                        HStack { Text("剪贴板自动清理"); Spacer(); Text("30 秒").foregroundStyle(.secondary) }
                    }
                }
                .padding(20)
            }
            LibraryFooter {
                LibraryMark(size: 24)
                Text("2FA for macOS").fontWeight(.medium)
                Spacer()
                Text("版本 \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.0")")
                    .foregroundStyle(.secondary)
            }
        }
        .frame(width: 540, height: 624)
        .background(LibraryStyle.sheetBackground)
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
