import AppKit
import Combine
import SwiftUI

private enum LibrarySection {
    case codes, favorites, vault
}

struct MainWindowView: View {
    let onNavigate: () -> Void
    @AppStorage("webdav.authorizationRequired") private var syncNeedsAuthorization = false
    @State private var searchText = ""
    @State private var pendingImportURI: String?
    @State private var showingCameraScanner = false
    @State private var showingTrash = false
    @State private var section: LibrarySection = .codes
    @State private var showingBackup = false
    @State private var showingSettings = false
    @State private var webDAVInitialAction: WebDAVInitialAction?
    @State private var pendingTrashAccountID: String?
    @StateObject private var unlockSession = UnlockSession()
    @StateObject private var viewModel = MainWindowViewModel()

    private let refreshTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    private var visibleAccounts: [AccountListEntry] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let source = section == .favorites ? viewModel.accounts.filter(\.favorite) : viewModel.accounts
        guard !query.isEmpty else { return source }
        return source.filter {
            $0.issuer.localizedCaseInsensitiveContains(query) || $0.accountName.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        GeometryReader { geometry in
            if unlockSession.isUnlocked, let storageError = viewModel.storageError {
                LibraryEmptyState(symbol: "lock.trianglebadge.exclamationmark", title: "无法打开本地资料库",
                                  message: storageError) {
                    Button("锁定") { unlockSession.lock() }.keyboardShortcut("l")
                    Button("重试") { openLibrary() }.buttonStyle(.borderedProminent)
                }
                .background(LibraryStyle.surface.ignoresSafeArea())
            } else if unlockSession.isUnlocked {
                HStack(spacing: 0) {
                    sidebar(compact: geometry.size.height < 460)
                        .frame(width: geometry.size.width < 760 ? 174 : 184)
                        .background(.regularMaterial, ignoresSafeAreaEdges: [.top, .bottom, .leading])
                    Divider().ignoresSafeArea()
                    Group {
                        if section == .vault {
                            VaultView(otpAccounts: viewModel.accounts, linkedCode: viewModel.codeForCopy) { reason, completion in
                                unlockSession.verifySensitiveAction(reason: reason, completion: completion)
                            }
                        } else {
                            accountLibrary
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(LibraryStyle.surface, ignoresSafeAreaEdges: [.top, .bottom, .trailing])
                }
            } else {
                lockedState
            }
        }
        .frame(minWidth: 640, minHeight: 410)
        .tint(LibraryStyle.blue)
        .task {
            // 先让主窗口完成显示，再请求系统身份验证。
            await Task.yield()
            if !Task.isCancelled { unlockSession.unlock() }
        }
        .onChange(of: unlockSession.isUnlocked) { unlocked in
            if unlocked { openLibrary() }
        }
        .onReceive(NotificationCenter.default.publisher(for: .libraryDidLock)) { _ in
            viewModel.setUnlocked(false)
            pendingImportURI = nil
            showingCameraScanner = false
            showingTrash = false
            section = .codes
            searchText = ""
            webDAVInitialAction = nil
            showingBackup = false
            showingSettings = false
            pendingTrashAccountID = nil
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            viewModel.setCodesHidden(true)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            viewModel.setCodesHidden(false)
        }
        .onReceive(NotificationCenter.default.publisher(for: .otpAuthURLReceived)) { notification in
            guard let uri = (notification.object as? URL)?.absoluteString else { return }
            if unlockSession.isUnlocked, viewModel.storageError == nil {
                viewModel.importOtpAuthURI(uri)
            } else {
                pendingImportURI = uri
                unlockSession.unlock()
            }
        }
        .onReceive(refreshTimer) { date in
            // 菜单栏应用在关闭或被完全遮挡后仍常驻，后台不持续解密和刷新列表。
            if let window = MainWindowController.current?.window, !window.occlusionState.contains(.visible) { return }
            viewModel.refreshVisibleCodes(at: date)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didChangeOcclusionStateNotification)) { event in
            guard let window = event.object as? NSWindow, window === MainWindowController.current?.window,
                  window.occlusionState.contains(.visible) else { return }
            viewModel.refreshVisibleCodes()
        }
        .onReceive(NotificationCenter.default.publisher(for: .syncSnapshotApplied)) { _ in
            viewModel.reloadAfterExternalRestore()
        }
        .sheet(item: $viewModel.editorDraft, onDismiss: viewModel.dismissEditor) { draft in
            AccountEditorView(draft: draft) { edited in
                try await viewModel.saveEditor(edited)
                if edited.isNew {
                    searchText = ""
                    if !edited.favorite { section = .codes }
                }
            }
        }
        .sheet(isPresented: $showingCameraScanner) {
            CameraQRCodeScannerView(
                onCode: viewModel.prepareQRCodePayload,
                onError: { viewModel.errorMessage = $0 }
            )
        }
        .sheet(item: $viewModel.importPreview) { preview in
            ImportPreviewView(preview: preview) { selected in
                try await viewModel.commitImport(selected)
                section = .codes
                searchText = ""
            }
        }
        .sheet(isPresented: $showingTrash) {
            TrashView(
                items: viewModel.trashedAccounts,
                isLoading: viewModel.isLoadingTrash,
                onRefresh: viewModel.loadTrash,
                onRestore: { viewModel.updateTrash(ids: $0, permanentlyDelete: false) },
                onPermanentlyDelete: { viewModel.updateTrash(ids: $0, permanentlyDelete: true) }
            )
        }
        .sheet(item: $viewModel.qrCodeExport, onDismiss: viewModel.clearAccountQRCode) { export in
            AccountQRCodeView(export: export)
        }
        .sheet(isPresented: $showingBackup) {
            BackupView { reason, completion in
                unlockSession.verifySensitiveAction(reason: reason, completion: completion)
            }
        }
        .sheet(isPresented: $showingSettings) {
            SettingsView { reason, completion in
                unlockSession.verifySensitiveAction(reason: reason, completion: completion)
            }
        }
        .sheet(item: $webDAVInitialAction) { action in
            WebDAVView(initialAction: action) { reason, completion in
                unlockSession.verifySensitiveAction(reason: reason, completion: completion)
            }
        }
        .confirmationDialog(
            "将账号移入回收站？",
            isPresented: Binding(
                get: { pendingTrashAccountID != nil },
                set: { if !$0 { pendingTrashAccountID = nil } }
            ),
            titleVisibility: .visible, presenting: pendingTrashAccountID
        ) { id in
            Button("移入回收站", role: .destructive) { viewModel.moveToTrash(id: id) }
            Button("取消", role: .cancel) {}
        } message: { id in
            if let account = viewModel.accounts.first(where: { $0.id == id }) {
                Text("“\(account.issuer) · \(account.accountName)”可稍后从回收站恢复。")
            }
        }
        .alert(
            "操作失败",
            isPresented: Binding(
                get: { viewModel.errorMessage != nil },
                set: { if !$0 { viewModel.errorMessage = nil } }
            )
        ) {
            Button("好") { viewModel.errorMessage = nil }
        } message: {
            Text(viewModel.errorMessage ?? "未知错误")
        }
        .onExitCommand {
            if !searchText.isEmpty { searchText = "" } else { NSApp.keyWindow?.performClose(nil) }
        }
    }

    private func selectSection(_ destination: LibrarySection) {
        onNavigate()
        section = destination
        searchText = ""
    }

    private func sidebar(compact: Bool) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 10) {
                LibraryMark(size: 34)
                Text("2FA").font(.system(size: 21, weight: .bold, design: .rounded))
            }
            .padding(.leading, 10)
            .frame(height: compact ? 50 : 60)
            .padding(.bottom, compact ? 2 : 8)

            Text("资料库").font(.caption.weight(.medium)).foregroundStyle(.secondary)
                .padding(.leading, 12).padding(.bottom, 4)
            LibrarySidebarItem(title: "全部验证码", symbol: "square.grid.2x2", count: viewModel.accounts.count,
                               selected: section == .codes) {
                selectSection(.codes)
            }
            .keyboardShortcut("1")
            LibrarySidebarItem(title: "我的收藏", symbol: "star", count: viewModel.accounts.filter(\.favorite).count,
                               selected: section == .favorites) {
                selectSection(.favorites)
            }
            .keyboardShortcut("2")
            LibrarySidebarItem(title: "密码库", symbol: "key.horizontal", selected: section == .vault) {
                selectSection(.vault)
            }
            .keyboardShortcut("3")
            Text("管理").font(.caption.weight(.medium)).foregroundStyle(.secondary)
                .padding(.leading, 12).padding(.top, compact ? 8 : 18).padding(.bottom, 4)
            LibrarySidebarItem(title: "回收站", symbol: "trash") { showingTrash = true }
            LibrarySidebarItem(title: "备份与恢复", symbol: "externaldrive") { showingBackup = true }
            LibrarySidebarItem(title: "WebDAV 同步", symbol: syncNeedsAuthorization ? "key.fill" : "arrow.triangle.2.circlepath") {
                webDAVInitialAction = .configure
            }
            .help(syncNeedsAuthorization ? "自动同步等待钥匙串授权" : "打开 WebDAV 设置，右键可直接同步")
            .contextMenu {
                Button("同步到远程", systemImage: "icloud.and.arrow.up") { webDAVInitialAction = .upload }
                Button("从远程同步", systemImage: "icloud.and.arrow.down") { webDAVInitialAction = .download }
            }
            Spacer(minLength: 6)
            Divider().padding(.horizontal, 8).padding(.bottom, 5)
            HStack(spacing: 2) {
                LibrarySidebarItem(title: "设置", symbol: "gearshape") { showingSettings = true }
                    .keyboardShortcut(",")
                Button { unlockSession.lock() } label: {
                    Image(systemName: "lock").font(.system(size: 14, weight: .medium))
                        .frame(width: 32, height: 32)
                        .background(LibraryStyle.subtle, in: RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("立即锁定")
                .keyboardShortcut("l")
                .help("立即锁定 (⌘L)")
                .padding(.trailing, 4)
            }
        }
        .padding(.horizontal, 10)
        .padding(.bottom, compact ? 6 : 12)
    }

    private var accountLibrary: some View {
        let entries = visibleAccounts
        let searching = !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return VStack(spacing: 0) {
            HStack(spacing: 12) {
                Text(section == .favorites ? "我的收藏" : "验证码")
                    .font(.system(size: 22, weight: .bold))
                    .fixedSize()
                Spacer(minLength: 0)
                LibrarySearch(placeholder: "搜索服务或账号", text: $searchText) {
                    if searching, let first = entries.first { viewModel.copyCode(id: first.id) }
                }
                LibraryAddMenu(primaryTitle: "手动添加验证码", primaryAction: {
                    viewModel.beginNewAccount(favorite: section == .favorites)
                }) {
                    Button("使用摄像头扫描", systemImage: "camera") { showingCameraScanner = true }
                    Button("从图片扫描", systemImage: "photo") { viewModel.importQRCodeFromImage() }
                    Divider()
                    Button("从剪贴板导入", systemImage: "doc.on.clipboard") { viewModel.importFromClipboard() }
                    Button("从文本文件导入", systemImage: "doc") { viewModel.importFromFile() }
                }
            }
            .padding(.horizontal, 22)
            .frame(height: 62)
            Divider()
            ZStack {
                VirtualAccountList(
                    items: entries,
                    filter: (section == .favorites ? "favorites:" : "all:") + searchText,
                    onVisible: viewModel.accountBecameVisible,
                    onHidden: viewModel.accountBecameHidden,
                    onCopy: viewModel.copyCode,
                    onAdvanceHOTP: viewModel.advanceHOTP,
                    onEdit: viewModel.beginEditingAccount,
                    onShowQRCode: requestAccountQRCode,
                    onDelete: { pendingTrashAccountID = $0 },
                    onToggleFavorite: viewModel.toggleFavorite,
                    onMove: viewModel.moveAccount
                )
                if viewModel.isLoading && entries.isEmpty {
                    ProgressView().controlSize(.small)
                } else if entries.isEmpty {
                    if searching {
                        LibraryEmptyState(symbol: "magnifyingglass", title: "没有匹配的账号", message: "试试其他服务名称或账号。") {
                            Button("清除搜索") { searchText = "" }
                        }
                    } else if section == .favorites {
                        LibraryEmptyState(symbol: "star", title: "还没有收藏", message: "点击账号旁的星标，就能在这里快速找到它。") {
                            Button("查看全部验证码") { section = .codes }
                        }
                    } else {
                        LibraryEmptyState(symbol: "qrcode.viewfinder", title: "添加第一个账号", message: "扫描服务提供的二维码，或手动输入密钥。") {
                            Button("手动添加") { viewModel.beginNewAccount() }
                            Button("扫描二维码") { showingCameraScanner = true }.buttonStyle(.borderedProminent)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            HStack(spacing: 6) {
                if viewModel.copiedID != nil {
                    Label("验证码已复制，30 秒后自动清理", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                } else if searching && !entries.isEmpty {
                    Text("找到 \(entries.count) 个账号")
                    Spacer()
                    Label("回车复制第一条", systemImage: "return")
                } else {
                    Text("\(entries.count) 个账号")
                    Spacer()
                    if !entries.isEmpty {
                        Label("点击验证码复制", systemImage: "doc.on.doc")
                    }
                }
            }
            .font(.system(size: 12))
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, minHeight: 36, alignment: .leading)
            .padding(.horizontal, 22)
        }
    }

    private var lockedState: some View {
        VStack(spacing: 12) {
            LibraryMark(size: 80).padding(.bottom, 10)
            Text("2FA 已锁定").font(.system(size: 24, weight: .bold))
            Text(unlockSession.errorMessage ?? "使用触控 ID 或 Mac 登录密码查看账号。")
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 360)
            Button { unlockSession.unlock() } label: {
                Label(unlockSession.isAuthenticating ? "正在解锁…" : "解锁 2FA", systemImage: "lock.open.fill")
                    .frame(minWidth: 122)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .disabled(unlockSession.isAuthenticating)
            .padding(.top, 10)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background {
            LibraryStyle.surface.ignoresSafeArea()
            RadialGradient(colors: [LibraryStyle.blue.opacity(0.10), .clear], center: .center,
                           startRadius: 10, endRadius: 340).ignoresSafeArea()
        }
    }

    private func openLibrary() {
        // 外部导入只有在身份验证和本地资料库授权均成功后才能继续。
        guard unlockSession.isUnlocked else { return }
        viewModel.setUnlocked(true)
        // 首次打开资料库可能需要另一个系统钥匙串授权框。
        onNavigate()
        if viewModel.storageError == nil, let pendingImportURI {
            viewModel.importOtpAuthURI(pendingImportURI)
            self.pendingImportURI = nil
        }
    }

    private func requestAccountQRCode(id: String) {
        unlockSession.verifySensitiveAction(reason: "验证身份以显示包含密钥的账号二维码") { result in
            switch result {
            case .success:
                viewModel.prepareAccountQRCode(id: id)
            case let .failure(error):
                viewModel.errorMessage = error.localizedDescription
            }
        }
    }
}
