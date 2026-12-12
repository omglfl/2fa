import AppKit
import Combine
import SwiftUI

struct MainWindowView: View {
    @State private var searchText = ""
    @State private var pendingImportURI: String?
    @State private var showingCameraScanner = false
    @State private var showingTrash = false
    @State private var showingVault = false
    @State private var showingBackup = false
    @State private var showingSettings = false
    @State private var webDAVInitialAction: WebDAVInitialAction?
    @State private var pendingTrashAccountID: String?
    @StateObject private var unlockSession = UnlockSession()
    @StateObject private var viewModel = MainWindowViewModel()

    private let refreshTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    private var visibleAccounts: [AccountListEntry] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return viewModel.accounts }
        return viewModel.accounts.filter {
            $0.issuer.localizedCaseInsensitiveContains(query)
                || $0.accountName.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        ZStack {
            Rectangle()
                .fill(.ultraThinMaterial)
                .ignoresSafeArea()

            VStack(spacing: 0) {
                if unlockSession.isUnlocked {
                    toolbar
                    Divider().opacity(0.55)

                    ZStack {
                        VirtualAccountList(
                            items: visibleAccounts,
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
                            .opacity(visibleAccounts.isEmpty ? 0 : 1)

                        if visibleAccounts.isEmpty {
                            emptyState
                        }
                        if viewModel.isLoading {
                            ProgressView()
                                .controlSize(.small)
                        }
                    }
                } else {
                    lockedState
                }
            }
        }
        .frame(minWidth: 620, minHeight: 420)
        .onAppear { unlockSession.unlock() }
        .onChange(of: unlockSession.isUnlocked) { unlocked in
            viewModel.setUnlocked(unlocked)
            if !unlocked {
                showingCameraScanner = false
                showingTrash = false
                showingVault = false
                showingBackup = false
                showingSettings = false
                pendingTrashAccountID = nil
            }
            if unlocked, let pendingImportURI {
                viewModel.handleExternalImportURI(pendingImportURI)
                self.pendingImportURI = nil
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .otpAuthURLReceived)) { notification in
            guard let uri = (notification.object as? URL)?.absoluteString else { return }
            if unlockSession.isUnlocked {
                viewModel.handleExternalImportURI(uri)
            } else {
                pendingImportURI = uri
                unlockSession.unlock()
            }
        }
        .onReceive(refreshTimer) { date in
            viewModel.refreshVisibleCodes(at: date)
        }
        .onReceive(NotificationCenter.default.publisher(for: .syncSnapshotApplied)) { _ in
            viewModel.reloadAfterExternalRestore()
        }
        .sheet(item: $viewModel.editorDraft, onDismiss: viewModel.dismissEditor) { draft in
            AccountEditorView(draft: draft, onSave: viewModel.saveEditor)
        }
        .sheet(isPresented: $showingCameraScanner) {
            CameraQRCodeScannerView(
                onCode: viewModel.prepareQRCodePayload,
                onError: { viewModel.errorMessage = $0 }
            )
        }
        .sheet(item: $viewModel.importPreview) { preview in
            ImportPreviewView(preview: preview, onImport: viewModel.commitImport)
        }
        .sheet(isPresented: $showingTrash) {
            TrashView(
                items: viewModel.trashedAccounts,
                isLoading: viewModel.isLoadingTrash,
                onRefresh: viewModel.loadTrash,
                onRestore: viewModel.restoreFromTrash,
                onPermanentlyDelete: viewModel.permanentlyDeleteFromTrash
            )
        }
        .sheet(item: $viewModel.qrCodeExport, onDismiss: viewModel.clearAccountQRCode) { export in
            AccountQRCodeView(export: export)
        }
        .sheet(isPresented: $showingVault) {
            VaultView(otpAccounts: viewModel.accounts) { reason, completion in
                unlockSession.verifySensitiveAction(reason: reason, completion: completion)
            }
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
            titleVisibility: .visible
        ) {
            Button("移入回收站", role: .destructive) {
                if let id = pendingTrashAccountID {
                    viewModel.moveToTrash(id: id)
                }
                pendingTrashAccountID = nil
            }
            Button("取消", role: .cancel) { pendingTrashAccountID = nil }
        } message: {
            Text("账号可以稍后从回收站恢复。")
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
            NSApp.keyWindow?.performClose(nil)
        }
    }

    private var toolbar: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("验证码")
                    .font(.system(size: 18, weight: .semibold))
                Text("\(viewModel.accounts.count) 个账号")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            .fixedSize(horizontal: true, vertical: false)
            .layoutPriority(1)

            Spacer(minLength: 16)

            Menu {
                Button("手动添加", systemImage: "keyboard") {
                    viewModel.beginNewAccount()
                }
                Divider()
                Button("使用摄像头扫描", systemImage: "camera") {
                    showingCameraScanner = true
                }
                Button("从图片扫描", systemImage: "photo") {
                    viewModel.importQRCodeFromImage()
                }
                Divider()
                Button("从剪贴板导入", systemImage: "doc.on.clipboard") {
                    viewModel.importFromClipboard()
                }
                Button("从文本文件导入", systemImage: "doc") {
                    viewModel.importFromFile()
                }
            } label: {
                Image(systemName: "plus")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize(horizontal: true, vertical: false)
            .help("添加账号")

            Button {
                showingTrash = true
            } label: {
                Image(systemName: "trash")
            }
            .buttonStyle(.borderless)
            .help("回收站")

            Button {
                showingVault = true
            } label: {
                Image(systemName: "folder.badge.key")
            }
            .buttonStyle(.borderless)
            .help("密码库")

            Button {
                showingBackup = true
            } label: {
                Image(systemName: "externaldrive.badge.timemachine")
            }
            .buttonStyle(.borderless)
            .help("备份与恢复")

            Button {
                webDAVInitialAction = .upload
            } label: {
                Image(systemName: "icloud.and.arrow.up")
            }
            .buttonStyle(.borderless)
            .help("同步到远程 WebDAV")

            Button {
                webDAVInitialAction = .download
            } label: {
                Image(systemName: "icloud.and.arrow.down")
            }
            .buttonStyle(.borderless)
            .help("从远程 WebDAV 同步")

            Button {
                showingSettings = true
            } label: {
                Image(systemName: "gearshape")
            }
            .buttonStyle(.borderless)
            .help("设置")

            Button {
                unlockSession.lock()
            } label: {
                Image(systemName: "lock")
            }
            .buttonStyle(.borderless)
            .help("立即锁定")

            HStack(spacing: 7) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                TextField("搜索账号", text: $searchText)
                    .textFieldStyle(.plain)

                if !searchText.isEmpty {
                    Button {
                        searchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.tertiary)
                    .help("清除搜索")
                }
            }
            .padding(.horizontal, 10)
            .frame(width: 210, height: 30)
            .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 7))
            .overlay {
                RoundedRectangle(cornerRadius: 7)
                    .stroke(.primary.opacity(0.10), lineWidth: 1)
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, 4)
        .frame(height: 56)
    }

    private var emptyState: some View {
        VStack(spacing: 10) {
            Image(systemName: searchText.isEmpty ? "lock.shield" : "magnifyingglass")
                .font(.system(size: 30, weight: .medium))
                .foregroundStyle(.secondary)
            Text(searchText.isEmpty ? "暂无账号" : "没有匹配的账号")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(.secondary)
        }
    }

    private var lockedState: some View {
        VStack(spacing: 12) {
            Image(systemName: "lock.shield")
                .font(.system(size: 34, weight: .medium))
                .foregroundStyle(.secondary)
            Text("2FA 已锁定")
                .font(.system(size: 16, weight: .semibold))
            if let errorMessage = unlockSession.errorMessage {
                Text(errorMessage)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 360)
            }
            Button(unlockSession.isAuthenticating ? "正在解锁…" : "解锁") {
                unlockSession.unlock()
            }
            .buttonStyle(.borderedProminent)
            .disabled(unlockSession.isAuthenticating)
        }
    }

    private func requestAccountQRCode(id: String) {
        unlockSession.verifySensitiveAction(reason: "验证身份以显示包含 secret 的账号二维码") { result in
            switch result {
            case .success:
                viewModel.prepareAccountQRCode(id: id)
            case let .failure(error):
                viewModel.errorMessage = error.localizedDescription
            }
        }
    }
}
