import AppKit

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var mainWindowController: MainWindowController?
    private let autoSyncCoordinator = WebDAVAutoSyncCoordinator()

    func applicationDidFinishLaunching(_ notification: Notification) {
        // 菜单栏应用保持后台常驻，不占用程序坞位置。
        NSApp.setActivationPolicy(.accessory)
        autoSyncCoordinator.start()

        // 用户手动启动菜单栏应用时主动显示主窗口，登录项自启动仍保持静默。
        let launchReason = NSAppleEventManager.shared().currentAppleEvent?
            .paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue
        guard launchReason != OSType(keyAELaunchedAsLogInItem) else { return }
        DispatchQueue.main.async { [weak self] in
            // 通过 otpauth URL 启动时，打开事件可能已创建窗口。
            guard let self, self.mainWindowController == nil else { return }
            self.showMainWindow()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        ExpiringClipboard.clearIfOwned()
    }

    func showMainWindow() {
        let controller = mainWindowController ?? MainWindowController()
        mainWindowController = controller
        controller.showAndActivate()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        let supportedSchemes = ["otpauth", "otpauth-migration"]
        guard let url = urls.first(where: { supportedSchemes.contains($0.scheme?.lowercased() ?? "") }) else {
            return
        }
        showMainWindow()
        NotificationCenter.default.post(name: .otpAuthURLReceived, object: url)
    }
}

extension Notification.Name {
    static let otpAuthURLReceived = Notification.Name("twofa.otpAuthURLReceived")
}
