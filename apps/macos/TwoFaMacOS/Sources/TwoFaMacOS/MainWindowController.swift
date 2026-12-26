import AppKit
import SwiftUI

final class MainWindowController: NSWindowController, NSWindowDelegate {
    // 系统认证面板位于进程外，回调时 NSApp.keyWindow 可能已为空。
    private(set) static weak var current: MainWindowController?

    private var editingMonitor: Any?

    init() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 864, height: 660),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.title = "2FA"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isOpaque = false
        window.backgroundColor = .clear
        window.hasShadow = true
        window.minSize = NSSize(width: 640, height: 450)
        window.isReleasedWhenClosed = false
        window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]

        super.init(window: window)
        Self.current = self
        window.delegate = self
        window.contentViewController = NSHostingController(rootView: MainWindowView { [weak self] in
            self?.bringToFront()
        })
        for name in [NSWindow.willBeginSheetNotification, NSWindow.didEndSheetNotification] {
            NotificationCenter.default.addObserver(self, selector: #selector(sheetChanged), name: name, object: nil)
        }
        if !window.setFrameUsingName("TwoFaMainWindow") { window.center() }
        window.setFrameAutosaveName("TwoFaMainWindow")

        // 菜单栏应用没有标准“编辑”菜单。仅转发当前窗口及其表单的文本编辑命令。
        editingMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak window] event in
            guard let window, let active = event.window, active.isKeyWindow,
                  !(active is NSSavePanel), let editor = active.firstResponder as? NSTextView,
                  !editor.hasMarkedText() else { return event }
            var root = active
            while let parent = root.sheetParent { root = parent }
            guard root === window else { return event }
            let flags = event.modifierFlags.intersection([.command, .control, .option, .shift])
            let key = event.charactersIgnoringModifiers?.lowercased()
            if flags == [.command, .shift], key == "z", editor.isEditable {
                editor.undoManager?.redo()
                return nil
            }
            guard flags == .command else { return event }
            // 不向密码框转发剪切和复制，保留系统的安全输入限制。
            if (key == "c" || key == "x"), editor.delegate is NSSecureTextField { return event }
            switch key {
            case "a": editor.selectAll(nil)
            case "c": editor.copy(nil)
            case "x" where editor.isEditable: editor.cut(nil)
            case "v" where editor.isEditable: editor.paste(nil)
            case "z" where editor.isEditable: editor.undoManager?.undo()
            default: return event
            }
            return nil
        }
    }

    deinit {
        if let editingMonitor { NSEvent.removeMonitor(editingMonitor) }
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    func showAndActivate() {
        guard let window else { return }
        if NSApp.isHidden { NSApp.unhideWithoutActivation() }
        if window.isMiniaturized { window.deminiaturize(nil) }
        if !window.isVisible { showWindow(nil) }
        bringToFront()
    }

    @objc private func sheetChanged(_ notification: Notification) {
        guard let parent = notification.object as? NSWindow else { return }
        var root = parent
        while let ancestor = root.sheetParent { root = ancestor }
        guard root === window else { return }

        // 等 AppKit 挂载或移除子窗口后再取最上层页面。后台自动锁定关闭弹窗时不唤醒应用。
        let opening = notification.name == NSWindow.willBeginSheetNotification
        guard opening || NSApp.isActive else { return }
        if opening, !NSApp.isActive, parent.isVisible {
            NSApp.activate(ignoringOtherApps: true)
        }
        DispatchQueue.main.async { [weak self, weak parent] in
            guard let self, let parent, parent.isVisible else { return }
            if opening, parent.attachedSheet == nil { return }
            self.bringToFront()
        }
    }

    @discardableResult
    func bringToFront() -> NSWindow? {
        guard let window, window.isVisible, !window.isMiniaturized, !NSApp.isHidden else { return nil }
        // 菜单栏应用从其他 App 呼出时，单独调用 activate() 可能只前移窗口而未取得键盘焦点。
        if !NSApp.isActive { NSApp.activate(ignoringOtherApps: true) }
        // 仅在用户打开窗口或页面时前移一次，保留普通层级，避免盖过文件选择器和编辑表单。
        var front = NSApp.modalWindow ?? window
        while let sheet = front.attachedSheet { front = sheet }
        front.makeKeyAndOrderFront(nil)
        // 系统面板交还焦点时，isActive 可能已更新而屏幕上的前后顺序还没有更新。
        front.orderFrontRegardless()
        return front
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }
}

extension NSSavePanel {
    // NSOpenPanel 同样继承此方法。面板绑定触发操作的最内层页面，避免独立 runModal 窗口落到其他应用后面。
    @MainActor
    func selectURL() async -> URL? {
        guard let parent = MainWindowController.current?.bringToFront() else { return nil }
        let result = await beginSheetModal(for: parent)
        guard result == .OK, parent.isVisible else { return nil }
        return url
    }
}
