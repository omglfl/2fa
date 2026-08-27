import AppKit
import SwiftUI

struct StatusMenu: View {
    let onOpen: () -> Void

    var body: some View {
        Button("打开 2FA", systemImage: "rectangle.on.rectangle") {
            // 等菜单结束事件跟踪后再显示窗口，避免 accessory App 的窗口请求被菜单吞掉。
            DispatchQueue.main.async {
                onOpen()
            }
        }

        Divider()

        Button("关于 2FA", systemImage: "info.circle") {
            NSApp.activate(ignoringOtherApps: true)
            NSApp.orderFrontStandardAboutPanel(nil)
        }

        Divider()

        Button("退出 2FA", systemImage: "power") {
            NSApp.terminate(nil)
        }
        .keyboardShortcut("q")
    }
}
