import SwiftUI

@main
struct TwoFaMacOSApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        MenuBarExtra {
            StatusMenu {
                appDelegate.showMainWindow()
            }
        } label: {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 17, weight: .semibold))
                .symbolRenderingMode(.monochrome)
                .frame(width: 20, height: 18)
                .accessibilityLabel("2FA")
        }
        .menuBarExtraStyle(.menu)
    }
}
