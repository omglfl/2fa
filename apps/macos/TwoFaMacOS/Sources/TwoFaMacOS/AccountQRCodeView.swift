import AppKit
import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI

struct AccountQRCodeExport: Identifiable {
    let id = UUID()
    let issuer: String
    let accountName: String
    let image: NSImage
}

enum AccountQRCodeRenderer {
    static func render(_ value: String) throws -> NSImage {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(value.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { throw AccountQRCodeError.renderFailed }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        let context = CIContext(options: [.useSoftwareRenderer: false])
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else {
            throw AccountQRCodeError.renderFailed
        }
        return NSImage(cgImage: cgImage, size: NSSize(width: 320, height: 320))
    }
}

struct AccountQRCodeView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var active = NSApp.isActive
    let export: AccountQRCodeExport

    var body: some View {
        VStack(spacing: 0) {
            LibrarySheetHeader(title: "迁移二维码", symbol: "qrcode",
                               subtitle: [export.issuer, export.accountName].filter { !$0.isEmpty }.joined(separator: " · "))
            Divider()
            Spacer()
            Image(nsImage: export.image)
                .interpolation(.none).resizable()
                .frame(width: 288, height: 288)
                .padding(16)
                .background(Color.white, in: RoundedRectangle(cornerRadius: 14))
                .opacity(active ? 1 : 0)
                .overlay {
                    if !active { Label("回到 2FA 查看二维码", systemImage: "eye.slash") }
                }
                .accessibilityLabel("账号迁移二维码")
            Spacer()
            LibraryFooter {
                Image(systemName: "exclamationmark.shield.fill").foregroundStyle(.orange)
                Text("包含账号密钥，请仅在可信设备上扫描。")
                    .font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button("完成") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .frame(width: 442, height: 496)
        .background(LibraryStyle.sheetBackground)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in active = false }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in active = true }
        .onExitCommand { dismiss() }
    }
}

private enum AccountQRCodeError: LocalizedError {
    case renderFailed

    var errorDescription: String? {
        "无法生成账号二维码"
    }
}
