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
    let export: AccountQRCodeExport

    var body: some View {
        VStack(spacing: 14) {
            VStack(spacing: 3) {
                Text(export.issuer)
                    .font(.system(size: 18, weight: .semibold))
                Text(export.accountName)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }

            Image(nsImage: export.image)
                .interpolation(.none)
                .resizable()
                .frame(width: 320, height: 320)
                .background(Color.white)
                .clipShape(RoundedRectangle(cornerRadius: 8))

            Label("二维码包含账号 secret，仅在可信设备上扫描", systemImage: "exclamationmark.shield")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)

            Button("完成") { dismiss() }
                .keyboardShortcut(.defaultAction)
        }
        .padding(22)
        .frame(width: 400, height: 470)
    }
}

private enum AccountQRCodeError: LocalizedError {
    case renderFailed

    var errorDescription: String? {
        "无法生成账号二维码"
    }
}
