import AVFoundation
import SwiftUI
import Vision

enum QRCodeImageScanner {
    static func scan(url: URL) async throws -> [String] {
        try await Task.detached(priority: .userInitiated) {
            let request = VNDetectBarcodesRequest()
            request.symbologies = [.qr]
            let handler = VNImageRequestHandler(url: url)
            try handler.perform([request])
            return request.results?.compactMap(\.payloadStringValue) ?? []
        }.value
    }
}

struct CameraQRCodeScannerView: View {
    @Environment(\.dismiss) private var dismiss
    let onCode: (String) -> Void
    let onError: (String) -> Void

    var body: some View {
        ZStack(alignment: .topTrailing) {
            CameraPreviewRepresentable { code in
                dismiss()
                // 等摄像头 sheet 完成关闭后再展示导入预览，避免两个 sheet 竞争。
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
                    onCode(code)
                }
            } onError: { message in
                dismiss()
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
                    onError(message)
                }
            }
            .overlay {
                RoundedRectangle(cornerRadius: 14)
                    .stroke(.white.opacity(0.85), lineWidth: 2)
                    .frame(width: 260, height: 260)
            }

            Button {
                dismiss()
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .font(.system(size: 22))
                    .symbolRenderingMode(.hierarchical)
            }
            .buttonStyle(.plain)
            .padding(14)
        }
        .frame(width: 620, height: 460)
    }
}

private struct CameraPreviewRepresentable: NSViewRepresentable {
    let onCode: (String) -> Void
    let onError: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onCode: onCode, onError: onError)
    }

    func makeNSView(context: Context) -> CameraPreviewView {
        let view = CameraPreviewView()
        context.coordinator.start(in: view)
        return view
    }

    func updateNSView(_ nsView: CameraPreviewView, context: Context) {}

    static func dismantleNSView(_ nsView: CameraPreviewView, coordinator: Coordinator) {
        coordinator.stop()
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        private let session = AVCaptureSession()
        private let sessionQueue = DispatchQueue(label: "twofa.camera.session")
        private let metadataQueue = DispatchQueue(label: "twofa.camera.metadata")
        private let onCode: (String) -> Void
        private let onError: (String) -> Void
        private var didCaptureCode = false

        init(onCode: @escaping (String) -> Void, onError: @escaping (String) -> Void) {
            self.onCode = onCode
            self.onError = onError
        }

        func start(in view: CameraPreviewView) {
            view.previewLayer.session = session
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized:
                configureAndStart()
            case .notDetermined:
                AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                    if granted {
                        self?.configureAndStart()
                    } else {
                        self?.reportError("未获得摄像头权限")
                    }
                }
            case .denied, .restricted:
                reportError("摄像头权限不可用，请在系统设置中允许 2FA 使用摄像头")
            @unknown default:
                reportError("无法确定摄像头权限状态")
            }
        }

        func stop() {
            sessionQueue.async { [session] in
                if session.isRunning {
                    session.stopRunning()
                }
            }
        }

        func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard !didCaptureCode,
                  let code = metadataObjects
                    .compactMap({ $0 as? AVMetadataMachineReadableCodeObject })
                    .first(where: { $0.type == .qr })?.stringValue else { return }
            didCaptureCode = true
            stop()
            DispatchQueue.main.async { [onCode] in onCode(code) }
        }

        private func configureAndStart() {
            sessionQueue.async { [weak self] in
                guard let self else { return }
                do {
                    guard let device = AVCaptureDevice.default(for: .video) else {
                        throw CameraScannerError.noCamera
                    }
                    let input = try AVCaptureDeviceInput(device: device)
                    let output = AVCaptureMetadataOutput()
                    self.session.beginConfiguration()
                    guard self.session.canAddInput(input), self.session.canAddOutput(output) else {
                        self.session.commitConfiguration()
                        throw CameraScannerError.configurationFailed
                    }
                    self.session.addInput(input)
                    self.session.addOutput(output)
                    output.setMetadataObjectsDelegate(self, queue: self.metadataQueue)
                    guard output.availableMetadataObjectTypes.contains(.qr) else {
                        self.session.commitConfiguration()
                        throw CameraScannerError.configurationFailed
                    }
                    output.metadataObjectTypes = [.qr]
                    self.session.commitConfiguration()
                    self.session.startRunning()
                } catch {
                    self.reportError(error.localizedDescription)
                }
            }
        }

        private func reportError(_ message: String) {
            DispatchQueue.main.async { [onError] in onError(message) }
        }
    }
}

private final class CameraPreviewView: NSView {
    let previewLayer = AVCaptureVideoPreviewLayer()

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        previewLayer.videoGravity = .resizeAspectFill
        layer = previewLayer
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func layout() {
        super.layout()
        previewLayer.frame = bounds
    }
}

private enum CameraScannerError: LocalizedError {
    case noCamera
    case configurationFailed

    var errorDescription: String? {
        switch self {
        case .noCamera: "没有检测到可用摄像头"
        case .configurationFailed: "无法启动二维码扫描器"
        }
    }
}
