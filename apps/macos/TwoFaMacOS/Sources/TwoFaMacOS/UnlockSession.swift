import AppKit
import Combine
import LocalAuthentication

@MainActor
final class UnlockSession: ObservableObject {
    @Published private(set) var isUnlocked = false
    @Published private(set) var isAuthenticating = false
    @Published private(set) var errorMessage: String?

    private let idleTimeout: TimeInterval
    private var lastActivity = Date()
    private var idleTimer: Timer?
    private var eventMonitor: Any?
    private var isVerifyingSensitiveAction = false

    init(idleTimeout: TimeInterval = 5 * 60) {
        self.idleTimeout = idleTimeout
    }

    func unlock() {
        guard !isUnlocked, !isAuthenticating else { return }
        isAuthenticating = true
        errorMessage = nil

        let context = LAContext()
        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            isAuthenticating = false
            errorMessage = policyError?.localizedDescription ?? "当前 Mac 未配置可用的解锁方式"
            return
        }

        context.evaluatePolicy(
            .deviceOwnerAuthentication,
            localizedReason: "解锁 2FA 以显示验证码"
        ) { [weak self] success, error in
            Task { @MainActor in
                guard let self else { return }
                self.isAuthenticating = false
                if success {
                    self.isUnlocked = true
                    self.errorMessage = nil
                    self.startIdleMonitoring()
                } else {
                    self.errorMessage = error?.localizedDescription ?? "解锁失败"
                }
            }
        }
    }

    func lock() {
        isUnlocked = false
        isAuthenticating = false
        errorMessage = nil
        stopIdleMonitoring()
    }

    func verifySensitiveAction(
        reason: String,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        guard isUnlocked else {
            completion(.failure(LocalAuthenticationError.notUnlocked))
            return
        }
        guard !isAuthenticating, !isVerifyingSensitiveAction else {
            completion(.failure(LocalAuthenticationError.authenticationInProgress))
            return
        }

        let context = LAContext()
        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            completion(.failure(policyError ?? LocalAuthenticationError.unavailable))
            return
        }
        isVerifyingSensitiveAction = true
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { [weak self] success, error in
            Task { @MainActor in
                guard let self else { return }
                self.isVerifyingSensitiveAction = false
                if success {
                    self.lastActivity = Date()
                    completion(.success(()))
                } else {
                    completion(.failure(error ?? LocalAuthenticationError.failed))
                }
            }
        }
    }

    deinit {
        idleTimer?.invalidate()
        if let eventMonitor {
            NSEvent.removeMonitor(eventMonitor)
        }
    }

    private func startIdleMonitoring() {
        stopIdleMonitoring()
        lastActivity = Date()
        let activityMask: NSEvent.EventTypeMask = [
            .keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown,
            .scrollWheel, .mouseMoved, .leftMouseDragged, .rightMouseDragged
        ]
        eventMonitor = NSEvent.addLocalMonitorForEvents(matching: activityMask) { [weak self] event in
            Task { @MainActor in self?.lastActivity = Date() }
            return event
        }
        idleTimer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self,
                      self.isUnlocked,
                      Date().timeIntervalSince(self.lastActivity) >= self.idleTimeout else { return }
                self.lock()
            }
        }
    }

    private func stopIdleMonitoring() {
        idleTimer?.invalidate()
        idleTimer = nil
        if let eventMonitor {
            NSEvent.removeMonitor(eventMonitor)
            self.eventMonitor = nil
        }
    }
}

private enum LocalAuthenticationError: LocalizedError {
    case notUnlocked
    case authenticationInProgress
    case unavailable
    case failed

    var errorDescription: String? {
        switch self {
        case .notUnlocked: "2FA 尚未解锁"
        case .authenticationInProgress: "系统认证正在进行中"
        case .unavailable: "当前 Mac 未配置可用的系统认证方式"
        case .failed: "系统认证失败"
        }
    }
}
