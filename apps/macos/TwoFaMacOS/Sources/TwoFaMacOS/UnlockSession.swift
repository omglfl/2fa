import AppKit
import Combine
import LocalAuthentication

@MainActor
final class UnlockSession: NSObject, ObservableObject {
    @Published private(set) var isUnlocked = false
    @Published private(set) var isAuthenticating = false
    @Published private(set) var errorMessage: String?

    private let idleTimeout: TimeInterval
    private var lastActivity = Date()
    private var idleTimer: Timer?
    private var eventMonitor: Any?
    private var authenticationContext: LAContext?

    init(idleTimeout: TimeInterval = 5 * 60) {
        self.idleTimeout = idleTimeout
        super.init()
        // 系统锁屏和切换用户不一定伴随睡眠，不能只等应用自己的闲置计时器。
        let center = NSWorkspace.shared.notificationCenter
        for event in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            center.addObserver(self, selector: #selector(systemLocked), name: event, object: nil)
        }
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(systemLocked), name: Notification.Name("com.apple.screenIsLocked"), object: nil
        )
    }

    @objc private func systemLocked(_ notification: Notification) {
        lock()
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

        authenticationContext = context
        MainWindowController.current?.bringToFront()
        context.evaluatePolicy(
            .deviceOwnerAuthentication,
            localizedReason: "解锁 2FA 以显示验证码"
        ) { [weak self] success, error in
            Task { @MainActor in
                guard let self, self.authenticationContext === context else { return }
                self.authenticationContext = nil
                self.isAuthenticating = false
                // 系统面板不触发 AppKit 的 sheet 通知。用户完成或主动取消后将焦点交还给原页面。
                if success || (error as? LAError)?.code == .userCancel {
                    MainWindowController.current?.bringToFront()
                }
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
        // 取消尚未完成的身份验证，旧回调不能重新解锁或继续之前的敏感操作。
        authenticationContext?.invalidate()
        authenticationContext = nil
        isUnlocked = false
        isAuthenticating = false
        errorMessage = nil
        stopIdleMonitoring()
        ExpiringClipboard.clearIfOwned()
        // 取消的文件面板不能把用户在下一次解锁后选中的路径交给上一个会话。
        var sheet = MainWindowController.current?.window?.attachedSheet
        while let current = sheet {
            if let panel = current as? NSSavePanel {
                panel.cancel(nil)
                break
            }
            sheet = current.attachedSheet
        }
        NotificationCenter.default.post(name: .libraryDidLock, object: nil)
    }

    func verifySensitiveAction(
        reason: String,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        guard isUnlocked else {
            completion(.failure(LocalAuthenticationError.notUnlocked))
            return
        }
        guard !isAuthenticating, authenticationContext == nil else {
            completion(.failure(LocalAuthenticationError.authenticationInProgress))
            return
        }

        let context = LAContext()
        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            completion(.failure(policyError ?? LocalAuthenticationError.unavailable))
            return
        }
        authenticationContext = context
        MainWindowController.current?.bringToFront()
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { [weak self] success, error in
            Task { @MainActor in
                guard let self, self.authenticationContext === context, self.isUnlocked else { return }
                self.authenticationContext = nil
                if success || (error as? LAError)?.code == .userCancel {
                    MainWindowController.current?.bringToFront()
                }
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
        NSWorkspace.shared.notificationCenter.removeObserver(self)
        DistributedNotificationCenter.default().removeObserver(self)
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
            guard let self, self.isUnlocked else { return event }
            let now = Date()
            // 休眠或主线程繁忙可能延迟计时器，超时后的第一次操作不能重新延长会话。
            guard now.timeIntervalSince(self.lastActivity) < self.idleTimeout else {
                self.lock()
                return nil
            }
            self.lastActivity = now
            return event
        }
        let timer = Timer(timeInterval: min(1, idleTimeout), repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self,
                      self.isUnlocked,
                      Date().timeIntervalSince(self.lastActivity) >= self.idleTimeout else { return }
                self.lock()
            }
        }
        idleTimer = timer
        RunLoop.main.add(timer, forMode: .common)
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

extension Notification.Name {
    static let libraryDidLock = Notification.Name("com.liaofl.twofa.libraryDidLock")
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
