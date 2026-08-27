import Foundation

@MainActor
final class WebDAVAutoSyncCoordinator: NSObject {
    private var model: WebDAVViewModel?
    private var timer: Timer?

    func start() {
        NotificationCenter.default.addObserver(
            self, selector: #selector(dataChanged),
            name: Notification.Name("com.liaofl.twofa.syncDataChanged"), object: nil
        )
        timer = Timer.scheduledTimer(
            timeInterval: 15 * 60, target: self, selector: #selector(runScheduledSync),
            userInfo: nil, repeats: true
        )
        perform(#selector(runScheduledSync), with: nil, afterDelay: 10)
    }

    @objc private func dataChanged() {
        NSObject.cancelPreviousPerformRequests(
            withTarget: self, selector: #selector(runScheduledSync), object: nil
        )
        perform(#selector(runScheduledSync), with: nil, afterDelay: 5)
    }

    @objc private func runScheduledSync() {
        guard UserDefaults.standard.bool(forKey: "webdav.automaticSyncEnabled") else { return }
        if model == nil { model = WebDAVViewModel() }
        model?.uploadSnapshot()
    }

    deinit {
        timer?.invalidate()
        NotificationCenter.default.removeObserver(self)
    }
}
