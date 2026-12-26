import Foundation

@MainActor
final class WebDAVAutoSyncCoordinator: NSObject {
    private var model: WebDAVViewModel?
    private var timer: Timer?
    private var dataObserver: NSObjectProtocol?

    func start() {
        // 仓储从后台 actor 发出通知，防抖计时必须回到主线程的 RunLoop。
        dataObserver = NotificationCenter.default.addObserver(
            forName: Notification.Name("com.liaofl.twofa.syncDataChanged"), object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.dataChanged() }
        }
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
        let defaults = UserDefaults.standard
        // 未配置或等待钥匙串授权时保留队列，由前台授权后再继续。
        guard defaults.bool(forKey: "webdav.automaticSyncEnabled"),
              !defaults.bool(forKey: "webdav.authorizationRequired"),
              !defaults.bool(forKey: "webdav.credentialsMissing"),
              !defaults.bool(forKey: "webdav.waitingForUnlock"),
              ["webdav.internalURL", "webdav.externalURL"].contains(where: {
                  !(defaults.string(forKey: $0) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
              }) else { return }
        // 上一次上传耗时超过防抖间隔时，本次事件不能被直接丢弃。
        if model?.isWorking == true {
            dataChanged()
            return
        }
        // 每次触发时读取已保存的地址和凭据，不继续向旧配置定时上传。
        let next = WebDAVViewModel(automaticSync: true)
        guard next.errorMessage == nil else { return }
        model = next
        next.uploadSnapshot()
    }

    deinit {
        timer?.invalidate()
        if let dataObserver { NotificationCenter.default.removeObserver(dataObserver) }
    }
}
