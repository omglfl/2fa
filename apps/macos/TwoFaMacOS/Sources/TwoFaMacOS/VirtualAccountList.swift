import AppKit
import SwiftUI
import TwoFaCoreBridge
import TwoFaSecureStorage

struct AccountListEntry: Identifiable, Equatable {
    let id: String
    let issuer: String
    let accountName: String
    let tokenType: CoreOtpType
    var code: String
    var secondsRemaining: UInt64?
    let periodSeconds: UInt64
    var advancing = false
    var copied = false
    var counter: UInt64
    let favorite: Bool

    init(metadata: StoredOtpAccountMetadata) {
        id = metadata.id
        issuer = metadata.issuer
        accountName = metadata.accountName
        tokenType = metadata.tokenType
        code = "••• •••"
        secondsRemaining = nil
        periodSeconds = metadata.periodSeconds
        counter = metadata.counter
        favorite = metadata.favorite
    }
}

struct VirtualAccountList: NSViewRepresentable {
    let items: [AccountListEntry]
    let filter: String
    let onVisible: (String) -> Void
    let onHidden: (String) -> Void
    let onCopy: (String) -> Void
    let onAdvanceHOTP: (String) -> Void
    let onEdit: (String) -> Void
    let onShowQRCode: (String) -> Void
    let onDelete: (String) -> Void
    let onToggleFavorite: (String) -> Void
    let onMove: (String, Int) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    func makeNSView(context: Context) -> VirtualAccountScrollView {
        let scrollView = VirtualAccountScrollView()
        let layout = NSCollectionViewFlowLayout()
        let collectionView = NSCollectionView()

        layout.scrollDirection = .vertical
        layout.minimumLineSpacing = 2
        layout.minimumInteritemSpacing = 0
        layout.sectionInset = NSEdgeInsets(top: 8, left: 10, bottom: 8, right: 10)
        layout.itemSize = NSSize(width: 1, height: 72)

        collectionView.collectionViewLayout = layout
        collectionView.dataSource = context.coordinator
        collectionView.delegate = context.coordinator
        collectionView.isSelectable = false
        collectionView.backgroundColors = [.clear]
        collectionView.register(
            AccountCollectionItem.self,
            forItemWithIdentifier: AccountCollectionItem.reuseIdentifier
        )

        scrollView.drawsBackground = false
        scrollView.borderType = .noBorder
        scrollView.hasVerticalScroller = true
        scrollView.hasHorizontalScroller = false
        scrollView.autohidesScrollers = true
        scrollView.documentView = collectionView
        scrollView.onLayout = { [weak coordinator = context.coordinator, weak scrollView] in
            guard let scrollView else { return }
            coordinator?.updateItemWidth(in: scrollView)
        }
        scrollView.onScroll = { [weak coordinator = context.coordinator] in
            coordinator?.refreshHoverState()
        }

        context.coordinator.collectionView = collectionView
        context.coordinator.layout = layout
        DispatchQueue.main.async { [weak coordinator = context.coordinator, weak scrollView] in
            guard let scrollView else { return }
            coordinator?.updateItemWidth(in: scrollView)
        }
        return scrollView
    }

    static func dismantleNSView(_ scrollView: VirtualAccountScrollView, coordinator: Coordinator) {
        // 切换到密码库时 NSCollectionView 会整体离开视图，主动清理可见行的解密缓存。
        for item in coordinator.collectionView?.visibleItems() ?? [] {
            if let id = (item as? AccountCollectionItem)?.representedAccountID { coordinator.onHidden(id) }
        }
    }

    func updateNSView(_ scrollView: VirtualAccountScrollView, context: Context) {
        context.coordinator.updateCallbacks(from: self)
        let changedFilter = context.coordinator.filter != filter
        context.coordinator.filter = filter
        if changedFilter {
            scrollView.contentView.scroll(to: .zero)
            scrollView.reflectScrolledClipView(scrollView.contentView)
        }
        guard context.coordinator.items != items else { return }
        let keepsOrder = context.coordinator.items.map(\.id) == items.map(\.id)
        context.coordinator.items = items
        if keepsOrder {
            context.coordinator.refreshVisibleItems()
        } else {
            context.coordinator.collectionView?.reloadData()
        }
        context.coordinator.updateItemWidth(in: scrollView)
    }

    final class Coordinator: NSObject, NSCollectionViewDataSource, NSCollectionViewDelegate {
        var items: [AccountListEntry]
        var filter: String
        weak var collectionView: NSCollectionView?
        weak var layout: NSCollectionViewFlowLayout?
        var onVisible: (String) -> Void
        var onHidden: (String) -> Void
        var onCopy: (String) -> Void
        var onAdvanceHOTP: (String) -> Void
        var onEdit: (String) -> Void
        var onShowQRCode: (String) -> Void
        var onDelete: (String) -> Void
        var onToggleFavorite: (String) -> Void
        var onMove: (String, Int) -> Void

        init(parent: VirtualAccountList) {
            items = parent.items
            filter = parent.filter
            onVisible = parent.onVisible
            onHidden = parent.onHidden
            onCopy = parent.onCopy
            onAdvanceHOTP = parent.onAdvanceHOTP
            onEdit = parent.onEdit
            onShowQRCode = parent.onShowQRCode
            onDelete = parent.onDelete
            onToggleFavorite = parent.onToggleFavorite
            onMove = parent.onMove
        }

        func updateCallbacks(from parent: VirtualAccountList) {
            onVisible = parent.onVisible
            onHidden = parent.onHidden
            onCopy = parent.onCopy
            onAdvanceHOTP = parent.onAdvanceHOTP
            onEdit = parent.onEdit
            onShowQRCode = parent.onShowQRCode
            onDelete = parent.onDelete
            onToggleFavorite = parent.onToggleFavorite
            onMove = parent.onMove
        }

        func collectionView(_ collectionView: NSCollectionView, numberOfItemsInSection section: Int) -> Int {
            items.count
        }

        func collectionView(
            _ collectionView: NSCollectionView,
            itemForRepresentedObjectAt indexPath: IndexPath
        ) -> NSCollectionViewItem {
            guard let item = collectionView.makeItem(
                withIdentifier: AccountCollectionItem.reuseIdentifier,
                for: indexPath
            ) as? AccountCollectionItem else {
                return NSCollectionViewItem()
            }
            configure(item, with: items[indexPath.item])
            return item
        }

        func collectionView(
            _ collectionView: NSCollectionView,
            didEndDisplaying item: NSCollectionViewItem,
            forRepresentedObjectAt indexPath: IndexPath
        ) {
            guard let item = item as? AccountCollectionItem else { return }
            if let id = item.representedAccountID {
                onHidden(id)
            }
            item.releaseContent()
        }

        func collectionView(
            _ collectionView: NSCollectionView,
            willDisplay item: NSCollectionViewItem,
            forRepresentedObjectAt indexPath: IndexPath
        ) {
            guard let item = item as? AccountCollectionItem,
                  items.indices.contains(indexPath.item) else { return }
            let entry = items[indexPath.item]
            configure(item, with: entry)
            item.refreshHoverState()
            onVisible(entry.id)
        }

        private func configure(_ item: AccountCollectionItem, with entry: AccountListEntry) {
            item.configure(
                with: entry,
                onCopy: onCopy,
                onAdvanceHOTP: onAdvanceHOTP,
                onEdit: onEdit,
                onShowQRCode: onShowQRCode,
                onDelete: onDelete,
                onToggleFavorite: onToggleFavorite,
                onMove: onMove
            )
        }

        func refreshVisibleItems() {
            guard let collectionView else { return }
            for indexPath in collectionView.indexPathsForVisibleItems() where items.indices.contains(indexPath.item) {
                guard let item = collectionView.item(at: indexPath) as? AccountCollectionItem else { continue }
                configure(item, with: items[indexPath.item])
            }
        }

        func refreshHoverState() {
            guard let collectionView else { return }
            for indexPath in collectionView.indexPathsForVisibleItems() {
                (collectionView.item(at: indexPath) as? AccountCollectionItem)?.refreshHoverState()
            }
        }

        // 固定行高并只随可视区域宽度更新，避免滚动时反复测量全部账号。
        func updateItemWidth(in scrollView: NSScrollView) {
            guard let layout else { return }
            let insets = layout.sectionInset
            let width = max(1, scrollView.contentView.bounds.width - insets.left - insets.right)
            guard abs(layout.itemSize.width - width) > 0.5 else { return }
            layout.itemSize = NSSize(width: width, height: 72)
            layout.invalidateLayout()
        }
    }
}

final class VirtualAccountScrollView: NSScrollView {
    var onLayout: (() -> Void)?
    var onScroll: (() -> Void)?

    override func layout() {
        super.layout()
        onLayout?()
    }

    override func reflectScrolledClipView(_ clipView: NSClipView) {
        super.reflectScrolledClipView(clipView)
        onScroll?()
    }
}

final class AccountCollectionItem: NSCollectionViewItem {
    static let reuseIdentifier = NSUserInterfaceItemIdentifier("twofa-account-row")

    private var accountRow: AccountRowView?
    private var representedAccount: AccountListEntry?
    var representedAccountID: String? { representedAccount?.id }

    override func loadView() {
        view = NSView(frame: .zero)
    }

    func configure(
        with item: AccountListEntry,
        onCopy: @escaping (String) -> Void,
        onAdvanceHOTP: @escaping (String) -> Void,
        onEdit: @escaping (String) -> Void,
        onShowQRCode: @escaping (String) -> Void,
        onDelete: @escaping (String) -> Void,
        onToggleFavorite: @escaping (String) -> Void,
        onMove: @escaping (String, Int) -> Void
    ) {
        if let representedAccount,
           representedAccount.hasSameRowStructure(as: item),
           let accountRow {
            accountRow.updateCode(with: item)
            self.representedAccount = item
            return
        }
        releaseContent()
        let row = AccountRowView(
            item: item,
            onCopy: onCopy,
            onAdvanceHOTP: onAdvanceHOTP,
            onEdit: onEdit,
            onShowQRCode: onShowQRCode,
            onDelete: onDelete,
            onToggleFavorite: onToggleFavorite,
            onMove: onMove
        )
        row.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(row)
        NSLayoutConstraint.activate([
            row.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            row.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            row.topAnchor.constraint(equalTo: view.topAnchor),
            row.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])
        accountRow = row
        representedAccount = item
    }

    func releaseContent() {
        accountRow?.removeFromSuperview()
        accountRow = nil
    }

    func refreshHoverState() {
        accountRow?.refreshHoverState()
    }

    override func prepareForReuse() {
        super.prepareForReuse()
        releaseContent()
        representedAccount = nil
    }
}

private extension AccountListEntry {
    func hasSameRowStructure(as other: AccountListEntry) -> Bool {
        id == other.id
            && issuer == other.issuer
            && accountName == other.accountName
            && tokenType == other.tokenType
            && favorite == other.favorite
    }
}

final class AccountRowView: NSView {
    private var trackingAreaReference: NSTrackingArea?
    private let codeButton: RowButton
    private let copyButton: RowButton
    private let timer = CodeTimerView()
    private let advanceButton: RowButton
    private let detail = NSTextField(labelWithString: "")
    private let avatar = NSTextField(labelWithString: "")
    private let avatarBackground = NSView()
    private let separator = NSView()
    private let tint: NSColor
    private var copied = false
    private var isHovered = false {
        didSet { if oldValue != isHovered { updateAppearance() } }
    }

    init(
        item: AccountListEntry,
        onCopy: @escaping (String) -> Void,
        onAdvanceHOTP: @escaping (String) -> Void,
        onEdit: @escaping (String) -> Void,
        onShowQRCode: @escaping (String) -> Void,
        onDelete: @escaping (String) -> Void,
        onToggleFavorite: @escaping (String) -> Void,
        onMove: @escaping (String, Int) -> Void
    ) {
        let id = item.id
        let name = item.issuer.isEmpty ? item.accountName : item.issuer
        let copy = { onCopy(id) }
        codeButton = RowButton(help: "复制验证码", action: copy)
        copyButton = RowButton(symbol: "doc.on.doc", help: "复制验证码", action: copy)
        advanceButton = RowButton(symbol: "forward.end.fill", help: "下一个 HOTP") { onAdvanceHOTP(id) }

        let mark = LibraryServiceMark(name: name)
        tint = mark.tint
        super.init(frame: .zero)
        wantsLayer = true
        layer?.cornerRadius = 11
        layer?.cornerCurve = .continuous
        avatarBackground.wantsLayer = true
        avatarBackground.layer?.cornerRadius = 12
        avatarBackground.layer?.cornerCurve = .continuous
        avatar.stringValue = mark.initials
        avatar.alignment = .center
        avatar.font = .systemFont(ofSize: mark.initials.count > 1 ? 15 : 18, weight: .bold)
        avatar.textColor = tint
        avatar.setAccessibilityElement(false)
        avatarBackground.addSubview(avatar)
        separator.wantsLayer = true

        let issuer = NSTextField(labelWithString: name)
        issuer.font = .systemFont(ofSize: 15, weight: .semibold)
        issuer.toolTip = name
        detail.stringValue = item.issuer.isEmpty ? item.tokenType.rawValue : item.accountName
        detail.font = .systemFont(ofSize: 12.5)
        detail.textColor = .secondaryLabelColor
        detail.toolTip = detail.stringValue
        for text in [issuer, detail] {
            text.maximumNumberOfLines = 1
            text.lineBreakMode = .byTruncatingMiddle
            text.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        }

        let favorite = RowButton(symbol: item.favorite ? "star.fill" : "star",
                                 help: item.favorite ? "取消收藏" : "收藏") { onToggleFavorite(id) }
        favorite.contentTintColor = item.favorite ? .systemOrange : .tertiaryLabelColor
        favorite.image = favorite.image?.withSymbolConfiguration(.init(pointSize: 11, weight: .semibold))
        let menu = NSMenu()
        menu.addItem(RowMenuItem("编辑账号…", symbol: "pencil") { onEdit(id) })
        menu.addItem(RowMenuItem(item.favorite ? "取消收藏" : "收藏", symbol: item.favorite ? "star.slash" : "star") {
            onToggleFavorite(id)
        })
        menu.addItem(RowMenuItem("显示迁移二维码…", symbol: "qrcode") { onShowQRCode(id) })
        menu.addItem(.separator())
        menu.addItem(RowMenuItem("上移", symbol: "arrow.up") { onMove(id, -1) })
        menu.addItem(RowMenuItem("下移", symbol: "arrow.down") { onMove(id, 1) })
        menu.addItem(.separator())
        menu.addItem(RowMenuItem("移入回收站…", symbol: "trash") { onDelete(id) })
        self.menu = menu
        let moreButton = RowButton(symbol: "ellipsis", help: "更多操作") { [weak self] in
            guard let self else { return }
            menu.popUp(positioning: nil, at: NSPoint(x: bounds.maxX - 40, y: 14), in: self)
        }
        codeButton.alignment = .right
        codeButton.setContentCompressionResistancePriority(.required, for: .horizontal)
        codeButton.setContentHuggingPriority(.required, for: .horizontal)
        let trailing: NSView = item.tokenType == .hotp ? advanceButton : timer
        for control in [avatarBackground, issuer, detail, favorite, codeButton, trailing, copyButton, moreButton, separator] {
            control.translatesAutoresizingMaskIntoConstraints = false
            addSubview(control)
        }
        avatar.translatesAutoresizingMaskIntoConstraints = false
        let keepStarBesideName = favorite.leadingAnchor.constraint(equalTo: issuer.trailingAnchor, constant: 3)
        keepStarBesideName.priority = .defaultHigh
        NSLayoutConstraint.activate([
            avatarBackground.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 12),
            avatarBackground.centerYAnchor.constraint(equalTo: centerYAnchor),
            avatarBackground.widthAnchor.constraint(equalToConstant: 40),
            avatarBackground.heightAnchor.constraint(equalToConstant: 40),
            avatar.centerXAnchor.constraint(equalTo: avatarBackground.centerXAnchor),
            avatar.centerYAnchor.constraint(equalTo: avatarBackground.centerYAnchor),
            issuer.leadingAnchor.constraint(equalTo: avatarBackground.trailingAnchor, constant: 12),
            issuer.bottomAnchor.constraint(equalTo: centerYAnchor, constant: -1),
            favorite.centerYAnchor.constraint(equalTo: issuer.centerYAnchor),
            favorite.widthAnchor.constraint(equalToConstant: 22),
            favorite.heightAnchor.constraint(equalToConstant: 22),
            favorite.leadingAnchor.constraint(greaterThanOrEqualTo: issuer.trailingAnchor, constant: 3),
            keepStarBesideName,
            favorite.trailingAnchor.constraint(lessThanOrEqualTo: codeButton.leadingAnchor, constant: -6),
            detail.leadingAnchor.constraint(equalTo: issuer.leadingAnchor),
            detail.topAnchor.constraint(equalTo: centerYAnchor, constant: 3),
            detail.trailingAnchor.constraint(lessThanOrEqualTo: codeButton.leadingAnchor, constant: -10),
            codeButton.centerYAnchor.constraint(equalTo: centerYAnchor),
            codeButton.heightAnchor.constraint(equalToConstant: 40),
            codeButton.trailingAnchor.constraint(equalTo: trailing.leadingAnchor, constant: -14),
            trailing.centerYAnchor.constraint(equalTo: centerYAnchor),
            trailing.widthAnchor.constraint(equalToConstant: 32),
            trailing.heightAnchor.constraint(equalToConstant: 32),
            trailing.trailingAnchor.constraint(equalTo: copyButton.leadingAnchor, constant: -10),
            copyButton.centerYAnchor.constraint(equalTo: centerYAnchor),
            copyButton.widthAnchor.constraint(equalToConstant: 32),
            copyButton.heightAnchor.constraint(equalToConstant: 32),
            copyButton.trailingAnchor.constraint(equalTo: moreButton.leadingAnchor, constant: -2),
            moreButton.centerYAnchor.constraint(equalTo: centerYAnchor),
            moreButton.widthAnchor.constraint(equalToConstant: 30),
            moreButton.heightAnchor.constraint(equalToConstant: 32),
            moreButton.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -9),
            separator.leadingAnchor.constraint(equalTo: issuer.leadingAnchor),
            separator.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            separator.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -1),
            separator.heightAnchor.constraint(equalToConstant: 0.5)
        ])
        updateCode(with: item)
        updateAppearance()
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let trackingAreaReference { removeTrackingArea(trackingAreaReference) }
        let area = NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect],
                                  owner: self, userInfo: nil)
        trackingAreaReference = area
        addTrackingArea(area)
    }

    override func mouseEntered(with event: NSEvent) { isHovered = true }
    override func mouseExited(with event: NSEvent) { isHovered = false }

    func refreshHoverState() {
        guard let window else { isHovered = false; return }
        isHovered = visibleRect.contains(convert(window.mouseLocationOutsideOfEventStream, from: nil))
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        updateAppearance()
    }

    func updateCode(with item: AccountListEntry) {
        let valid = !item.code.isEmpty && !item.code.contains("•") && item.code != "错误"
        let code: String
        if item.tokenType != .steam && valid && (6...8).contains(item.code.count) {
            let split = item.code.index(item.code.startIndex, offsetBy: item.code.count / 2)
            code = "\(item.code[..<split]) \(item.code[split...])"
        } else {
            code = item.code
        }
        if codeButton.attributedTitle.string != code {
            codeButton.attributedTitle = NSAttributedString(string: code, attributes: [
                .font: NSFont.monospacedDigitSystemFont(ofSize: 23, weight: .semibold),
                .foregroundColor: valid ? NSColor.labelColor : NSColor.secondaryLabelColor,
                .kern: 0.55
            ])
            codeButton.setAccessibilityLabel(valid ? "复制验证码 \(code)" : "验证码不可用")
        }
        if copied != item.copied {
            copied = item.copied
            copyButton.image = NSImage(systemSymbolName: copied ? "checkmark.circle.fill" : "doc.on.doc",
                                       accessibilityDescription: copied ? "已复制" : "复制验证码")?
                .withSymbolConfiguration(.init(pointSize: 14, weight: .medium))
            updateAppearance()
        }
        codeButton.isEnabled = valid && !item.advancing
        copyButton.isEnabled = codeButton.isEnabled
        if item.tokenType == .hotp {
            let counter = "HOTP #\(item.counter)"
            detail.stringValue = item.issuer.isEmpty ? counter : "\(item.accountName) · \(counter)"
            detail.toolTip = detail.stringValue
            let atLimit = item.counter >= StoredOtpAccountMetadata.maximumCounter
            advanceButton.isEnabled = valid && !item.advancing && !atLimit
            advanceButton.toolTip = atLimit ? "已达到本地计数器上限" : "下一个 HOTP，当前计数器 \(item.counter)"
            advanceButton.setAccessibilityLabel(advanceButton.toolTip)
        } else {
            timer.update(seconds: item.secondsRemaining, period: item.periodSeconds)
        }
    }

    private func updateAppearance() {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            layer?.backgroundColor = isHovered ? NSColor.controlAccentColor.withAlphaComponent(0.075).cgColor : nil
            avatarBackground.layer?.backgroundColor = tint.withAlphaComponent(0.12).cgColor
            separator.layer?.backgroundColor = NSColor.labelColor.withAlphaComponent(0.12).cgColor
        }
        copyButton.contentTintColor = copied ? .systemGreen : (isHovered ? .systemBlue : .secondaryLabelColor)
    }
}

// 只重绘可见行的倒计时。数字始终保留，最后五秒再以橙色提示即将刷新。
private final class CodeTimerView: NSView {
    private var seconds: UInt64?
    private var period: UInt64 = 30

    func update(seconds: UInt64?, period: UInt64) {
        guard self.seconds != seconds || self.period != period else { return }
        self.seconds = seconds
        self.period = max(1, period)
        toolTip = seconds.map { "还有 \($0) 秒刷新验证码" }
        setAccessibilityElement(true)
        setAccessibilityRole(.staticText)
        setAccessibilityLabel(toolTip)
        needsDisplay = true
    }

    override func draw(_ dirtyRect: NSRect) {
        guard let seconds else { return }
        let color: NSColor = seconds <= 5 ? .systemOrange : .systemBlue
        let track = NSBezierPath(ovalIn: bounds.insetBy(dx: 2, dy: 2))
        track.lineWidth = 2.5
        color.withAlphaComponent(0.14).setStroke()
        track.stroke()
        let progress = NSBezierPath()
        let end = 90 - min(1, CGFloat(seconds) / CGFloat(period)) * 360
        progress.appendArc(withCenter: NSPoint(x: bounds.midX, y: bounds.midY),
                           radius: bounds.width / 2 - 2, startAngle: 90, endAngle: end, clockwise: true)
        progress.lineWidth = 2.5
        progress.lineCapStyle = .round
        color.setStroke()
        progress.stroke()
        let text = NSAttributedString(string: String(seconds), attributes: [
            .font: NSFont.monospacedDigitSystemFont(ofSize: seconds >= 100 ? 10 : 12, weight: .semibold),
            .foregroundColor: seconds <= 5 ? NSColor.systemOrange : NSColor.secondaryLabelColor
        ])
        text.draw(at: NSPoint(x: bounds.midX - text.size().width / 2, y: bounds.midY - text.size().height / 2))
    }
}

private final class RowMenuItem: NSMenuItem {
    private let handler: () -> Void

    init(_ title: String, symbol: String, handler: @escaping () -> Void) {
        self.handler = handler
        super.init(title: title, action: #selector(runAction), keyEquivalent: "")
        image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)
        target = self
    }

    required init(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }
    @objc private func runAction() { handler() }
}

private final class RowButton: NSButton {
    private let handler: () -> Void

    init(symbol: String? = nil, help: String, action: @escaping () -> Void) {
        handler = action
        super.init(frame: .zero)
        title = ""
        if let symbol {
            image = NSImage(systemSymbolName: symbol, accessibilityDescription: help)?
                .withSymbolConfiguration(.init(pointSize: 14, weight: .medium))
            imagePosition = .imageOnly
            contentTintColor = .secondaryLabelColor
        }
        toolTip = help
        setAccessibilityLabel(help)
        isBordered = false
        target = self
        self.action = #selector(runAction)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }
    @objc private func runAction() { handler() }
}
