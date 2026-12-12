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
    var counter: UInt64
    let favorite: Bool

    init(metadata: StoredOtpAccountMetadata) {
        id = metadata.id
        issuer = metadata.issuer
        accountName = metadata.accountName
        tokenType = metadata.tokenType
        code = "••• •••"
        secondsRemaining = nil
        counter = metadata.counter
        favorite = metadata.favorite
    }
}

struct VirtualAccountList: NSViewRepresentable {
    let items: [AccountListEntry]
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
        layout.minimumLineSpacing = 7
        layout.minimumInteritemSpacing = 0
        layout.sectionInset = NSEdgeInsets(top: 10, left: 14, bottom: 14, right: 14)
        layout.itemSize = NSSize(width: 1, height: 70)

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

    func updateNSView(_ scrollView: VirtualAccountScrollView, context: Context) {
        context.coordinator.updateCallbacks(from: self)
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
            layout.itemSize = NSSize(width: width, height: 70)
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
    private let actionStack = NSStackView()
    private let codeLabel: ActionButton
    private let detailLabel = NSTextField(labelWithString: "")
    private var isHovered = false {
        didSet { updateAppearance() }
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
        codeLabel = ActionButton(title: item.code) { onCopy(item.id) }
        super.init(frame: .zero)
        wantsLayer = true
        layer?.cornerRadius = 7
        layer?.borderWidth = 1

        let iconView = NSImageView()
        iconView.image = NSImage(systemSymbolName: "key.fill", accessibilityDescription: nil)
        iconView.contentTintColor = .secondaryLabelColor
        iconView.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 15, weight: .medium)

        let issuerLabel = NSTextField(labelWithString: item.issuer)
        issuerLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        issuerLabel.lineBreakMode = .byTruncatingTail

        let accountLabel = NSTextField(labelWithString: item.accountName)
        accountLabel.font = .systemFont(ofSize: 11)
        accountLabel.textColor = .secondaryLabelColor
        accountLabel.lineBreakMode = .byTruncatingMiddle

        let labels = NSStackView(views: [issuerLabel, accountLabel])
        labels.orientation = .vertical
        labels.alignment = .leading
        labels.spacing = 2
        labels.setContentHuggingPriority(.defaultHigh, for: .horizontal)

        codeLabel.font = .monospacedDigitSystemFont(ofSize: 20, weight: .semibold)
        codeLabel.alignment = .right
        codeLabel.isBordered = false
        codeLabel.bezelStyle = .inline
        codeLabel.setContentHuggingPriority(.required, for: .horizontal)

        detailLabel.font = .monospacedDigitSystemFont(ofSize: 10, weight: .regular)
        detailLabel.textColor = .secondaryLabelColor
        detailLabel.alignment = .right
        let codeStack = NSStackView(views: [codeLabel, detailLabel])
        codeStack.orientation = .vertical
        codeStack.alignment = .trailing
        codeStack.spacing = 1
        codeStack.setContentHuggingPriority(.required, for: .horizontal)

        let favoriteButton = ActionButton(
            symbol: item.favorite ? "star.fill" : "star",
            help: item.favorite ? "取消收藏" : "收藏"
        ) { onToggleFavorite(item.id) }
        let upButton = ActionButton(symbol: "chevron.up", help: "上移") { onMove(item.id, -1) }
        let downButton = ActionButton(symbol: "chevron.down", help: "下移") { onMove(item.id, 1) }
        let editButton = ActionButton(symbol: "pencil", help: "编辑") { onEdit(item.id) }
        let qrCodeButton = ActionButton(symbol: "qrcode", help: "显示迁移二维码") { onShowQRCode(item.id) }
        let deleteButton = ActionButton(symbol: "trash", help: "移入回收站") { onDelete(item.id) }
        actionStack.setViews(
            [favoriteButton, upButton, downButton, editButton, qrCodeButton, deleteButton],
            in: .leading
        )
        if item.tokenType == .hotp {
            actionStack.insertView(
                ActionButton(symbol: "forward.fill", help: "下一个 HOTP") { onAdvanceHOTP(item.id) },
                at: 0,
                in: .leading
            )
        }
        actionStack.orientation = .horizontal
        actionStack.alignment = .centerY
        actionStack.spacing = 3
        actionStack.setContentHuggingPriority(.required, for: .horizontal)

        let flexibleSpace = NSView()
        flexibleSpace.setContentHuggingPriority(.defaultLow, for: .horizontal)
        flexibleSpace.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let row = NSStackView(views: [iconView, labels, flexibleSpace, actionStack, codeStack])
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = 12
        row.translatesAutoresizingMaskIntoConstraints = false
        addSubview(row)

        NSLayoutConstraint.activate([
            iconView.widthAnchor.constraint(equalToConstant: 24),
            iconView.heightAnchor.constraint(equalToConstant: 24),
            row.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 14),
            row.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -14),
            row.centerYAnchor.constraint(equalTo: centerYAnchor)
        ])
        updateCode(with: item)
        updateAppearance()
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let trackingAreaReference {
            removeTrackingArea(trackingAreaReference)
        }
        let trackingArea = NSTrackingArea(
            rect: .zero,
            options: [.mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        trackingAreaReference = trackingArea
        addTrackingArea(trackingArea)
    }

    override func mouseEntered(with event: NSEvent) {
        refreshHoverState()
    }

    override func mouseExited(with event: NSEvent) {
        refreshHoverState()
    }

    func refreshHoverState() {
        guard let window else {
            isHovered = false
            return
        }
        let mouseLocation = convert(window.mouseLocationOutsideOfEventStream, from: nil)
        isHovered = bounds.contains(mouseLocation)
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        updateAppearance()
    }

    func updateCode(with item: AccountListEntry) {
        codeLabel.title = item.code
        detailLabel.stringValue = item.tokenType == .hotp
            ? "计数器 \(item.counter)"
            : item.secondsRemaining.map { "\($0) 秒" } ?? item.tokenType.rawValue
    }

    private func updateAppearance() {
        let isDark = effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
        layer?.backgroundColor = (isHovered
            ? NSColor.controlAccentColor.withAlphaComponent(isDark ? 0.16 : 0.10)
            : NSColor.controlBackgroundColor.withAlphaComponent(isDark ? 0.24 : 0.42)).cgColor
        layer?.borderColor = (isHovered
            ? NSColor.controlAccentColor.withAlphaComponent(0.42)
            : NSColor.separatorColor.withAlphaComponent(0.55)).cgColor
        actionStack.alphaValue = isHovered ? 1 : 0
    }
}

private final class ActionButton: NSButton {
    private let actionHandler: () -> Void

    init(title: String = "", symbol: String? = nil, help: String? = nil, action: @escaping () -> Void) {
        actionHandler = action
        super.init(frame: .zero)
        self.title = title
        if let symbol {
            image = NSImage(systemSymbolName: symbol, accessibilityDescription: help)
            imagePosition = .imageOnly
        }
        toolTip = help
        isBordered = false
        bezelStyle = .inline
        target = self
        self.action = #selector(runAction)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    @objc private func runAction() {
        actionHandler()
    }
}
