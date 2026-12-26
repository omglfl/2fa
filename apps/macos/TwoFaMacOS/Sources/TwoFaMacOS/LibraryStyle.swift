import AppKit
import SwiftUI

// 保持品牌色、控件对比度和系统深浅外观同步，内容区使用不透明底色。
enum LibraryStyle {
    static let blue = Color(nsColor: .systemBlue)
    static let surface = Color(nsColor: .textBackgroundColor)
    static let sheetBackground = Color(nsColor: .windowBackgroundColor)
    static let subtle = Color.primary.opacity(0.055)
}

struct LibraryServiceMark {
    let initials: String
    let tint: NSColor

    init(name: String) {
        // 本地生成稳定的服务标记，不向外部站点发送服务名称或账号。
        let colors: [NSColor] = [.systemBlue, .systemIndigo, .systemTeal, .systemPurple, .systemOrange, .systemPink]
        let paletteIndex = name.lowercased().utf8.reduce(0) { ($0 * 31 + Int($1)) % colors.count }
        switch name.lowercased() {
        case "github": (initials, tint) = ("GH", .labelColor)
        case "google": (initials, tint) = ("G", .systemBlue)
        case "microsoft": (initials, tint) = ("M", .systemTeal)
        case "figma": (initials, tint) = ("F", .systemPurple)
        case "notion": (initials, tint) = ("N", .labelColor)
        case "steam": (initials, tint) = ("S", .systemIndigo)
        default:
            let words = name.split(whereSeparator: \.isWhitespace)
            initials = words.prefix(2).compactMap(\.first).map { String($0).uppercased() }.joined()
            tint = colors[paletteIndex]
        }
    }
}

struct LibraryMark: View {
    let size: CGFloat

    var body: some View {
        Group {
            if let icon = Bundle.main.image(forResource: "AppIcon") {
                Image(nsImage: icon).resizable().interpolation(.high)
            } else {
                Image(systemName: "lock.shield")
                    .resizable().scaledToFit()
                    .foregroundStyle(.white)
                    .padding(size * 0.18)
                    .background(LibraryStyle.blue.gradient)
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.23, style: .continuous))
        .shadow(color: .black.opacity(0.10), radius: size * 0.05, y: 1)
        .accessibilityHidden(true)
    }
}

struct LibrarySheetHeader: View {
    let title: String
    let symbol: String
    var subtitle: String? = nil
    var close: (() -> Void)?

    var body: some View {
        HStack(spacing: 11) {
            Image(systemName: symbol)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(LibraryStyle.blue)
                .frame(width: 38, height: 38)
                .background(LibraryStyle.blue.opacity(0.11), in: RoundedRectangle(cornerRadius: 11))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.system(size: 18, weight: .semibold))
                if let subtitle {
                    Text(subtitle).font(.system(size: 12)).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle).help(subtitle)
                }
            }
            Spacer()
            if let close {
                Button(action: close) {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 18)).foregroundStyle(.secondary)
                        .frame(width: 28, height: 28)
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.cancelAction)
                .accessibilityLabel("关闭")
            }
        }
        .frame(height: 72)
        .padding(.horizontal, 22)
        .background(LibraryStyle.surface)
    }
}

struct LibraryPanel<Content: View>: View {
    var title: String? = nil
    var symbol: String? = nil
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let title {
                HStack(spacing: 7) {
                    if let symbol {
                        Image(systemName: symbol).foregroundStyle(LibraryStyle.blue)
                    }
                    Text(title).font(.system(size: 14, weight: .semibold))
                }
            }
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(LibraryStyle.surface, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 13, style: .continuous)
                .stroke(Color.primary.opacity(0.065), lineWidth: 0.7)
        }
    }
}

struct LibraryField<Control: View>: View {
    let title: String
    @ViewBuilder let control: () -> Control

    var body: some View {
        HStack(spacing: 12) {
            Text(title).frame(width: 86, alignment: .leading)
            control()
                .labelsHidden()
                .textFieldStyle(.roundedBorder)
                .controlSize(.large)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct LibraryFooter<Actions: View>: View {
    @ViewBuilder let actions: () -> Actions

    var body: some View {
        VStack(spacing: 0) {
            Divider()
            HStack(spacing: 10, content: actions)
                .controlSize(.large)
                .padding(.horizontal, 22)
                .frame(minHeight: 60)
                .background(LibraryStyle.surface)
        }
    }
}

// 账号预览与回收站沿用主列表的身份标记和账号层级，不显示密钥或验证码。
struct LibraryAccountLabel: View {
    let issuer: String
    let accountName: String
    let badge: String
    var duplicate = false

    var body: some View {
        HStack(spacing: 11) {
            let name = issuer.isEmpty ? accountName : issuer
            let mark = LibraryServiceMark(name: name)
            Text(mark.initials)
                .font(.system(size: mark.initials.count == 1 ? 16 : 14, weight: .bold))
                .foregroundStyle(Color(nsColor: mark.tint))
                .frame(width: 36, height: 36)
                .background(Color(nsColor: mark.tint).opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(name).font(.system(size: 14, weight: .semibold))
                if !issuer.isEmpty {
                    Text(accountName).font(.system(size: 12)).foregroundStyle(.secondary)
                }
            }
            .lineLimit(1).truncationMode(.middle)
            Spacer()
            Text(badge).font(.system(size: 11, weight: .medium))
                .foregroundStyle(duplicate ? Color.orange : Color.secondary)
                .padding(.horizontal, 8).padding(.vertical, 4)
                .background(LibraryStyle.subtle, in: Capsule())
        }
        .padding(.leading, 6)
        .frame(height: 56)
    }
}

// 编辑器统一等待本地写入成功后才关闭，失败时保留草稿供用户修改重试。
struct LibraryEditor<Fields: View>: View {
    @Environment(\.dismiss) private var dismiss
    @State private var saving = false
    @State private var errorMessage: String?
    let title: String
    let symbol: String
    let height: CGFloat
    let canSave: Bool
    let onSave: () async throws -> Void
    @ViewBuilder let fields: () -> Fields

    var body: some View {
        VStack(spacing: 0) {
            LibrarySheetHeader(title: title, symbol: symbol)
            Divider()
            ScrollView {
                VStack(spacing: 14, content: fields)
                    .padding(20)
            }
            .disabled(saving)
            LibraryFooter {
                if let errorMessage {
                    Text(errorMessage).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(saving ? "保存中…" : "保存") {
                    guard !saving else { return }
                    saving = true
                    errorMessage = nil
                    Task {
                        do {
                            try await onSave()
                            dismiss()
                        } catch {
                            errorMessage = error.localizedDescription
                            saving = false
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(!canSave)
            }
            .disabled(saving)
        }
        .interactiveDismissDisabled(saving)
        .frame(width: 514, height: height)
        .background(LibraryStyle.sheetBackground)
    }
}

struct LibrarySearch: View {
    let placeholder: String
    @Binding var text: String
    var submit: () -> Void = {}
    @FocusState private var focused: Bool

    var body: some View {
        HStack(spacing: 6) {
            Button { focused = true } label: {
                Image(systemName: "magnifyingglass").frame(width: 16, height: 26)
            }
            .buttonStyle(.plain)
            .keyboardShortcut("f", modifiers: .command)
            .accessibilityLabel("聚焦搜索")
            .help("搜索 (⌘F)")
            .foregroundStyle(.secondary)
            TextField(placeholder, text: $text)
                .textFieldStyle(.plain)
                .focused($focused)
                .onSubmit(submit)
                .onExitCommand {
                    if text.isEmpty { focused = false } else { text = "" }
                }
            if !text.isEmpty {
                Button { text = ""; focused = true } label: {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("清除搜索")
            } else if !focused {
                Text("⌘F").font(.system(size: 11, weight: .medium))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
        }
        .padding(.horizontal, 10)
        .frame(minWidth: 130, maxWidth: 246, minHeight: 32)
        .background(LibraryStyle.subtle, in: RoundedRectangle(cornerRadius: 9))
        .overlay {
            RoundedRectangle(cornerRadius: 9)
                .stroke(focused ? LibraryStyle.blue : Color.clear, lineWidth: 1.5)
        }
        .contentShape(Rectangle())
        .onTapGesture { focused = true }
    }
}

struct LibraryAddMenu<Content: View>: View {
    let primaryTitle: String
    let primaryAction: () -> Void
    @ViewBuilder let content: () -> Content

    var body: some View {
        HStack(spacing: 0) {
            // 菜单收起时系统不会分发内部菜单项的快捷键，直接将新增操作放在主按钮上。
            Button(action: primaryAction) {
                Label("添加", systemImage: "plus")
                    .padding(.leading, 10).padding(.trailing, 8)
                    .frame(height: 32).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .keyboardShortcut("n")
            .accessibilityLabel(primaryTitle)
            .help("\(primaryTitle) (⌘N)")
            Divider().frame(height: 16)
            Menu(content: content) {
                Image(systemName: "chevron.down")
                    .font(.system(size: 10, weight: .semibold))
                    .frame(width: 24, height: 30)
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .accessibilityLabel("更多添加方式")
            .help("更多添加方式")
        }
        .fixedSize()
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(LibraryStyle.blue)
        .background(LibraryStyle.blue.opacity(0.12), in: RoundedRectangle(cornerRadius: 9))
    }
}

struct LibraryEmptyState<Actions: View>: View {
    let symbol: String
    let title: String
    let message: String
    @ViewBuilder let actions: () -> Actions

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: symbol)
                .font(.system(size: 29, weight: .medium))
                .foregroundStyle(LibraryStyle.blue)
                .frame(width: 68, height: 68)
                .background(LibraryStyle.blue.opacity(0.10), in: RoundedRectangle(cornerRadius: 20))
                .accessibilityHidden(true)
                .padding(.bottom, 5)
            Text(title).font(.system(size: 18, weight: .semibold))
            Text(message).foregroundStyle(.secondary)
                .multilineTextAlignment(.center).frame(maxWidth: 320)
            HStack(spacing: 10, content: actions).padding(.top, 8)
        }
        .padding(20)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct LibrarySidebarItem: View {
    let title: String
    let symbol: String
    var count: Int?
    var selected = false
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 9) {
                Image(systemName: symbol)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(selected ? LibraryStyle.blue : Color.secondary)
                    .frame(width: 19)
                Text(title)
                    .font(.system(size: 13, weight: selected ? .semibold : .regular))
                    .lineLimit(1)
                Spacer(minLength: 2)
                if let count {
                    Text(String(count))
                        .font(.system(size: 12, weight: .medium).monospacedDigit())
                        .foregroundStyle(selected ? LibraryStyle.blue : Color.secondary)
                }
            }
            .padding(.horizontal, 10)
            .frame(height: 36)
            .foregroundStyle(selected ? LibraryStyle.blue : Color.primary)
            .background(
                selected ? LibraryStyle.blue.opacity(0.13) : (hovering ? LibraryStyle.subtle : Color.clear),
                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

// 用写入序号区分后续的复制操作，定时任务无需持有明文密码或验证码。
@MainActor
enum ExpiringClipboard {
    private static var revision: Int?
    private static var cleanup: Task<Void, Never>?

    static func copy(_ value: String) -> Bool {
        let board = NSPasteboard.general
        board.clearContents()
        guard board.setString(value, forType: .string) else { return false }
        cleanup?.cancel()
        revision = board.changeCount
        cleanup = Task {
            try? await Task.sleep(for: .seconds(30))
            guard !Task.isCancelled else { return }
            clearIfOwned()
        }
        return true
    }

    // 正常退出时计时器不会再执行。即使用户又复制了相同文本，也要保留后一次复制。
    static func clearIfOwned() {
        cleanup?.cancel()
        cleanup = nil
        guard let revision else { return }
        self.revision = nil
        let board = NSPasteboard.general
        if board.changeCount == revision { board.clearContents() }
    }
}
