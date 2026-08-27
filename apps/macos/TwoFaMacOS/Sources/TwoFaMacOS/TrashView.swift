import SwiftUI
import TwoFaCoreBridge
import TwoFaSecureStorage

struct TrashAccountEntry: Identifiable, Equatable {
    let id: String
    let issuer: String
    let accountName: String
    let tokenType: CoreOtpType

    init(metadata: StoredOtpAccountMetadata) {
        id = metadata.id
        issuer = metadata.issuer
        accountName = metadata.accountName
        tokenType = metadata.tokenType
    }
}

struct TrashView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var selectedIDs: Set<String> = []
    @State private var confirmsPermanentDeletion = false
    let items: [TrashAccountEntry]
    let isLoading: Bool
    let onRefresh: () -> Void
    let onRestore: (Set<String>) -> Void
    let onPermanentlyDelete: (Set<String>) -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("回收站")
                        .font(.system(size: 18, weight: .semibold))
                    Text("删除的账号不会出现在验证码列表中")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    selectedIDs = selectedIDs.count == items.count ? [] : Set(items.map(\.id))
                } label: {
                    Text(selectedIDs.count == items.count && !items.isEmpty ? "取消全选" : "全选")
                }
                .disabled(items.isEmpty)
            }
            .padding(18)

            Divider()
            ZStack {
                List(items) { item in
                    Toggle(isOn: selectionBinding(id: item.id)) {
                        HStack {
                            Image(systemName: "trash")
                                .foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.issuer)
                                    .font(.system(size: 13, weight: .medium))
                                Text(item.accountName)
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(item.tokenType.rawValue)
                                .font(.system(size: 10, weight: .medium))
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .opacity(items.isEmpty ? 0 : 1)

                if items.isEmpty && !isLoading {
                    VStack(spacing: 8) {
                        Image(systemName: "trash")
                            .font(.system(size: 28))
                            .foregroundStyle(.secondary)
                        Text("回收站为空")
                            .foregroundStyle(.secondary)
                    }
                }
                if isLoading {
                    ProgressView()
                        .controlSize(.small)
                }
            }

            Divider()
            HStack {
                Button("彻底删除", role: .destructive) {
                    confirmsPermanentDeletion = true
                }
                .disabled(selectedIDs.isEmpty)
                Spacer()
                Button("关闭") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("恢复") {
                    onRestore(selectedIDs)
                    selectedIDs.removeAll()
                }
                .buttonStyle(.borderedProminent)
                .disabled(selectedIDs.isEmpty)
            }
            .padding(16)
        }
        .frame(width: 520, height: 500)
        .onAppear(perform: onRefresh)
        .onChange(of: items) { updatedItems in
            selectedIDs.formIntersection(updatedItems.map(\.id))
        }
        .confirmationDialog(
            "彻底删除所选账号？",
            isPresented: $confirmsPermanentDeletion,
            titleVisibility: .visible
        ) {
            Button("彻底删除 \(selectedIDs.count) 个账号", role: .destructive) {
                onPermanentlyDelete(selectedIDs)
                selectedIDs.removeAll()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("此操作无法撤销，账号 secret 将从本机数据库永久移除。")
        }
    }

    private func selectionBinding(id: String) -> Binding<Bool> {
        Binding(
            get: { selectedIDs.contains(id) },
            set: { selected in
                if selected {
                    selectedIDs.insert(id)
                } else {
                    selectedIDs.remove(id)
                }
            }
        )
    }
}
