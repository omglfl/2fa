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
            LibrarySheetHeader(title: "验证码回收站", symbol: "trash") { dismiss() }
            Divider()
            HStack {
                Text(selectedIDs.isEmpty ? "已删除 \(items.count) 个账号" : "已选择 \(selectedIDs.count) 个账号")
                    .font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button(selectedIDs.count == items.count && !items.isEmpty ? "取消全选" : "全选") {
                    selectedIDs = selectedIDs.count == items.count ? [] : Set(items.map(\.id))
                }.buttonStyle(.borderless).disabled(items.isEmpty)
            }
            .padding(.horizontal, 20)
            .frame(height: 40)
            Divider()
            ZStack {
                List(items) { item in
                    Toggle(isOn: selectionBinding(id: item.id)) {
                        LibraryAccountLabel(issuer: item.issuer, accountName: item.accountName,
                                            badge: item.tokenType.rawValue.uppercased())
                    }
                    .toggleStyle(.checkbox)
                }
                .listStyle(.inset)
                .opacity(items.isEmpty ? 0 : 1)

                if items.isEmpty && !isLoading {
                    LibraryEmptyState(symbol: "trash", title: "回收站为空",
                                      message: "删除的验证码账号会暂时保留在这里。") {
                        Button("返回") { dismiss() }
                    }
                }
                if isLoading {
                    ProgressView()
                        .controlSize(.small)
                }
            }

            if !items.isEmpty {
                LibraryFooter {
                    Button("彻底删除…", role: .destructive) { confirmsPermanentDeletion = true }
                        .disabled(selectedIDs.isEmpty)
                    Spacer()
                    Button(selectedIDs.isEmpty ? "恢复所选" : "恢复 \(selectedIDs.count) 个账号") {
                        onRestore(selectedIDs)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(selectedIDs.isEmpty)
                }
            }
        }
        .disabled(isLoading)
        .interactiveDismissDisabled(isLoading)
        .frame(width: 540, height: 500)
        .background(LibraryStyle.sheetBackground)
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
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("此操作无法撤销，账号密钥将从本机数据库永久移除。")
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
