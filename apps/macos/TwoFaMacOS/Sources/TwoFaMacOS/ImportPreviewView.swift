import SwiftUI
import TwoFaCoreBridge

struct OtpImportPreview: Identifiable {
    let id = UUID()
    let accounts: [PendingOtpImport]
}

struct PendingOtpImport: Identifiable {
    let id = UUID()
    let account: CoreOtpAccount
    let isDuplicate: Bool
}

struct ImportPreviewView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var selectedIDs: Set<UUID>
    @State private var importing = false
    @State private var errorMessage: String?
    private let available: Set<UUID>
    let preview: OtpImportPreview
    let onImport: ([CoreOtpAccount]) async throws -> Void

    init(preview: OtpImportPreview, onImport: @escaping ([CoreOtpAccount]) async throws -> Void) {
        self.preview = preview
        self.onImport = onImport
        available = Set(preview.accounts.filter { !$0.isDuplicate }.map(\.id))
        _selectedIDs = State(initialValue: available)
    }

    var body: some View {
        VStack(spacing: 0) {
            LibrarySheetHeader(title: "导入验证码", symbol: "square.and.arrow.down",
                               subtitle: available.isEmpty ? "全部账号已存在，无需重复导入" : "确认选中的账号后再导入")
            Divider()
            HStack {
                Text("已识别 \(preview.accounts.count) 个账号").foregroundStyle(.secondary)
                Spacer()
                Button(!available.isEmpty && available == selectedIDs ? "取消全选" : "全选可导入账号") {
                    selectedIDs = available == selectedIDs ? [] : available
                }
                .buttonStyle(.borderless)
                .disabled(available.isEmpty)
            }
            .padding(.horizontal, 20)
            .frame(height: 40)
            Divider()
            List(preview.accounts) { item in
                Toggle(isOn: selectionBinding(for: item)) {
                    LibraryAccountLabel(issuer: item.account.issuer, accountName: item.account.accountName,
                                        badge: item.isDuplicate ? "重复" : item.account.tokenType.rawValue.uppercased(),
                                        duplicate: item.isDuplicate)
                }
                .toggleStyle(.checkbox)
                .disabled(item.isDuplicate)
            }

            .listStyle(.inset)
            LibraryFooter {
                if let errorMessage {
                    Text(errorMessage).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                } else if available.count < preview.accounts.count {
                    Text("已跳过 \(preview.accounts.count - available.count) 个重复账号").foregroundStyle(.secondary)
                }
                Spacer()
                Button(available.isEmpty ? "关闭" : "取消") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                if !available.isEmpty {
                    Button(importing ? "正在导入…" : "导入 \(selectedIDs.count) 个账号") {
                        guard !importing else { return }
                        let selected = preview.accounts.filter { selectedIDs.contains($0.id) }.map(\.account)
                        importing = true
                        errorMessage = nil
                        Task {
                            do {
                                try await onImport(selected)
                                dismiss()
                            } catch {
                                errorMessage = error.localizedDescription
                                importing = false
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(selectedIDs.isEmpty)
                    .keyboardShortcut(.defaultAction)
                }
            }
        }
        .disabled(importing)
        .interactiveDismissDisabled(importing)
        .frame(width: 540, height: 500)
        .background(LibraryStyle.sheetBackground)
    }

    private func selectionBinding(for item: PendingOtpImport) -> Binding<Bool> {
        Binding(
            get: { selectedIDs.contains(item.id) },
            set: { selected in
                if selected {
                    selectedIDs.insert(item.id)
                } else {
                    selectedIDs.remove(item.id)
                }
            }
        )
    }
}
