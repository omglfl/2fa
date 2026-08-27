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
    let preview: OtpImportPreview
    let onImport: ([CoreOtpAccount]) -> Void

    init(preview: OtpImportPreview, onImport: @escaping ([CoreOtpAccount]) -> Void) {
        self.preview = preview
        self.onImport = onImport
        _selectedIDs = State(initialValue: Set(preview.accounts.filter { !$0.isDuplicate }.map(\.id)))
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("导入二维码账号")
                        .font(.system(size: 18, weight: .semibold))
                    Text("已识别 \(preview.accounts.count) 个账号")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(18)

            Divider()
            List(preview.accounts) { item in
                Toggle(isOn: selectionBinding(for: item)) {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.account.issuer)
                                .font(.system(size: 13, weight: .medium))
                            Text(item.account.accountName)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(item.isDuplicate ? "已存在" : item.account.tokenType.rawValue)
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(item.isDuplicate ? .orange : .secondary)
                    }
                }
                .disabled(item.isDuplicate)
            }

            Divider()
            HStack {
                Spacer()
                Button("取消") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("导入 \(selectedIDs.count) 个账号") {
                    let selected = preview.accounts
                        .filter { selectedIDs.contains($0.id) }
                        .map(\.account)
                    onImport(selected)
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .disabled(selectedIDs.isEmpty)
                .keyboardShortcut(.defaultAction)
            }
            .padding(16)
        }
        .frame(width: 500, height: 460)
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
