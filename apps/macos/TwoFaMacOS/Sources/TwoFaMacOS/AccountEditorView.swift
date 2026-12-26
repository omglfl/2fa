import SwiftUI
import TwoFaCoreBridge
import TwoFaSecureStorage

struct AccountEditorDraft: Identifiable {
    let id = UUID()
    let isNew: Bool
    let accountID: String
    let createdAt: String
    let sortIndex: Int
    var issuer: String
    var accountName: String
    var secretBase32: String
    var tokenType: CoreOtpType
    var algorithm: CoreOtpAlgorithm
    var digits: Int
    var periodSeconds: UInt64
    var counterText: String
    var favorite: Bool

    var counter: UInt64? {
        guard let value = UInt64(counterText), value <= StoredOtpAccountMetadata.maximumCounter else { return nil }
        return value
    }

    init(sortIndex: Int) {
        isNew = true
        accountID = UUID().uuidString
        createdAt = ISO8601DateFormatter().string(from: Date())
        self.sortIndex = sortIndex
        issuer = ""
        accountName = ""
        secretBase32 = ""
        tokenType = .totp
        algorithm = .sha1
        digits = 6
        periodSeconds = 30
        counterText = "0"
        favorite = false
    }

    init(account: CoreOtpAccount) {
        isNew = false
        accountID = account.id
        createdAt = account.createdAt
        sortIndex = account.sortIndex
        issuer = account.issuer
        accountName = account.accountName
        secretBase32 = account.secretBase32
        tokenType = account.tokenType
        algorithm = account.algorithm
        digits = account.digits
        periodSeconds = account.periodSeconds
        counterText = String(account.counter)
        favorite = account.favorite
    }

    func makeAccount() throws -> CoreOtpAccount {
        let normalizedIssuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedName = accountName.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedSecret = secretBase32
            .uppercased()
            .filter { !$0.isWhitespace && $0 != "-" }
        guard !normalizedIssuer.isEmpty else { throw AccountEditorError.missingIssuer }
        guard !normalizedName.isEmpty else { throw AccountEditorError.missingAccountName }
        guard !normalizedSecret.isEmpty else { throw AccountEditorError.missingSecret }
        guard tokenType != .totp || periodSeconds >= 10 else { throw AccountEditorError.invalidPeriod }
        guard let counter = tokenType == .hotp ? counter : 0 else { throw AccountEditorError.invalidCounter }
        guard tokenType == .steam || (6...8).contains(digits) else { throw AccountEditorError.invalidDigits }

        return CoreOtpAccount(
            id: accountID,
            issuer: normalizedIssuer,
            accountName: normalizedName,
            secretBase32: normalizedSecret,
            tokenType: tokenType,
            algorithm: tokenType == .steam ? .sha1 : algorithm,
            digits: tokenType == .steam ? 5 : digits,
            periodSeconds: tokenType == .totp ? periodSeconds : 30,
            counter: counter,
            favorite: favorite,
            sortIndex: sortIndex,
            createdAt: createdAt,
            updatedAt: ISO8601DateFormatter().string(from: Date())
        )
    }
}

struct AccountEditorView: View {
    @State var draft: AccountEditorDraft
    let onSave: (AccountEditorDraft) async throws -> Void

    var body: some View {
        LibraryEditor(title: draft.isNew ? "添加验证码" : "编辑验证码",
                      symbol: draft.isNew ? "plus" : "pencil", height: draft.tokenType == .steam ? 506 : 548,
                      canSave: !draft.issuer.isEmpty && !draft.accountName.isEmpty && !draft.secretBase32.isEmpty &&
                          (draft.tokenType != .hotp || draft.counter != nil),
                      onSave: { try await onSave(draft) }) {
            LibraryPanel {
                LibraryField(title: "服务名称") {
                    TextField("服务名称", text: $draft.issuer, prompt: Text("例如 GitHub"))
                }
                LibraryField(title: "账号") {
                    TextField("账号", text: $draft.accountName, prompt: Text("邮箱或用户名"))
                }
                LibraryField(title: "密钥") {
                    SecureField("密钥", text: $draft.secretBase32, prompt: Text("输入 Base32 密钥"))
                }
                Divider()
                Toggle(isOn: $draft.favorite) {
                    HStack {
                        Label("加入我的收藏", systemImage: draft.favorite ? "star.fill" : "star")
                            .foregroundStyle(draft.favorite ? Color.orange : Color.primary)
                        Spacer()
                    }
                }
                .toggleStyle(.switch)
                .frame(maxWidth: .infinity, alignment: .trailing)
            }
            LibraryPanel(title: "验证码设置", symbol: "slider.horizontal.3") {
                LibraryField(title: "类型") {
                    Picker("类型", selection: $draft.tokenType) {
                        Text("TOTP").tag(CoreOtpType.totp)
                        Text("HOTP").tag(CoreOtpType.hotp)
                        Text("Steam").tag(CoreOtpType.steam)
                    }.pickerStyle(.segmented)
                }
                if draft.tokenType != .steam {
                    HStack(spacing: 12) {
                        Text("算法与位数").frame(width: 86, alignment: .leading)
                        Picker("算法", selection: $draft.algorithm) {
                            Text("SHA1").tag(CoreOtpAlgorithm.sha1)
                            Text("SHA256").tag(CoreOtpAlgorithm.sha256)
                            Text("SHA512").tag(CoreOtpAlgorithm.sha512)
                        }
                        Picker("位数", selection: $draft.digits) {
                            ForEach(6...8, id: \.self) { Text("\($0) 位").tag($0) }
                        }
                    }
                    .labelsHidden().controlSize(.large)
                }
                if draft.tokenType == .totp {
                    Stepper(value: $draft.periodSeconds, in: 10...300) {
                        HStack { Text("刷新周期"); Spacer(); Text("\(draft.periodSeconds) 秒").monospacedDigit() }
                    }
                } else if draft.tokenType == .hotp {
                    LibraryField(title: "计数器") {
                        HStack {
                            TextField("HOTP 计数器", text: $draft.counterText).monospacedDigit()
                            Stepper("调整计数器", value: Binding(
                                get: { draft.counter ?? 0 },
                                set: { draft.counterText = String($0) }
                            ), in: 0...StoredOtpAccountMetadata.maximumCounter)
                            .labelsHidden().disabled(draft.counter == nil)
                        }
                    }
                    if draft.counter == nil {
                        Text(AccountEditorError.invalidCounter.localizedDescription)
                            .font(.callout).foregroundStyle(.red)
                    }
                } else {
                    LabeledContent("Steam Guard", value: "5 位字符 · 每 30 秒刷新")
                }
            }
        }
        .onChange(of: draft.tokenType) { type in
            // 从 Steam 切换回数字验证码时恢复合法位数。
            if type != .steam, draft.digits == 5 { draft.digits = 6 }
        }
    }
}

private enum AccountEditorError: LocalizedError {
    case missingIssuer
    case missingAccountName
    case missingSecret
    case invalidPeriod
    case invalidCounter
    case invalidDigits

    var errorDescription: String? {
        switch self {
        case .missingIssuer: "服务名称不能为空"
        case .missingAccountName: "账号不能为空"
        case .missingSecret: "密钥不能为空"
        case .invalidPeriod: "周期不能小于 10 秒"
        case .invalidCounter: "计数器需为 0 到 \(StoredOtpAccountMetadata.maximumCounter) 之间的整数"
        case .invalidDigits: "验证码位数必须为 6 到 8"
        }
    }
}
