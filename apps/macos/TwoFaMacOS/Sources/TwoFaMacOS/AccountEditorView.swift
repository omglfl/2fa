import SwiftUI
import TwoFaCoreBridge

struct AccountEditorDraft: Identifiable {
    let id = UUID()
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
    var counter: UInt64
    var favorite: Bool

    init(sortIndex: Int) {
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
        counter = 0
        favorite = false
    }

    init(account: CoreOtpAccount) {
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
        counter = account.counter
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
        guard periodSeconds >= 10 else { throw AccountEditorError.invalidPeriod }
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
            counter: tokenType == .hotp ? counter : 0,
            favorite: favorite,
            sortIndex: sortIndex,
            createdAt: createdAt,
            updatedAt: ISO8601DateFormatter().string(from: Date())
        )
    }
}

struct AccountEditorView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var draft: AccountEditorDraft
    let onSave: (AccountEditorDraft) -> Bool

    init(draft: AccountEditorDraft, onSave: @escaping (AccountEditorDraft) -> Bool) {
        _draft = State(initialValue: draft)
        self.onSave = onSave
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                TextField("服务名称", text: $draft.issuer)
                TextField("账号", text: $draft.accountName)
                SecureField("Base32 Secret", text: $draft.secretBase32)

                Picker("类型", selection: $draft.tokenType) {
                    Text("TOTP").tag(CoreOtpType.totp)
                    Text("HOTP").tag(CoreOtpType.hotp)
                    Text("Steam").tag(CoreOtpType.steam)
                }

                if draft.tokenType != .steam {
                    Picker("算法", selection: $draft.algorithm) {
                        Text("SHA1").tag(CoreOtpAlgorithm.sha1)
                        Text("SHA256").tag(CoreOtpAlgorithm.sha256)
                        Text("SHA512").tag(CoreOtpAlgorithm.sha512)
                    }
                    Picker("位数", selection: $draft.digits) {
                        ForEach(6...8, id: \.self) { Text("\($0)").tag($0) }
                    }
                }

                if draft.tokenType != .hotp {
                    Stepper("周期：\(draft.periodSeconds) 秒", value: $draft.periodSeconds, in: 10...300)
                } else {
                    Stepper("计数器：\(draft.counter)", value: $draft.counter, in: 0...UInt64.max)
                }
                Toggle("收藏", isOn: $draft.favorite)
            }
            .formStyle(.grouped)

            Divider()
            HStack {
                Spacer()
                Button("取消") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("保存") {
                    if onSave(draft) {
                        dismiss()
                    }
                }
                .keyboardShortcut(.defaultAction)
            }
            .padding(16)
        }
        .frame(width: 440, height: 520)
    }
}

private enum AccountEditorError: LocalizedError {
    case missingIssuer
    case missingAccountName
    case missingSecret
    case invalidPeriod
    case invalidDigits

    var errorDescription: String? {
        switch self {
        case .missingIssuer: "服务名称不能为空"
        case .missingAccountName: "账号不能为空"
        case .missingSecret: "Secret 不能为空"
        case .invalidPeriod: "周期不能小于 10 秒"
        case .invalidDigits: "验证码位数必须为 6 到 8"
        }
    }
}
