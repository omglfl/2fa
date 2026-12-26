import Foundation
import Security

public enum SecureStorageError: Error, Equatable, LocalizedError {
    case keychain(OSStatus)
    case credentialVerificationFailed
    case missingMasterKey
    case invalidMasterKey
    case encryptionFailed
    case decryptionFailed
    case invalidSecretEncoding
    case invalidStoredAccount
    case staleTrash
    case otpAlreadyLinked
    case multipleOtpLinks
    case database(String)
    case unsupportedSchemaVersion(Int)

    public var errorDescription: String? {
        switch self {
        case .keychain(errSecUserCanceled), .keychain(errSecAuthFailed):
            return "未获准访问钥匙串。可在需要时重新授权。"
        case .keychain(errSecInteractionNotAllowed):
            return "钥匙串需要授权。请解锁 Mac 后重试。"
        case let .keychain(status):
            let detail = SecCopyErrorMessageString(status, nil) as String? ?? "未知错误"
            return "钥匙串操作失败（\(status)）：\(detail)"
        case .credentialVerificationFailed:
            return "钥匙串写入后无法确认保存的密码。请重新授权读取已保存的凭据。"
        case .missingMasterKey:
            return "未找到原有的钥匙串密钥。本地数据已保留，请检查登录钥匙串后重试。"
        case .invalidMasterKey:
            return "钥匙串中的本地加密密钥无效。"
        case .encryptionFailed:
            return "无法加密数据，请重试。"
        case .decryptionFailed:
            return "无法解密本地数据，请检查钥匙串和备份。"
        case .invalidSecretEncoding:
            return "本地加密记录的内容无效。"
        case .invalidStoredAccount:
            return "账号记录无效或已发生变化，请刷新后重试。"
        case .staleTrash:
            return "回收站内容已变化，本次操作已取消。请重新选择账号。"
        case .otpAlreadyLinked:
            return "此验证码已关联其他登录项。请另选验证码，或先在原登录项中解除关联。"
        case .multipleOtpLinks:
            return "此备份中有登录项关联了多个验证码。当前 Mac 版每个登录项只能关联一个验证码，已停止恢复，未修改本地数据。"
        case let .database(message):
            return "本地数据库错误：\(message)"
        case let .unsupportedSchemaVersion(version):
            return "本地资料库版本 \(version) 暂不受支持，请使用更新版本的 2FA。"
        }
    }
}
