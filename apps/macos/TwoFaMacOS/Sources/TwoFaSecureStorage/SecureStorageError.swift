import Foundation
import Security

public enum SecureStorageError: Error, Equatable, LocalizedError {
    case keychain(OSStatus)
    case invalidMasterKey
    case encryptionFailed
    case decryptionFailed
    case invalidSecretEncoding
    case invalidStoredAccount
    case database(String)
    case unsupportedSchemaVersion(Int)

    public var errorDescription: String? {
        switch self {
        case let .keychain(status):
            let detail = SecCopyErrorMessageString(status, nil) as String? ?? "未知错误"
            return "钥匙串操作失败（\(status)）：\(detail)"
        case .invalidMasterKey:
            return "The stored encryption key is invalid."
        case .encryptionFailed:
            return "The OTP secret could not be encrypted."
        case .decryptionFailed:
            return "The OTP secret could not be decrypted."
        case .invalidSecretEncoding:
            return "The decrypted OTP secret is invalid."
        case .invalidStoredAccount:
            return "The stored OTP account is invalid."
        case let .database(message):
            return "SQLite error: \(message)"
        case let .unsupportedSchemaVersion(version):
            return "Unsupported database schema version: \(version)"
        }
    }
}
