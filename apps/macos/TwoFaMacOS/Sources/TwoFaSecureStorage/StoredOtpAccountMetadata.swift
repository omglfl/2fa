import Foundation
import TwoFaCoreBridge

public struct StoredOtpAccountMetadata: Identifiable, Equatable, Sendable {
    // 本地 SQLite INTEGER 为有符号 64 位，计数器在入库前按相同上限校验。
    public static let maximumCounter = UInt64(Int64.max)

    public let id: String
    public let issuer: String
    public let accountName: String
    public let tokenType: CoreOtpType
    public let algorithm: CoreOtpAlgorithm
    public let digits: Int
    public let periodSeconds: UInt64
    public let counter: UInt64
    public let favorite: Bool
    public let sortIndex: Int
    public let createdAt: String
    public let updatedAt: String
}
