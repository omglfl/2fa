import Foundation
import TwoFaCoreBridge

public struct StoredOtpAccountMetadata: Identifiable, Equatable, Sendable {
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
