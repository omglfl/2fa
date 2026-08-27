import Foundation

public enum CoreOtpType: String, Codable, Sendable {
    case totp = "TOTP"
    case hotp = "HOTP"
    case steam = "STEAM"
}

public enum CoreOtpAlgorithm: String, Codable, Sendable {
    case sha1 = "SHA1"
    case sha256 = "SHA256"
    case sha512 = "SHA512"
}

public struct CoreOtpAccount: Codable, Equatable, Sendable {
    public let id: String
    public let issuer: String
    public let accountName: String
    public let secretBase32: String
    public let tokenType: CoreOtpType
    public let algorithm: CoreOtpAlgorithm
    public let digits: Int
    public let periodSeconds: UInt64
    public let counter: UInt64
    public let favorite: Bool
    public let sortIndex: Int
    public let createdAt: String
    public let updatedAt: String

    public init(
        id: String = UUID().uuidString,
        issuer: String,
        accountName: String,
        secretBase32: String,
        tokenType: CoreOtpType = .totp,
        algorithm: CoreOtpAlgorithm = .sha1,
        digits: Int = 6,
        periodSeconds: UInt64 = 30,
        counter: UInt64 = 0,
        favorite: Bool = false,
        sortIndex: Int = 0,
        createdAt: String = "1970-01-01T00:00:00Z",
        updatedAt: String = "1970-01-01T00:00:00Z"
    ) {
        self.id = id
        self.issuer = issuer
        self.accountName = accountName
        self.secretBase32 = secretBase32
        self.tokenType = tokenType
        self.algorithm = algorithm
        self.digits = digits
        self.periodSeconds = periodSeconds
        self.counter = counter
        self.favorite = favorite
        self.sortIndex = sortIndex
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }

    enum CodingKeys: String, CodingKey {
        case id
        case issuer
        case accountName = "account_name"
        case secretBase32 = "secret_base32"
        case tokenType = "token_type"
        case algorithm
        case digits
        case periodSeconds = "period_seconds"
        case counter
        case favorite
        case sortIndex = "sort_index"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
    }
}
