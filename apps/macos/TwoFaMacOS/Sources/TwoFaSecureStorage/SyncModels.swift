import Foundation
import TwoFaCoreBridge

public struct DeletedOtpTombstone: Codable, Equatable, Sendable {
    public let accountID: String
    public let secretHash: String
    public let deletedAt: String

    public init(accountID: String, secretHash: String, deletedAt: String) {
        self.accountID = accountID
        self.secretHash = secretHash
        self.deletedAt = deletedAt
    }

    enum CodingKeys: String, CodingKey {
        case accountID = "account_id"
        case secretHash = "secret_hash"
        case deletedAt = "deleted_at"
    }
}

public struct DeletedVaultTombstone: Codable, Equatable, Sendable {
    public let entityType: String
    public let entityID: String
    public let deletedAt: String

    public init(entityType: String, entityID: String, deletedAt: String) {
        self.entityType = entityType
        self.entityID = entityID
        self.deletedAt = deletedAt
    }

    enum CodingKeys: String, CodingKey {
        case entityType = "entity_type"
        case entityID = "entity_id"
        case deletedAt = "deleted_at"
    }
}

public struct SyncOutboxEntry: Identifiable, Equatable, Sendable {
    public let id: String
    public let operation: String
    public let entityType: String
    public let entityID: String
    public let createdAt: String
    public let updatedAt: String
    public let attemptCount: Int
    public let lastError: String?
    public let status: String
}

public struct SyncSnapshot: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let deviceID: String
    public let accounts: [CoreOtpAccount]
    public let deletedOtpTombstones: [DeletedOtpTombstone]
    public let vault: SyncVaultSnapshot

    public init(
        schemaVersion: Int = 1,
        deviceID: String,
        accounts: [CoreOtpAccount],
        deletedOtpTombstones: [DeletedOtpTombstone],
        vault: SyncVaultSnapshot
    ) {
        self.schemaVersion = schemaVersion
        self.deviceID = deviceID
        self.accounts = accounts
        self.deletedOtpTombstones = deletedOtpTombstones
        self.vault = vault
    }

    enum CodingKeys: String, CodingKey {
        case accounts, vault
        case schemaVersion = "schema_version"
        case deviceID = "device_id"
        case deletedOtpTombstones = "deleted_otp_tombstones"
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try values.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 1
        deviceID = try values.decodeIfPresent(String.self, forKey: .deviceID) ?? ""
        accounts = try values.decode([CoreOtpAccount].self, forKey: .accounts)
        deletedOtpTombstones = try values.decodeIfPresent(
            [DeletedOtpTombstone].self, forKey: .deletedOtpTombstones
        ) ?? []
        vault = try values.decodeIfPresent(SyncVaultSnapshot.self, forKey: .vault) ?? .empty
    }
}

public struct SyncVaultSnapshot: Codable, Equatable, Sendable {
    public let groups: [VaultBackupGroup]
    public let urls: [VaultBackupURL]
    public let logins: [VaultBackupLogin]
    public let deletedVaultTombstones: [DeletedVaultTombstone]

    public init(
        groups: [VaultBackupGroup],
        urls: [VaultBackupURL],
        logins: [VaultBackupLogin],
        deletedVaultTombstones: [DeletedVaultTombstone]
    ) {
        self.groups = groups
        self.urls = urls
        self.logins = logins
        self.deletedVaultTombstones = deletedVaultTombstones
    }

    public static let empty = SyncVaultSnapshot(
        groups: [], urls: [], logins: [], deletedVaultTombstones: []
    )

    enum CodingKeys: String, CodingKey {
        case groups, urls, logins
        case deletedVaultTombstones = "deleted_vault_tombstones"
    }
}
