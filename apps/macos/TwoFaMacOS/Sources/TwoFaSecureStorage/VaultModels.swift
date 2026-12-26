import Foundation

public struct StoredVaultGroup: Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let sortIndex: Int
    public let createdAt: String
    public let updatedAt: String
    public let loginCount: Int
    public let urlCount: Int
}

public struct StoredVaultURL: Identifiable, Equatable, Sendable {
    public let id: String
    public let groupID: String
    public let label: String
    public let url: String
    public let sortIndex: Int
}

public struct StoredVaultLoginMetadata: Identifiable, Equatable, Sendable {
    public let id: String
    public let groupID: String
    public let title: String
    public let username: String
    public let notes: String
    public let sortIndex: Int
    public let linkedOtpAccountID: String?
    public let createdAt: String
    public let updatedAt: String
}

public struct StoredVaultLogin: Identifiable, Equatable, Sendable {
    public let id: String
    public let groupID: String
    public let title: String
    public let username: String
    public let password: String
    public let notes: String
    public let sortIndex: Int
    public let linkedOtpAccountID: String?
    public let createdAt: String
    public let updatedAt: String

    public init(
        id: String,
        groupID: String,
        title: String,
        username: String,
        password: String,
        notes: String,
        sortIndex: Int,
        linkedOtpAccountID: String?,
        createdAt: String,
        updatedAt: String
    ) {
        self.id = id
        self.groupID = groupID
        self.title = title
        self.username = username
        self.password = password
        self.notes = notes
        self.sortIndex = sortIndex
        self.linkedOtpAccountID = linkedOtpAccountID
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

public struct VaultBackupSnapshot: Codable, Equatable, Sendable {
    public let groups: [VaultBackupGroup]
    public let urls: [VaultBackupURL]
    public let logins: [VaultBackupLogin]

    public init(groups: [VaultBackupGroup], urls: [VaultBackupURL], logins: [VaultBackupLogin]) {
        self.groups = groups
        self.urls = urls
        self.logins = logins
    }
}

public struct VaultBackupGroup: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let sortIndex: Int
    public let createdAt: String
    public let updatedAt: String

    public init(id: String, name: String, sortIndex: Int, createdAt: String, updatedAt: String) {
        self.id = id; self.name = name; self.sortIndex = sortIndex
        self.createdAt = createdAt; self.updatedAt = updatedAt
    }

    enum CodingKeys: String, CodingKey {
        case id, name
        case sortIndex = "sort_index"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
    }
}

public struct VaultBackupURL: Codable, Equatable, Sendable {
    public let id: String
    public let groupID: String
    public let label: String
    public let url: String
    public let sortIndex: Int

    public init(id: String, groupID: String, label: String, url: String, sortIndex: Int) {
        self.id = id; self.groupID = groupID; self.label = label; self.url = url; self.sortIndex = sortIndex
    }

    enum CodingKeys: String, CodingKey {
        case id, label, url
        case groupID = "group_id"
        case sortIndex = "sort_index"
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(String.self, forKey: .id)
        groupID = try values.decode(String.self, forKey: .groupID)
        url = try values.decode(String.self, forKey: .url)
        label = try values.decodeIfPresent(String.self, forKey: .label) ?? url
        sortIndex = try values.decode(Int.self, forKey: .sortIndex)
    }
}

public struct VaultBackupLogin: Codable, Equatable, Sendable {
    public let id: String
    public let groupID: String
    public let title: String
    public let username: String
    public let password: String
    public let note: String
    public let linkedOtpAccountIDs: [String]
    public let sortIndex: Int
    public let createdAt: String
    public let updatedAt: String

    // 备份格式允许关联列表，当前本地表只能保存一个。预览和写入前均检查，防止只保留首项。
    public static func validateLinksForRestore(_ logins: [VaultBackupLogin]) throws {
        if logins.contains(where: { $0.linkedOtpAccountIDs.count > 1 }) {
            throw SecureStorageError.multipleOtpLinks
        }
    }

    public init(id: String, groupID: String, title: String, username: String, password: String,
                note: String, linkedOtpAccountIDs: [String], sortIndex: Int,
                createdAt: String, updatedAt: String) {
        self.id = id; self.groupID = groupID; self.title = title; self.username = username
        self.password = password; self.note = note; self.linkedOtpAccountIDs = linkedOtpAccountIDs
        self.sortIndex = sortIndex; self.createdAt = createdAt; self.updatedAt = updatedAt
    }

    enum CodingKeys: String, CodingKey {
        case id, title, username, password, note, notes
        case groupID = "group_id"
        case linkedOtpAccountIDs = "linked_otp_account_ids"
        case sortIndex = "sort_index"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(String.self, forKey: .id)
        groupID = try values.decode(String.self, forKey: .groupID)
        title = try values.decode(String.self, forKey: .title)
        username = try values.decode(String.self, forKey: .username)
        password = try values.decode(String.self, forKey: .password)
        note = try values.decodeIfPresent(String.self, forKey: .notes)
            ?? values.decodeIfPresent(String.self, forKey: .note)
            ?? ""
        linkedOtpAccountIDs = try values.decodeIfPresent(
            [String].self, forKey: .linkedOtpAccountIDs
        ) ?? []
        sortIndex = try values.decodeIfPresent(Int.self, forKey: .sortIndex) ?? 0
        createdAt = try values.decodeIfPresent(String.self, forKey: .createdAt)
            ?? "1970-01-01T00:00:00Z"
        updatedAt = try values.decodeIfPresent(String.self, forKey: .updatedAt) ?? createdAt
    }

    public func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(id, forKey: .id)
        try values.encode(groupID, forKey: .groupID)
        try values.encode(title, forKey: .title)
        try values.encode(username, forKey: .username)
        try values.encode(password, forKey: .password)
        try values.encode(note, forKey: .notes)
        try values.encode(linkedOtpAccountIDs, forKey: .linkedOtpAccountIDs)
        try values.encode(sortIndex, forKey: .sortIndex)
        try values.encode(createdAt, forKey: .createdAt)
        try values.encode(updatedAt, forKey: .updatedAt)
    }
}
