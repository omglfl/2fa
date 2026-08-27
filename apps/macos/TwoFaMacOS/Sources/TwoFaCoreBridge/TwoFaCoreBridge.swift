import CTwoFaCore
import Foundation

public enum TwoFaCoreError: Error, Equatable, LocalizedError {
    case core(code: String)
    case invalidEpochSeconds
    case invalidInputEncoding
    case nullResult
    case invalidResponse

    public var errorDescription: String? {
        switch self {
        case let .core(code):
            return "Rust core error: \(code)"
        case .invalidEpochSeconds:
            return "Epoch seconds are invalid."
        case .invalidInputEncoding:
            return "The Swift input could not be encoded."
        case .nullResult:
            return "Rust core returned a null pointer."
        case .invalidResponse:
            return "Rust core returned an invalid response."
        }
    }
}

public struct TwoFaCoreBridge: Sendable {
    public init() {}

    public func generateCode(for account: CoreOtpAccount, at date: Date) throws -> String {
        let accountJSON = try encode(account)
        let epochSeconds = try epochSeconds(from: date)
        let result: GenerateCodeValue = try accountJSON.withCString {
            try decode(twofa_generate_otp_c($0, epochSeconds))
        }
        return result.code
    }

    public func secondsRemaining(for account: CoreOtpAccount, at date: Date) throws -> UInt64 {
        let accountJSON = try encode(account)
        let epochSeconds = try epochSeconds(from: date)
        let result: SecondsRemainingValue = try accountJSON.withCString {
            try decode(twofa_seconds_remaining_c($0, epochSeconds))
        }
        return result.secondsRemaining
    }

    public func parseOtpAuthURI(_ uri: String) throws -> CoreOtpAccount {
        try uri.withCString {
            try decode(twofa_parse_otpauth_uri_c($0))
        }
    }

    public func formatOtpAuthURI(for account: CoreOtpAccount) throws -> String {
        let accountJSON = try encode(account)
        let result: FormattedURIValue = try accountJSON.withCString {
            try decode(twofa_format_otpauth_uri_c($0))
        }
        return result.uri
    }

    public func parseGoogleMigrationURI(_ uri: String) throws -> [CoreOtpAccount] {
        let result: MigrationAccountsValue = try uri.withCString {
            try decode(twofa_parse_google_migration_c($0))
        }
        return result.accounts
    }

    public func encodeEncryptedBackup(payloadJSON: String, password: String) throws -> String {
        let value: RawJSONValue = try payloadJSON.withCString { payload in
            try password.withCString { password in
                try decode(twofa_encode_encrypted_backup_c(payload, password))
            }
        }
        return try jsonString(value.document)
    }

    public func decodeEncryptedBackup(documentJSON: String, password: String) throws -> String {
        let value: RawJSONValue = try documentJSON.withCString { document in
            try password.withCString { password in
                try decode(twofa_decode_encrypted_backup_c(document, password))
            }
        }
        return try jsonString(value.payload)
    }

    public func decodePlaintextImport(_ text: String) throws -> PlaintextImportResult {
        try text.withCString {
            try decode(twofa_decode_plaintext_import_c($0))
        }
    }

    public func normalizeWebDAVRootURL(_ rawURL: String) throws -> String {
        let value: URLValue = try rawURL.withCString {
            try decode(twofa_normalize_webdav_root_url_c($0))
        }
        return value.url
    }

    public func appendWebDAVPath(rootURL: String, child: String) throws -> String {
        let value: URLValue = try rootURL.withCString { root in
            try child.withCString { child in
                try decode(twofa_append_webdav_path_c(root, child))
            }
        }
        return value.url
    }

    public func createWebDAVManifest(
        deviceID: String,
        appVersion: String,
        accountCount: UInt64,
        vaultLoginCount: UInt64,
        updatedAtEpochSeconds: UInt64
    ) throws -> String {
        let value: ManifestValue = try deviceID.withCString { device in
            try appVersion.withCString { version in
                try decode(twofa_create_webdav_manifest_c(
                    device, version, accountCount, vaultLoginCount, updatedAtEpochSeconds
                ))
            }
        }
        return value.manifest
    }

    public func buildWebDAVConflicts(
        localSnapshotJSON: String,
        remoteSnapshotJSON: String,
        lastSyncedAtEpochSeconds: UInt64?
    ) throws -> [WebDAVConflict] {
        let lastSync = lastSyncedAtEpochSeconds.map(String.init) ?? "null"
        let value: WebDAVConflictsValue = try localSnapshotJSON.withCString { local in
            try remoteSnapshotJSON.withCString { remote in
                try lastSync.withCString { lastSync in
                    try decode(twofa_build_webdav_conflicts_c(local, remote, lastSync))
                }
            }
        }
        return value.conflicts
    }

    public func mergeWebDAVSnapshots(
        localSnapshotJSON: String,
        remoteSnapshotJSON: String,
        decisions: [WebDAVConflictDecision],
        lastSyncedAtEpochSeconds: UInt64?
    ) throws -> WebDAVMergeOutput {
        let input = WebDAVDecisionsInput(
            lastSyncedAtEpochSeconds: lastSyncedAtEpochSeconds,
            decisions: decisions
        )
        guard let data = try? JSONEncoder().encode(input),
              let decisionsJSON = String(data: data, encoding: .utf8) else {
            throw TwoFaCoreError.invalidInputEncoding
        }
        let value: WebDAVMergeValue = try localSnapshotJSON.withCString { local in
            try remoteSnapshotJSON.withCString { remote in
                try decisionsJSON.withCString { decisions in
                    try decode(twofa_merge_webdav_snapshot_c(local, remote, decisions))
                }
            }
        }
        return WebDAVMergeOutput(
            snapshotJSON: try jsonString(value.snapshot),
            conflicts: value.conflicts
        )
    }

    private func encode(_ account: CoreOtpAccount) throws -> String {
        guard let json = try? JSONEncoder().encode(account),
              let text = String(data: json, encoding: .utf8) else {
            throw TwoFaCoreError.invalidInputEncoding
        }
        return text
    }

    private func epochSeconds(from date: Date) throws -> UInt64 {
        let value = date.timeIntervalSince1970
        guard value.isFinite, value >= 0, value < Double(UInt64.max) else {
            throw TwoFaCoreError.invalidEpochSeconds
        }
        return UInt64(value)
    }

    private func jsonString(_ value: JSONValue?) throws -> String {
        guard let value,
              let text = String(data: try JSONEncoder().encode(value), encoding: .utf8) else {
            throw TwoFaCoreError.invalidResponse
        }
        return text
    }

    private func decode<Value: Decodable>(_ pointer: UnsafeMutablePointer<CChar>?) throws -> Value {
        guard let pointer else { throw TwoFaCoreError.nullResult }
        defer { twofa_string_free(pointer) }

        let data = Data(bytes: pointer, count: strlen(pointer))
        guard let envelope = try? JSONDecoder().decode(CoreEnvelope<Value>.self, from: data) else {
            throw TwoFaCoreError.invalidResponse
        }
        if envelope.ok, let value = envelope.value {
            return value
        }
        if let code = envelope.error?.code {
            throw TwoFaCoreError.core(code: code)
        }
        throw TwoFaCoreError.invalidResponse
    }
}

public struct PlaintextImportResult: Decodable, Sendable {
    public let format: String
    public let accounts: [CoreOtpAccount]
    public let snapshotJSON: String?

    private enum CodingKeys: String, CodingKey {
        case format
        case accounts
        case snapshot
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        format = try container.decode(String.self, forKey: .format)
        if let direct = try container.decodeIfPresent([CoreOtpAccount].self, forKey: .accounts) {
            accounts = direct
            snapshotJSON = nil
        } else if let snapshot = try container.decodeIfPresent(JSONValue.self, forKey: .snapshot) {
            let data = try JSONEncoder().encode(snapshot)
            accounts = try JSONDecoder().decode(SnapshotAccounts.self, from: data).accounts
            snapshotJSON = String(data: data, encoding: .utf8)
        } else {
            accounts = []
            snapshotJSON = nil
        }
    }
}

public struct WebDAVConflict: Codable, Identifiable, Equatable, Sendable {
    public let key: String
    public let type: String
    public let localID: String?
    public let remoteID: String?
    public let title: String
    public let localSummary: String
    public let remoteSummary: String
    public let localUpdatedAtEpochSeconds: UInt64
    public let remoteUpdatedAtEpochSeconds: UInt64
    public let defaultChoice: String

    public var id: String { key }

    enum CodingKeys: String, CodingKey {
        case key, type, title
        case localID = "local_id"
        case remoteID = "remote_id"
        case localSummary = "local_summary"
        case remoteSummary = "remote_summary"
        case localUpdatedAtEpochSeconds = "local_updated_at_epoch_seconds"
        case remoteUpdatedAtEpochSeconds = "remote_updated_at_epoch_seconds"
        case defaultChoice = "default_choice"
    }
}

public struct WebDAVConflictDecision: Codable, Equatable, Sendable {
    public let key: String
    public let choice: String

    public init(key: String, choice: String) {
        self.key = key
        self.choice = choice
    }
}

public struct WebDAVMergeOutput: Sendable {
    public let snapshotJSON: String
    public let conflicts: [WebDAVConflict]
}

private struct SnapshotAccounts: Decodable {
    let accounts: [CoreOtpAccount]
}

private struct RawJSONValue: Decodable {
    let document: JSONValue?
    let payload: JSONValue?
}

private struct ManifestValue: Decodable {
    let manifest: String
}

private struct WebDAVConflictsValue: Decodable {
    let conflicts: [WebDAVConflict]
}

private struct WebDAVMergeValue: Decodable {
    let snapshot: JSONValue?
    let conflicts: [WebDAVConflict]
}

private struct WebDAVDecisionsInput: Encodable {
    let lastSyncedAtEpochSeconds: UInt64?
    let decisions: [WebDAVConflictDecision]

    enum CodingKeys: String, CodingKey {
        case decisions
        case lastSyncedAtEpochSeconds = "last_synced_at_epoch_seconds"
    }
}

private enum JSONValue: Codable {
    case object([String: JSONValue])
    case array([JSONValue])
    case string(String)
    case number(Decimal)
    case bool(Bool)
    case null

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() { self = .null }
        else if let value = try? container.decode(Bool.self) { self = .bool(value) }
        else if let value = try? container.decode(Decimal.self) { self = .number(value) }
        else if let value = try? container.decode(String.self) { self = .string(value) }
        else if let value = try? container.decode([JSONValue].self) { self = .array(value) }
        else { self = .object(try container.decode([String: JSONValue].self)) }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case let .object(value): try container.encode(value)
        case let .array(value): try container.encode(value)
        case let .string(value): try container.encode(value)
        case let .number(value): try container.encode(value)
        case let .bool(value): try container.encode(value)
        case .null: try container.encodeNil()
        }
    }
}

private struct CoreEnvelope<Value: Decodable>: Decodable {
    let ok: Bool
    let value: Value?
    let error: CoreErrorValue?
}

private struct CoreErrorValue: Decodable {
    let code: String
}

private struct GenerateCodeValue: Decodable {
    let code: String
}

private struct SecondsRemainingValue: Decodable {
    let secondsRemaining: UInt64

    enum CodingKeys: String, CodingKey {
        case secondsRemaining = "seconds_remaining"
    }
}

private struct FormattedURIValue: Decodable {
    let uri: String
}

private struct URLValue: Decodable {
    let url: String
}

private struct MigrationAccountsValue: Decodable {
    let accounts: [CoreOtpAccount]
}
