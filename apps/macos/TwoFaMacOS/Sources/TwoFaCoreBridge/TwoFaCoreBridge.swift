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
            // 保留结构化错误码供调用方判断，界面不展示原始输入或内部实现细节。
            switch code {
            case "empty_base32", "empty_secret", "missing_secret":
                return "缺少验证码密钥，请检查导入内容。"
            case "invalid_base32_character", "invalid_secret":
                return "密钥格式不正确，请检查 Base32 字符。"
            case "missing_counter", "invalid_counter":
                return "请检查 HOTP 的计数器数值。"
            case "invalid_digits", "invalid_period", "unsupported_type", "unsupported_algorithm":
                return "不支持此验证码配置，请检查类型、位数、周期和算法。"
            case "invalid_uri", "invalid_scheme", "missing_issuer", "missing_account":
                return "验证码链接不完整，请检查服务名称、账号和链接格式。"
            case "invalid_google_migration_uri", "unsupported_google_migration_host",
                 "missing_google_migration_data", "invalid_google_migration_data",
                 "empty_google_migration_payload", "invalid_protobuf":
                return "无法读取 Google Authenticator 迁移数据，请重新生成并扫描二维码。"
            case "backup_password_too_short":
                return "加密密码至少需要 8 个 UTF-8 字节。"
            case "invalid_backup_password_or_data":
                return "无法解密，请检查加密密码是否正确、备份文件是否完整。"
            case "invalid_backup_json", "invalid_backup_payload":
                return "备份内容不完整或格式有误，请检查文件。"
            case "unsupported_backup_format", "unsupported_backup_version", "unsupported_backup_kdf",
                 "unsupported_backup_cipher", "unsupported_plaintext_format":
                return "无法识别备份格式或版本，请选择受支持的备份文件。"
            case "invalid_webdav_url":
                return "WebDAV 地址无效，请填写包含 http:// 或 https:// 的完整地址。"
            case "invalid_time":
                return "系统时间无效，请检查日期和时间设置。"
            default:
                return "无法处理数据（\(code)）。"
            }
        case .invalidEpochSeconds:
            return "系统时间无效，请检查日期和时间设置。"
        case .invalidInputEncoding:
            return "无法读取输入内容，请检查文本编码。"
        case .nullResult, .invalidResponse:
            return "数据处理失败，请检查内容后重试。"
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

    // 文件选择器必须识别普通加密备份和完整加密快照的实际容器标识。
    public static func isEncryptedDocument(_ text: String) -> Bool {
        guard let object = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
              let format = object["format"] as? String else { return false }
        return format == "com.liaofl.2fa.backup" || format == "com.liaofl.2fa.webdav-sync"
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

    public func syncOperationLabel(_ operation: String) throws -> String {
        struct OperationLabel: Decodable { let label: String }
        let result: OperationLabel = try operation.withCString {
            try decode(twofa_sync_operation_label_c($0))
        }
        return result.label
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
