import Foundation
import TwoFaCoreBridge

public struct CoreVectorValidationSummary: Sendable {
    public let assertionCount: Int
}

public enum CoreVectorValidator {
    public static func validate(in directory: URL) throws -> CoreVectorValidationSummary {
        let bridge = TwoFaCoreBridge()
        var assertionCount = 0

        let totp: TotpVectors = try load("rfc6238.json", from: directory)
        for testCase in totp.cases {
            for (algorithmName, expectedCode) in testCase.expected {
                let secret = try required(totp.secrets["\(algorithmName)_ASCII"], "missing \(algorithmName) secret")
                let algorithm = try required(CoreOtpAlgorithm(rawValue: algorithmName), "invalid algorithm \(algorithmName)")
                let account = CoreOtpAccount(
                    issuer: "RFC 6238",
                    accountName: algorithmName,
                    secretBase32: base32Encode(secret),
                    algorithm: algorithm,
                    digits: totp.digits,
                    periodSeconds: UInt64(totp.periodSeconds)
                )
                let actual = try bridge.generateCode(
                    for: account,
                    at: Date(timeIntervalSince1970: TimeInterval(testCase.time))
                )
                try expect(actual == expectedCode, "TOTP \(algorithmName) at \(testCase.time): \(actual)")
                assertionCount += 1
            }
        }

        let hotp: HotpVectors = try load("rfc4226.json", from: directory)
        let hotpAlgorithm = try required(
            CoreOtpAlgorithm(rawValue: hotp.algorithm),
            "invalid HOTP algorithm \(hotp.algorithm)"
        )
        for testCase in hotp.cases {
            let account = CoreOtpAccount(
                issuer: "RFC 4226",
                accountName: "counter-\(testCase.counter)",
                secretBase32: base32Encode(hotp.secretAscii),
                tokenType: .hotp,
                algorithm: hotpAlgorithm,
                digits: hotp.digits,
                counter: UInt64(testCase.counter)
            )
            let actual = try bridge.generateCode(for: account, at: Date(timeIntervalSince1970: 0))
            try expect(actual == testCase.code, "HOTP counter \(testCase.counter): \(actual)")
            assertionCount += 1
        }

        let steam: SteamVectors = try load("steam-otp-cases.json", from: directory)
        for testCase in steam.cases {
            let account = CoreOtpAccount(
                issuer: "Steam",
                accountName: "test",
                secretBase32: testCase.secretBase32,
                tokenType: .steam,
                digits: steam.digits,
                periodSeconds: UInt64(steam.periodSeconds)
            )
            let actual = try bridge.generateCode(
                for: account,
                at: Date(timeIntervalSince1970: TimeInterval(testCase.unixTime))
            )
            try expect(actual == testCase.code, "Steam at \(testCase.unixTime): \(actual)")
            assertionCount += 1
        }

        let otpAuth: OtpAuthVectors = try load("otpauth-uri-cases.json", from: directory)
        for testCase in otpAuth.cases {
            if testCase.valid {
                let account = try bridge.parseOtpAuthURI(testCase.uri)
                let expected = try required(testCase.account, "missing expected account for \(testCase.name)")
                try expect(account.issuer == expected.issuer, "\(testCase.name): issuer")
                try expect(account.accountName == expected.accountName, "\(testCase.name): account")
                try expect(account.tokenType.rawValue == expected.tokenType, "\(testCase.name): type")
                try expect(account.algorithm.rawValue == expected.algorithm, "\(testCase.name): algorithm")
                try expect(account.digits == expected.digits, "\(testCase.name): digits")
                if let periodSeconds = expected.periodSeconds {
                    try expect(account.periodSeconds == UInt64(periodSeconds), "\(testCase.name): period")
                }
                if let counter = expected.counter {
                    try expect(account.counter == UInt64(counter), "\(testCase.name): counter")
                }
            } else {
                var parseError: Error?
                do {
                    _ = try bridge.parseOtpAuthURI(testCase.uri)
                } catch {
                    parseError = error
                }
                try expect(
                    parseError as? TwoFaCoreError == .core(code: testCase.error ?? ""),
                    "\(testCase.name): error code"
                )
            }
            assertionCount += 1
        }

        let source = "otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"
        let account = try bridge.parseOtpAuthURI(source)
        let formatted = try bridge.formatOtpAuthURI(for: account)
        let reparsed = try bridge.parseOtpAuthURI(formatted)
        try expect(reparsed.issuer == account.issuer, "formatted URI issuer")
        try expect(reparsed.accountName == account.accountName, "formatted URI account")
        try expect(reparsed.secretBase32 == account.secretBase32, "formatted URI secret")
        try expect(
            try bridge.secondsRemaining(for: account, at: Date(timeIntervalSince1970: 59)) == 1,
            "seconds remaining"
        )
        assertionCount += 4

        let migration: GoogleMigrationVectors = try load(
            "google-authenticator-migration-cases.json",
            from: directory
        )
        for testCase in migration.cases where testCase.valid {
            let accounts = try bridge.parseGoogleMigrationURI(testCase.uri)
            try expect(accounts.count == testCase.accounts.count, "\(testCase.name): account count")
            for (account, expected) in zip(accounts, testCase.accounts) {
                try expect(account.issuer == expected.issuer, "\(testCase.name): issuer")
                try expect(account.accountName == expected.accountName, "\(testCase.name): account")
                try expect(account.tokenType.rawValue == expected.tokenType, "\(testCase.name): type")
                try expect(account.counter == expected.counter, "\(testCase.name): counter")
            }
            assertionCount += 1
        }

        let backup: BackupVectors = try load("backup-format-cases.json", from: directory)
        for testCase in backup.cases {
            let payloadJSON = try testCase.plaintextPayload.jsonText()
            let document = try bridge.encodeEncryptedBackup(payloadJSON: payloadJSON, password: testCase.password)
            try expect(TwoFaCoreBridge.isEncryptedDocument(document), "encrypted file enters password flow")
            assertionCount += 1
            let decoded = try bridge.decodeEncryptedBackup(documentJSON: document, password: testCase.password)
            let roundTrip = try JSONDecoder().decode(VectorJSONValue.self, from: Data(decoded.utf8))
            try expect(roundTrip == testCase.plaintextPayload, "\(testCase.name): encrypted backup round trip")
            assertionCount += 1
        }

        let plaintext: PlaintextImportVectors = try load("plaintext-otpauth-export-cases.json", from: directory)
        let importCases = plaintext.plaintextJSONCases + plaintext.legacyOtpAuthTextCases + plaintext.twoFasJSONCases
        for testCase in importCases {
            let decoded = try bridge.decodePlaintextImport(try testCase.input.importText())
            try expect(decoded.accounts.count == testCase.expectedAccountCount, "\(testCase.name): plaintext account count")
            assertionCount += 1
        }
        for testCase in backup.fullSyncPlaintextCases {
            let decoded = try bridge.decodePlaintextImport(try testCase.input.importText())
            try expect(
                decoded.accounts.count == testCase.expected.accountCount,
                "\(testCase.name): full snapshot account count"
            )
            try expect(decoded.snapshotJSON != nil, "\(testCase.name): normalized full snapshot")
            assertionCount += 2
        }

        let fullPayload = #"{"schema_version":1,"accounts":[],"vault":{"groups":[],"urls":[],"logins":[]}}"#
        let fullDocument = try bridge.encodeEncryptedBackup(payloadJSON: fullPayload, password: "test-password")
        try expect(TwoFaCoreBridge.isEncryptedDocument(fullDocument), "full encrypted file enters password flow")
        try expect(!TwoFaCoreBridge.isEncryptedDocument(fullPayload), "plaintext file skips password flow")
        assertionCount += 2

        let webDAVRoot = try bridge.normalizeWebDAVRootURL(
            "https://example.com/dav/?token=ignored#fragment"
        )
        try expect(webDAVRoot == "https://example.com/dav/2fa/", "WebDAV root normalization")
        try expect(
            try bridge.appendWebDAVPath(rootURL: webDAVRoot, child: "/backup.enc.json")
                == "https://example.com/dav/2fa/backup.enc.json",
            "WebDAV child path"
        )
        let manifestText = try bridge.createWebDAVManifest(
            deviceID: "device-1", appVersion: "0.1.0",
            accountCount: 2, vaultLoginCount: 3, updatedAtEpochSeconds: 1_775_000_000
        )
        let manifest = try JSONSerialization.jsonObject(
            with: Data(manifestText.utf8)
        ) as? [String: Any]
        try expect(manifest?["backupFile"] as? String == "backup.enc.json", "WebDAV manifest")
        assertionCount += 3

        let localConflictSnapshot = try webDAVSnapshot(
            issuer: "Local", accountName: "local@example.com", updatedSecond: 20
        )
        let remoteConflictSnapshot = try webDAVSnapshot(
            issuer: "Remote", accountName: "remote@example.com", updatedSecond: 30
        )
        let conflicts = try bridge.buildWebDAVConflicts(
            localSnapshotJSON: localConflictSnapshot,
            remoteSnapshotJSON: remoteConflictSnapshot,
            lastSyncedAtEpochSeconds: 10
        )
        try expect(conflicts.count == 1, "WebDAV conflict count")
        try expect(conflicts.first?.defaultChoice == "REMOTE", "WebDAV conflict default")
        let merge = try bridge.mergeWebDAVSnapshots(
            localSnapshotJSON: localConflictSnapshot,
            remoteSnapshotJSON: remoteConflictSnapshot,
            decisions: [WebDAVConflictDecision(key: "OTP:otp-1", choice: "LOCAL")],
            lastSyncedAtEpochSeconds: 10
        )
        let merged = try JSONSerialization.jsonObject(
            with: Data(merge.snapshotJSON.utf8)
        ) as? [String: Any]
        let mergedAccounts = merged?["accounts"] as? [[String: Any]]
        try expect(mergedAccounts?.first?["issuer"] as? String == "Local", "WebDAV local decision")
        let tombstoneRemote = try webDAVTombstoneSnapshot()
        let tombstoneMerge = try bridge.mergeWebDAVSnapshots(
            localSnapshotJSON: localConflictSnapshot,
            remoteSnapshotJSON: tombstoneRemote,
            decisions: [],
            lastSyncedAtEpochSeconds: 10
        )
        let tombstoneResult = try JSONSerialization.jsonObject(
            with: Data(tombstoneMerge.snapshotJSON.utf8)
        ) as? [String: Any]
        try expect(
            (tombstoneResult?["accounts"] as? [[String: Any]])?.isEmpty == true,
            "remote tombstone removes older local OTP"
        )
        assertionCount += 4

        let backupLabel = try bridge.syncOperationLabel("BACKUP_IMPORT")
        try expect(backupLabel == "导入本地备份", "WebDAV queue uses shared operation label")
        assertionCount += 1

        return CoreVectorValidationSummary(assertionCount: assertionCount)
    }

    private static func load<Value: Decodable>(_ filename: String, from directory: URL) throws -> Value {
        let file = directory.appendingPathComponent(filename)
        return try JSONDecoder().decode(Value.self, from: Data(contentsOf: file))
    }

    private static func required<Value>(_ value: Value?, _ message: String) throws -> Value {
        guard let value else { throw CoreVectorValidationError(message) }
        return value
    }

    private static func expect(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
        guard try condition() else { throw CoreVectorValidationError(message) }
    }

    private static func base32Encode(_ value: String) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var result = ""
        var buffer = 0
        var bitCount = 0

        for byte in value.utf8 {
            buffer = (buffer << 8) | Int(byte)
            bitCount += 8
            while bitCount >= 5 {
                bitCount -= 5
                result.append(alphabet[(buffer >> bitCount) & 31])
                buffer &= (1 << bitCount) - 1
            }
        }
        if bitCount > 0 {
            result.append(alphabet[(buffer << (5 - bitCount)) & 31])
        }
        return result
    }

    private static func webDAVSnapshot(
        issuer: String,
        accountName: String,
        updatedSecond: Int
    ) throws -> String {
        let value: [String: Any] = [
            "schema_version": 1,
            "device_id": "",
            "accounts": [[
                "id": "otp-1", "issuer": issuer, "account_name": accountName,
                "secret_base32": "JBSWY3DPEHPK3PXP", "token_type": "TOTP",
                "algorithm": "SHA1", "digits": 6, "period_seconds": 30, "counter": 0,
                "favorite": false, "sort_index": 0,
                "created_at": "1970-01-01T00:00:00Z",
                "updated_at": String(format: "1970-01-01T00:00:%02dZ", updatedSecond)
            ]],
            "deleted_otp_tombstones": [],
            "vault": [
                "groups": [], "urls": [], "logins": [],
                "deleted_vault_tombstones": []
            ]
        ]
        return String(
            data: try JSONSerialization.data(withJSONObject: value),
            encoding: .utf8
        ) ?? "{}"
    }

    private static func webDAVTombstoneSnapshot() throws -> String {
        let value: [String: Any] = [
            "schema_version": 1,
            "device_id": "",
            "accounts": [],
            "deleted_otp_tombstones": [[
                "account_id": "remote-id",
                "secret_hash": "9b5f5e290d20abec27e456dc5142c11ed40e1d90fe7e27f3ebd1cebc5e7056a7",
                "deleted_at": "1970-01-01T00:00:30Z"
            ]],
            "vault": [
                "groups": [], "urls": [], "logins": [],
                "deleted_vault_tombstones": []
            ]
        ]
        return String(
            data: try JSONSerialization.data(withJSONObject: value),
            encoding: .utf8
        ) ?? "{}"
    }
}

private struct CoreVectorValidationError: Error, CustomStringConvertible {
    let description: String

    init(_ description: String) {
        self.description = description
    }
}

private struct TotpVectors: Decodable {
    let periodSeconds: Int
    let digits: Int
    let cases: [TotpCase]
    let secrets: [String: String]

    enum CodingKeys: String, CodingKey {
        case periodSeconds = "period_seconds"
        case digits
        case cases
        case secrets
    }
}

private struct TotpCase: Decodable {
    let time: UInt64
    let expected: [String: String]
}

private struct HotpVectors: Decodable {
    let algorithm: String
    let digits: Int
    let secretAscii: String
    let cases: [HotpCase]

    enum CodingKeys: String, CodingKey {
        case algorithm
        case digits
        case secretAscii = "secret_ascii"
        case cases
    }
}

private struct HotpCase: Decodable {
    let counter: Int
    let code: String
}

private struct SteamVectors: Decodable {
    let periodSeconds: Int
    let digits: Int
    let cases: [SteamCase]

    enum CodingKeys: String, CodingKey {
        case periodSeconds = "period_seconds"
        case digits
        case cases
    }
}

private struct SteamCase: Decodable {
    let secretBase32: String
    let unixTime: UInt64
    let code: String

    enum CodingKeys: String, CodingKey {
        case secretBase32 = "secret_base32"
        case unixTime = "unix_time"
        case code
    }
}

private struct OtpAuthVectors: Decodable {
    let cases: [OtpAuthCase]
}

private struct OtpAuthCase: Decodable {
    let name: String
    let uri: String
    let valid: Bool
    let account: ExpectedOtpAuthAccount?
    let error: String?
}

private struct ExpectedOtpAuthAccount: Decodable {
    let issuer: String
    let accountName: String
    let tokenType: String
    let algorithm: String
    let digits: Int
    let periodSeconds: Int?
    let counter: Int?

    enum CodingKeys: String, CodingKey {
        case issuer
        case accountName = "account_name"
        case tokenType = "token_type"
        case algorithm
        case digits
        case periodSeconds = "period_seconds"
        case counter
    }
}

private struct GoogleMigrationVectors: Decodable {
    let cases: [GoogleMigrationCase]
}

private struct GoogleMigrationCase: Decodable {
    let name: String
    let uri: String
    let valid: Bool
    let accounts: [ExpectedGoogleMigrationAccount]
}

private struct ExpectedGoogleMigrationAccount: Decodable {
    let issuer: String
    let accountName: String
    let tokenType: String
    let counter: UInt64

    enum CodingKeys: String, CodingKey {
        case issuer
        case accountName = "account_name"
        case tokenType = "token_type"
        case counter
    }
}

private struct BackupVectors: Decodable {
    let cases: [BackupCase]
    let fullSyncPlaintextCases: [FullSnapshotCase]
    enum CodingKeys: String, CodingKey {
        case cases
        case fullSyncPlaintextCases = "full_sync_plaintext_cases"
    }
}

private struct BackupCase: Decodable {
    let name: String
    let password: String
    let plaintextPayload: VectorJSONValue
    enum CodingKeys: String, CodingKey { case name, password; case plaintextPayload = "plaintext_payload" }
}

private struct FullSnapshotCase: Decodable {
    let name: String
    let input: VectorJSONValue
    let expected: FullSnapshotExpected
}

private struct FullSnapshotExpected: Decodable {
    let accountCount: Int
    enum CodingKeys: String, CodingKey { case accountCount = "account_count" }
}

private struct PlaintextImportVectors: Decodable {
    let plaintextJSONCases: [PlaintextImportCase]
    let legacyOtpAuthTextCases: [PlaintextImportCase]
    let twoFasJSONCases: [PlaintextImportCase]
    enum CodingKeys: String, CodingKey {
        case plaintextJSONCases = "plaintext_json_cases"
        case legacyOtpAuthTextCases = "legacy_otpauth_text_cases"
        case twoFasJSONCases = "twofas_json_cases"
    }
}

private struct PlaintextImportCase: Decodable {
    let name: String
    let input: VectorJSONValue
    let expectedAccountCount: Int
    enum CodingKeys: String, CodingKey { case name, input; case expectedAccountCount = "expected_account_count" }
}

private enum VectorJSONValue: Codable, Equatable {
    case object([String: VectorJSONValue]), array([VectorJSONValue]), string(String)
    case number(Double), bool(Bool), null

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() { self = .null }
        else if let value = try? container.decode(Bool.self) { self = .bool(value) }
        else if let value = try? container.decode(Double.self) { self = .number(value) }
        else if let value = try? container.decode(String.self) { self = .string(value) }
        else if let value = try? container.decode([VectorJSONValue].self) { self = .array(value) }
        else { self = .object(try container.decode([String: VectorJSONValue].self)) }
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

    func jsonText() throws -> String {
        guard let text = String(data: try JSONEncoder().encode(self), encoding: .utf8) else {
            throw CoreVectorValidationError("invalid vector JSON")
        }
        return text
    }

    func importText() throws -> String {
        if case let .string(value) = self { return value }
        return try jsonText()
    }
}
