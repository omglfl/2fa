use serde::Deserialize;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use twofa_core::encrypt_backup_payload_value;
use twofa_core::{
    decode_base32, decode_otpauth_text, decode_plaintext_backup_accounts, decode_twofas_json,
    decode_webdav_plaintext_backup, decrypt_backup_payload_value, detect_backup_import_format,
    encode_base32, generate_hotp, generate_steam_otp, generate_totp,
    google_migration::google_migration_account_secret_base32,
    parse_google_authenticator_migration_uri, parse_otpauth_uri, BackupImportFormat, CoreError,
    OtpAlgorithm, OtpType,
};

#[test]
fn base32_rfc4648_examples() {
    assert_eq!(encode_base32(b"Hello!").unwrap(), "JBSWY3DPEE======");
    assert_eq!(decode_base32("JBSWY3DPEE======").unwrap(), b"Hello!");
    assert_eq!(decode_base32("jbsw y3dp-ee").unwrap(), b"Hello!");
}

#[test]
fn rfc4226_hotp_vectors() {
    let vector: HotpVector = read_vector("rfc4226.json");
    let secret = vector.secret_ascii.into_bytes();
    assert_eq!(vector.algorithm, "SHA1");
    for case in vector.cases {
        let code = generate_hotp(&secret, case.counter, vector.digits, OtpAlgorithm::Sha1).unwrap();
        assert_eq!(code, case.code);
    }
}

#[test]
fn rfc6238_totp_vectors() {
    let vector: TotpVector = read_vector("rfc6238.json");
    let sha1_secret = vector.secrets.sha1_ascii.into_bytes();
    let sha256_secret = vector.secrets.sha256_ascii.into_bytes();
    let sha512_secret = vector.secrets.sha512_ascii.into_bytes();

    for case in vector.cases {
        assert_eq!(
            generate_totp(
                &sha1_secret,
                case.time,
                vector.period_seconds,
                vector.digits,
                OtpAlgorithm::Sha1
            )
            .unwrap(),
            case.expected.sha1
        );
        assert_eq!(
            generate_totp(
                &sha256_secret,
                case.time,
                vector.period_seconds,
                vector.digits,
                OtpAlgorithm::Sha256
            )
            .unwrap(),
            case.expected.sha256
        );
        assert_eq!(
            generate_totp(
                &sha512_secret,
                case.time,
                vector.period_seconds,
                vector.digits,
                OtpAlgorithm::Sha512
            )
            .unwrap(),
            case.expected.sha512
        );
    }
}

#[test]
fn steam_otp_vectors() {
    let vector: SteamVector = read_vector("steam-otp-cases.json");
    for case in vector.cases {
        let secret = decode_base32(&case.secret_base32).unwrap();
        assert_eq!(
            generate_steam_otp(&secret, case.unix_time).unwrap(),
            case.code
        );
    }
}

#[test]
fn otpauth_uri_vectors() {
    let vector: OtpAuthUriVector = read_vector("otpauth-uri-cases.json");
    for case in vector.cases {
        let result = parse_otpauth_uri(&case.uri);
        if case.valid {
            let account =
                result.unwrap_or_else(|error| panic!("{} failed: {}", case.name, error.code()));
            let expected = case.account.unwrap();
            assert_eq!(account.issuer, expected.issuer);
            assert_eq!(account.account_name, expected.account_name);
            assert_eq!(account.token_type, parse_type(&expected.token_type));
            assert_eq!(account.algorithm, parse_algorithm(&expected.algorithm));
            assert_eq!(account.digits, expected.digits);
            if let Some(period_seconds) = expected.period_seconds {
                assert_eq!(account.period_seconds, period_seconds);
            }
            if let Some(counter) = expected.counter {
                assert_eq!(account.counter, counter);
            }
        } else {
            let error = result.expect_err(&format!("{} should be invalid", case.name));
            assert_eq!(error.code(), case.error.unwrap());
        }
    }
}

#[test]
fn google_authenticator_migration_vectors() {
    let vector: GoogleMigrationVector = read_vector("google-authenticator-migration-cases.json");
    for case in vector.cases {
        let result = parse_google_authenticator_migration_uri(&case.uri);
        if case.valid {
            let accounts = result.unwrap();
            let expected_accounts = case.accounts.unwrap();
            assert_eq!(accounts.len(), expected_accounts.len());
            for (account, expected) in accounts.iter().zip(expected_accounts) {
                assert_eq!(account.issuer, expected.issuer);
                assert_eq!(account.account_name, expected.account_name);
                assert_eq!(
                    google_migration_account_secret_base32(account).unwrap(),
                    expected.secret_base32.unwrap()
                );
                assert_eq!(account.token_type, parse_type(&expected.token_type));
                assert_eq!(account.algorithm, parse_algorithm(&expected.algorithm));
                assert_eq!(account.digits, expected.digits);
                assert_eq!(account.period_seconds, expected.period_seconds.unwrap());
                assert_eq!(account.counter, expected.counter.unwrap());
            }
        } else {
            assert!(matches!(result, Err(CoreError::InvalidGoogleMigrationUri)));
        }
    }
}

#[test]
fn encrypted_backup_format_vectors_round_trip_payloads() {
    let vector: BackupFormatVector = read_vector("backup-format-cases.json");
    for case in vector.cases {
        let encrypted = encrypt_backup_payload_value(
            &case.plaintext_payload,
            &case.password,
            "com.liaofl.2fa.backup",
            0,
        )
        .unwrap_or_else(|error| panic!("{} encrypt failed: {}", case.name, error.code()));
        let decrypted =
            decrypt_backup_payload_value(&encrypted, &case.password, "com.liaofl.2fa.backup")
                .unwrap_or_else(|error| panic!("{} decrypt failed: {}", case.name, error.code()));
        assert_eq!(decrypted, case.plaintext_payload, "{}", case.name);
    }

    for case in vector.full_sync_plaintext_cases {
        let json = serde_json::to_string(&case.input).unwrap();
        assert_eq!(
            detect_backup_import_format(&json).unwrap(),
            BackupImportFormat::FullPlaintextJson
        );
        let snapshot = decode_webdav_plaintext_backup(&json)
            .unwrap_or_else(|error| panic!("{} failed: {}", case.name, error.code()));
        assert_eq!(snapshot.accounts.len(), case.expected.account_count);
        assert_eq!(snapshot.vault.groups.len(), case.expected.vault_group_count);
        assert_eq!(snapshot.vault.urls.len(), case.expected.vault_url_count);
        assert_eq!(snapshot.vault.logins.len(), case.expected.vault_login_count);
        assert_eq!(
            snapshot.deleted_otp_tombstones.len(),
            case.expected.deleted_otp_tombstone_count
        );
        assert_eq!(
            snapshot.vault.deleted_tombstones.len(),
            case.expected.deleted_vault_tombstone_count
        );
    }
}

#[test]
fn plaintext_backup_import_vectors() {
    let vector: PlaintextImportVector = read_vector("plaintext-otpauth-export-cases.json");

    for case in vector.plaintext_json_cases {
        let json = serde_json::to_string(&case.input).unwrap();
        assert_eq!(
            detect_backup_import_format(&json).unwrap(),
            BackupImportFormat::PlaintextJson
        );
        let accounts = decode_plaintext_backup_accounts(&json)
            .unwrap_or_else(|error| panic!("{} failed: {}", case.name, error.code()));
        assert_eq!(accounts.len(), case.expected_account_count);
    }

    for case in vector.legacy_otpauth_text_cases {
        assert_eq!(
            detect_backup_import_format(&case.input).unwrap(),
            BackupImportFormat::OtpAuthText
        );
        let accounts = decode_otpauth_text(&case.input)
            .unwrap_or_else(|error| panic!("{} failed: {}", case.name, error.code()));
        assert_eq!(accounts.len(), case.expected_account_count);
    }

    for case in vector.twofas_json_cases {
        let json = serde_json::to_string(&case.input).unwrap();
        assert_eq!(
            detect_backup_import_format(&json).unwrap(),
            BackupImportFormat::TwoFasJson
        );
        let accounts = decode_twofas_json(&json)
            .unwrap_or_else(|error| panic!("{} failed: {}", case.name, error.code()));
        assert_eq!(accounts.len(), case.expected_account_count);
        if let Some(expected) = case.expected {
            let account = accounts.first().unwrap();
            if let Some(token_type) = expected.token_type {
                assert_eq!(account.token_type, parse_type(&token_type));
            }
            if let Some(counter) = expected.counter {
                assert_eq!(account.counter, counter);
            }
            if let Some(digits) = expected.digits {
                assert_eq!(account.digits, digits);
            }
        }
    }

    for case in vector.invalid_cases {
        let error = detect_backup_import_format(&case.input).unwrap_err();
        assert_eq!(error.code(), case.expected_error);
    }
}

fn read_vector<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = vector_path(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!("failed to read {}: {error}", path.display());
    });
    serde_json::from_str(&text).unwrap_or_else(|error| {
        panic!("failed to parse {}: {error}", path.display());
    })
}

fn vector_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../test-vectors")
        .join(name)
}

fn parse_type(value: &str) -> OtpType {
    match value {
        "TOTP" => OtpType::Totp,
        "HOTP" => OtpType::Hotp,
        "STEAM" => OtpType::Steam,
        other => panic!("unknown type {other}"),
    }
}

fn parse_algorithm(value: &str) -> OtpAlgorithm {
    match value {
        "SHA1" => OtpAlgorithm::Sha1,
        "SHA256" => OtpAlgorithm::Sha256,
        "SHA512" => OtpAlgorithm::Sha512,
        other => panic!("unknown algorithm {other}"),
    }
}

#[derive(Deserialize)]
struct HotpVector {
    algorithm: String,
    digits: u32,
    secret_ascii: String,
    cases: Vec<HotpCase>,
}

#[derive(Deserialize)]
struct HotpCase {
    counter: u64,
    code: String,
}

#[derive(Deserialize)]
struct TotpVector {
    period_seconds: u64,
    digits: u32,
    secrets: TotpSecrets,
    cases: Vec<TotpCase>,
}

#[derive(Deserialize)]
struct TotpSecrets {
    #[serde(rename = "SHA1_ASCII")]
    sha1_ascii: String,
    #[serde(rename = "SHA256_ASCII")]
    sha256_ascii: String,
    #[serde(rename = "SHA512_ASCII")]
    sha512_ascii: String,
}

#[derive(Deserialize)]
struct TotpCase {
    time: u64,
    expected: TotpExpected,
}

#[derive(Deserialize)]
struct TotpExpected {
    #[serde(rename = "SHA1")]
    sha1: String,
    #[serde(rename = "SHA256")]
    sha256: String,
    #[serde(rename = "SHA512")]
    sha512: String,
}

#[derive(Deserialize)]
struct SteamVector {
    cases: Vec<SteamCase>,
}

#[derive(Deserialize)]
struct SteamCase {
    secret_base32: String,
    unix_time: u64,
    code: String,
}

#[derive(Deserialize)]
struct OtpAuthUriVector {
    cases: Vec<OtpAuthUriCase>,
}

#[derive(Deserialize)]
struct OtpAuthUriCase {
    name: String,
    uri: String,
    valid: bool,
    account: Option<ExpectedOtpAccount>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct ExpectedOtpAccount {
    issuer: String,
    account_name: String,
    token_type: String,
    algorithm: String,
    digits: u32,
    period_seconds: Option<u64>,
    counter: Option<u64>,
    secret_base32: Option<String>,
}

#[derive(Deserialize)]
struct GoogleMigrationVector {
    cases: Vec<GoogleMigrationCase>,
}

#[derive(Deserialize)]
struct GoogleMigrationCase {
    uri: String,
    valid: bool,
    accounts: Option<Vec<ExpectedOtpAccount>>,
}

#[derive(Deserialize)]
struct BackupFormatVector {
    cases: Vec<BackupFormatCase>,
    full_sync_plaintext_cases: Vec<FullSyncPlaintextCase>,
}

#[derive(Deserialize)]
struct BackupFormatCase {
    name: String,
    password: String,
    plaintext_payload: Value,
}

#[derive(Deserialize)]
struct FullSyncPlaintextCase {
    name: String,
    input: Value,
    expected: FullSyncExpected,
}

#[derive(Deserialize)]
struct FullSyncExpected {
    account_count: usize,
    vault_group_count: usize,
    vault_url_count: usize,
    vault_login_count: usize,
    deleted_otp_tombstone_count: usize,
    deleted_vault_tombstone_count: usize,
}

#[derive(Deserialize)]
struct PlaintextImportVector {
    plaintext_json_cases: Vec<PlaintextJsonCase>,
    legacy_otpauth_text_cases: Vec<PlaintextTextCase>,
    twofas_json_cases: Vec<TwoFasJsonCase>,
    invalid_cases: Vec<InvalidPlaintextCase>,
}

#[derive(Deserialize)]
struct PlaintextJsonCase {
    name: String,
    input: Value,
    expected_account_count: usize,
}

#[derive(Deserialize)]
struct PlaintextTextCase {
    name: String,
    input: String,
    expected_account_count: usize,
}

#[derive(Deserialize)]
struct TwoFasJsonCase {
    name: String,
    input: Value,
    expected_account_count: usize,
    expected: Option<TwoFasExpected>,
}

#[derive(Deserialize)]
struct TwoFasExpected {
    token_type: Option<String>,
    counter: Option<u64>,
    digits: Option<u32>,
}

#[derive(Deserialize)]
struct InvalidPlaintextCase {
    input: String,
    expected_error: String,
}
