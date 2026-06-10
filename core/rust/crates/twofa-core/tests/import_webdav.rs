use serde_json::Value;
use twofa_core::{
    append_webdav_path, create_webdav_manifest, decode_webdav_plaintext_backup,
    generate_account_code, is_sync_outbox_expired, normalize_webdav_root_url, plan_otp_import,
    seconds_remaining, sync_operation_label, tombstone_cutoff_epoch_seconds,
    trash_cutoff_epoch_seconds, OtpAccount, OtpAccountInput, OtpAccountMetadata, OtpAlgorithm,
    OtpImportPlan, OtpType, OUTBOX_RETRY_SECONDS, TOMBSTONE_RETENTION_SECONDS,
    TRASH_RETENTION_SECONDS,
};

#[test]
fn otp_import_reports_duplicate_secret_unless_overwrite_is_allowed() {
    let existing = vec![totp_account(
        "existing",
        "Example",
        "alice@example.com",
        b"same",
        6,
        10,
    )];
    let imported = vec![totp_account(
        "imported",
        "Other",
        "bob@example.com",
        b"same",
        6,
        20,
    )];

    let plan = plan_otp_import(&existing, &imported, false, false, 100);

    assert!(matches!(
        plan,
        OtpImportPlan::DuplicateSecret {
            duplicate_count: 1,
            ..
        }
    ));
}

#[test]
fn account_code_and_remaining_match_android_account_methods() {
    let totp = totp_account(
        "totp",
        "Example",
        "alice@example.com",
        b"12345678901234567890",
        0,
        1,
    );
    assert_eq!(generate_account_code(&totp, 59).unwrap(), "287082");
    assert_eq!(seconds_remaining(&totp, 59), 1);

    let hotp = hotp_account("hotp", 1, 1);
    assert_eq!(generate_account_code(&hotp, 59).unwrap(), "287082");
    assert_eq!(seconds_remaining(&hotp, 59), 1);
}

#[test]
fn otp_import_overwrite_preserves_existing_display_state_and_advances_hotp_only() {
    let mut existing = hotp_account("existing", 7, 10);
    existing.favorite = true;
    existing.sort_index = 9;
    existing.created_at_epoch_seconds = 3;
    let imported = vec![hotp_account("imported", 42, 20)];

    let plan = plan_otp_import(&[existing], &imported, true, false, 100);

    let OtpImportPlan::Ready {
        accounts_to_upsert,
        imported_count,
    } = plan
    else {
        panic!("expected ready import plan");
    };
    assert_eq!(imported_count, 1);
    let replacement = &accounts_to_upsert[0];
    assert_eq!(replacement.id, "existing");
    assert_eq!(replacement.counter, 42);
    assert!(replacement.favorite);
    assert_eq!(replacement.sort_index, 9);
    assert_eq!(replacement.created_at_epoch_seconds, 3);
    assert_eq!(replacement.updated_at_epoch_seconds, 100);
}

#[test]
fn otp_import_skips_duplicate_secrets_inside_same_import_batch() {
    let imported = vec![
        totp_account("one", "Example", "alice@example.com", b"same", 6, 20),
        totp_account("two", "Example", "alice@example.com", b"same", 6, 30),
    ];

    let plan = plan_otp_import(&[], &imported, false, false, 100);

    let OtpImportPlan::Ready {
        accounts_to_upsert,
        imported_count,
    } = plan
    else {
        panic!("expected ready import plan");
    };
    assert_eq!(imported_count, 1);
    assert_eq!(accounts_to_upsert[0].id, "one");
}

#[test]
fn normalize_webdav_root_url_matches_android_rules() {
    assert_eq!(
        normalize_webdav_root_url("http://10.0.0.2:9098/home/?token=ignored#frag").unwrap(),
        "http://10.0.0.2:9098/home/2fa/"
    );
    assert_eq!(
        normalize_webdav_root_url("https://example.com/home/2fa?x=1").unwrap(),
        "https://example.com/home/2fa/"
    );
    assert_eq!(
        normalize_webdav_root_url("https://user:pass@example.com").unwrap(),
        "https://user:pass@example.com/2fa/"
    );
    assert_eq!(
        append_webdav_path("https://example.com/home/2fa/", "/backup.enc.json"),
        "https://example.com/home/2fa/backup.enc.json"
    );
    assert!(normalize_webdav_root_url("ftp://example.com/home").is_err());
}

#[test]
fn create_webdav_manifest_matches_android_shape() {
    let manifest = create_webdav_manifest("device-1", "0.1.0", 2, 3, 1_775_000_000).unwrap();
    let json: Value = serde_json::from_str(&manifest).unwrap();

    assert_eq!(json["schemaVersion"], 1);
    assert_eq!(json["app"], "2FA App");
    assert_eq!(json["deviceId"], "device-1");
    assert_eq!(json["appVersion"], "0.1.0");
    assert_eq!(json["backupFile"], "backup.enc.json");
    assert_eq!(json["accountCount"], 2);
    assert_eq!(json["vaultLoginCount"], 3);
    assert!(json["updatedAt"].as_str().unwrap().ends_with('Z'));
}

#[test]
fn operation_labels_and_retention_windows_match_android() {
    assert_eq!(sync_operation_label("OTP_UPSERT"), "保存 2FA 账号");
    assert_eq!(sync_operation_label("OTP_IMPORT"), "导入 2FA 账号");
    assert_eq!(sync_operation_label("OTP_REORDER"), "调整 2FA 顺序");
    assert_eq!(
        sync_operation_label("VAULT_GROUP_DELETE_WITH_LOGINS"),
        "删除密码库分组和组内账号"
    );
    assert_eq!(sync_operation_label("BACKUP_IMPORT"), "导入本地备份");
    assert_eq!(sync_operation_label("UNKNOWN"), "UNKNOWN");

    let now = 10_000_000;
    assert!(is_sync_outbox_expired(now - OUTBOX_RETRY_SECONDS - 1, now));
    assert!(!is_sync_outbox_expired(now - OUTBOX_RETRY_SECONDS, now));
    assert_eq!(
        trash_cutoff_epoch_seconds(now),
        now - TRASH_RETENTION_SECONDS
    );
    assert_eq!(
        tombstone_cutoff_epoch_seconds(now),
        now - TOMBSTONE_RETENTION_SECONDS
    );
}

#[test]
fn webdav_plaintext_backup_defaults_missing_url_label_to_url() {
    let backup = r#"{
        "format": "com.liaofl.2fa.webdav-sync.plaintext",
        "version": 1,
        "created_at": "2026-05-25T00:00:00Z",
        "payload": {
            "schema_version": 1,
            "device_id": "",
            "accounts": [],
            "vault": {
                "groups": [],
                "urls": [{
                    "id": "url-1",
                    "group_id": "group-1",
                    "url": "https://example.com",
                    "sort_index": 0
                }],
                "logins": []
            },
            "exported_by": {
                "platform": "android",
                "app_version": "0.1.0"
            }
        }
    }"#;

    let snapshot = decode_webdav_plaintext_backup(backup).unwrap();

    assert_eq!(snapshot.vault.urls[0].label, "https://example.com");
}

fn totp_account(
    id: &str,
    issuer: &str,
    account_name: &str,
    secret: &[u8],
    sort_index: i32,
    updated_at: u64,
) -> OtpAccount {
    OtpAccount::new_with_metadata(
        OtpAccountInput {
            issuer: issuer.to_string(),
            account_name: account_name.to_string(),
            secret: secret.to_vec(),
            token_type: OtpType::Totp,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period_seconds: 30,
            counter: 0,
        },
        OtpAccountMetadata {
            id: id.to_string(),
            sort_index,
            created_at_epoch_seconds: 1,
            updated_at_epoch_seconds: updated_at,
            ..OtpAccountMetadata::default()
        },
    )
    .unwrap()
}

fn hotp_account(id: &str, counter: u64, updated_at: u64) -> OtpAccount {
    OtpAccount::new_with_metadata(
        OtpAccountInput {
            issuer: "HOTP".to_string(),
            account_name: "counter@example.com".to_string(),
            secret: b"12345678901234567890".to_vec(),
            token_type: OtpType::Hotp,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period_seconds: 30,
            counter,
        },
        OtpAccountMetadata {
            id: id.to_string(),
            created_at_epoch_seconds: 1,
            updated_at_epoch_seconds: updated_at,
            ..OtpAccountMetadata::default()
        },
    )
    .unwrap()
}
