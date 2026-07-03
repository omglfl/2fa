use serde_json::{json, Value};
use twofa_core::{
    twofa_append_webdav_path, twofa_build_webdav_conflicts, twofa_create_webdav_manifest,
    twofa_decode_encrypted_backup, twofa_decode_plaintext_import, twofa_encode_encrypted_backup,
    twofa_format_otpauth_uri, twofa_generate_otp, twofa_merge_webdav_snapshot,
    twofa_normalize_webdav_root_url, twofa_parse_google_migration, twofa_parse_otpauth_uri,
    twofa_plan_otp_import, twofa_seconds_remaining, twofa_sync_operation_label_json,
    twofa_webdav_cutoffs, twofa_webdav_policy,
};

#[test]
fn facade_generates_otp_and_seconds_remaining_from_account_json() {
    let account = json!({
        "id": "otp-1",
        "issuer": "Example",
        "account_name": "alice@example.com",
        "secret_base32": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "token_type": "TOTP",
        "algorithm": "SHA1",
        "digits": 6,
        "period_seconds": 30,
        "counter": 0,
        "favorite": false,
        "sort_index": 0,
        "created_at": "1970-01-01T00:00:00Z",
        "updated_at": "1970-01-01T00:00:00Z"
    });

    let otp = parse_result(twofa_generate_otp(&account.to_string(), 59));
    assert_eq!(otp["value"]["code"], "287082");

    let remaining = parse_result(twofa_seconds_remaining(&account.to_string(), 59));
    assert_eq!(remaining["value"]["seconds_remaining"], 1);
}

#[test]
fn facade_parses_and_formats_otpauth_uri() {
    let uri = "otpauth://hotp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&counter=42";
    let parsed = parse_result(twofa_parse_otpauth_uri(uri));
    assert_eq!(parsed["value"]["issuer"], "Example");
    assert_eq!(parsed["value"]["account_name"], "alice@example.com");
    assert_eq!(parsed["value"]["token_type"], "HOTP");
    assert_eq!(parsed["value"]["counter"], 42);

    let formatted = parse_result(twofa_format_otpauth_uri(&parsed["value"].to_string()));
    assert_eq!(
        formatted["value"]["uri"],
        "otpauth://hotp/Example%3Aalice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&counter=42"
    );

    let reparsed = parse_result(twofa_parse_otpauth_uri(
        formatted["value"]["uri"].as_str().unwrap(),
    ));
    assert_eq!(reparsed["value"]["issuer"], parsed["value"]["issuer"]);
    assert_eq!(
        reparsed["value"]["account_name"],
        parsed["value"]["account_name"]
    );
}

#[test]
fn facade_decodes_plaintext_import_and_google_migration() {
    let text = "# comment\notpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example\n";
    let imported = parse_result(twofa_decode_plaintext_import(text));
    assert_eq!(imported["value"]["format"], "OTPAUTH_TEXT");
    assert_eq!(imported["value"]["accounts"].as_array().unwrap().len(), 1);

    let migration = parse_result(twofa_parse_google_migration(
        "otpauth-migration://offline?data=CjYKCkhlbGxvId6tvu8SGUV4YW1wbGU6YWxpY2VAZXhhbXBsZS5jb20aB0V4YW1wbGUgASgBMAIKNgoKSGVsbG8h3q2%2B7xIXRXhhbXBsZTpib2JAZXhhbXBsZS5jb20aB0V4YW1wbGUgASgBMAE4Bw",
    ));
    assert_eq!(migration["value"]["accounts"].as_array().unwrap().len(), 2);
}

#[test]
fn facade_encodes_and_decodes_encrypted_backup_payload() {
    let payload = json!({
        "accounts": [],
        "exported_by": {
            "platform": "test",
            "app_version": "0.0.0"
        }
    });
    let encoded = parse_result(twofa_encode_encrypted_backup(
        &payload.to_string(),
        "correct horse battery staple",
    ));
    let document = encoded["value"]["document"].to_string();
    let decoded = parse_result(twofa_decode_encrypted_backup(
        &document,
        "correct horse battery staple",
    ));

    assert_eq!(decoded["value"]["payload"], payload);
}

#[test]
fn facade_builds_and_applies_webdav_conflict_decisions() {
    let local = snapshot("Local", "local@example.com", 20);
    let remote = snapshot("Remote", "remote@example.com", 30);

    let conflicts = parse_result(twofa_build_webdav_conflicts(
        &local.to_string(),
        &remote.to_string(),
        r#"{"last_synced_at_epoch_seconds":10}"#,
    ));
    assert_eq!(conflicts["value"]["conflicts"].as_array().unwrap().len(), 1);
    assert_eq!(conflicts["value"]["conflicts"][0]["key"], "OTP:otp-1");
    assert_eq!(
        conflicts["value"]["conflicts"][0]["default_choice"],
        "REMOTE"
    );

    let merged = parse_result(twofa_merge_webdav_snapshot(
        &local.to_string(),
        &remote.to_string(),
        r#"{
            "last_synced_at_epoch_seconds": 10,
            "decisions": [{"key": "OTP:otp-1", "choice": "LOCAL"}]
        }"#,
    ));
    assert_eq!(
        merged["value"]["snapshot"]["accounts"][0]["issuer"],
        "Local"
    );
}

#[test]
fn facade_exposes_webdav_utilities() {
    let normalized = parse_result(twofa_normalize_webdav_root_url(
        "http://10.0.0.2:9098/home/?token=ignored#frag",
    ));
    assert_eq!(normalized["value"]["url"], "http://10.0.0.2:9098/home/2fa/");

    let path = parse_result(twofa_append_webdav_path(
        "http://10.0.0.2:9098/home/2fa/",
        "/backup.enc.json",
    ));
    assert_eq!(
        path["value"]["url"],
        "http://10.0.0.2:9098/home/2fa/backup.enc.json"
    );

    let manifest = parse_result(twofa_create_webdav_manifest(
        "device-1",
        "0.1.0",
        2,
        3,
        1_775_000_000,
    ));
    let manifest_json: Value =
        serde_json::from_str(manifest["value"]["manifest"].as_str().unwrap()).unwrap();
    assert_eq!(manifest_json["backupFile"], "backup.enc.json");

    let policy = parse_result(twofa_webdav_policy());
    assert_eq!(policy["value"]["outbox_retry_seconds"], 7 * 24 * 60 * 60);

    let cutoffs = parse_result(twofa_webdav_cutoffs(10_000_000));
    assert_eq!(
        cutoffs["value"]["trash_cutoff_epoch_seconds"],
        10_000_000 - 30 * 24 * 60 * 60
    );
    assert_eq!(
        cutoffs["value"]["tombstone_cutoff_epoch_seconds"],
        10_000_000 - 90 * 24 * 60 * 60
    );

    let label = parse_result(twofa_sync_operation_label_json("OTP_REORDER"));
    assert_eq!(label["value"]["label"], "调整 2FA 顺序");
}

#[test]
fn facade_plans_otp_import() {
    let existing = json!({
        "accounts": [{
            "id": "existing",
            "issuer": "Example",
            "account_name": "alice@example.com",
            "secret_base32": "JBSWY3DPEHPK3PXP",
            "token_type": "HOTP",
            "algorithm": "SHA1",
            "digits": 6,
            "period_seconds": 30,
            "counter": 7,
            "favorite": true,
            "sort_index": 9,
            "created_at": "1970-01-01T00:00:03Z",
            "updated_at": "1970-01-01T00:00:10Z"
        }]
    });
    let imported = json!({
        "accounts": [{
            "id": "imported",
            "issuer": "Other",
            "account_name": "bob@example.com",
            "secret_base32": "JBSWY3DPEHPK3PXP",
            "token_type": "HOTP",
            "algorithm": "SHA1",
            "digits": 6,
            "period_seconds": 30,
            "counter": 42,
            "favorite": false,
            "sort_index": 0,
            "created_at": "1970-01-01T00:00:01Z",
            "updated_at": "1970-01-01T00:00:20Z"
        }]
    });

    let duplicate = parse_result(twofa_plan_otp_import(
        &existing.to_string(),
        &imported.to_string(),
        false,
        false,
        100,
    ));
    assert_eq!(duplicate["value"]["status"], "DUPLICATE_SECRET");
    assert_eq!(duplicate["value"]["duplicate_count"], 1);

    let ready = parse_result(twofa_plan_otp_import(
        &existing.to_string(),
        &imported.to_string(),
        true,
        false,
        100,
    ));
    assert_eq!(ready["value"]["status"], "READY");
    assert_eq!(ready["value"]["imported_count"], 1);
    assert_eq!(ready["value"]["accounts_to_upsert"][0]["id"], "existing");
    assert_eq!(ready["value"]["accounts_to_upsert"][0]["counter"], 42);
    assert_eq!(ready["value"]["accounts_to_upsert"][0]["favorite"], true);
}

#[test]
fn facade_returns_stable_error_shape_without_detail() {
    let result = parse_result(twofa_parse_otpauth_uri(
        "otpauth://totp/Example:alice@example.com?issuer=Example",
    ));
    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], "missing_secret");
    assert_eq!(result["error"]["message_key"], "missing_secret");
    assert!(result["error"].get("detail").is_none());
}

fn snapshot(issuer: &str, account_name: &str, updated_at: u64) -> Value {
    json!({
        "schema_version": 1,
        "device_id": "",
        "accounts": [{
            "id": "otp-1",
            "issuer": issuer,
            "account_name": account_name,
            "secret_base32": "JBSWY3DPEHPK3PXP",
            "token_type": "TOTP",
            "algorithm": "SHA1",
            "digits": 6,
            "period_seconds": 30,
            "counter": 0,
            "favorite": false,
            "sort_index": 0,
            "created_at": "1970-01-01T00:00:00Z",
            "updated_at": format!("1970-01-01T00:00:{updated_at:02}Z")
        }],
        "vault": {
            "groups": [],
            "urls": [],
            "logins": [],
            "deleted_vault_tombstones": []
        }
    })
}

fn parse_result(text: String) -> Value {
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("invalid result {text}: {error}"))
}
