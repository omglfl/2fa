use crate::account::{generate_account_code, seconds_remaining};
use crate::backup::{
    decode_otpauth_text, decode_plaintext_backup_accounts, decode_twofas_json,
    decode_webdav_plaintext_backup, decrypt_backup_payload_value, detect_backup_import_format,
    encrypt_backup_payload_value, export_plaintext_backup_accounts, export_webdav_plaintext_backup,
    BackupImportFormat,
};
use crate::error::{CoreError, CoreResult};
use crate::google_migration::parse_google_authenticator_migration_uri;
use crate::import::{plan_otp_import, OtpImportPlan};
use crate::model::{OtpAccount, WebDavSyncSnapshot};
use crate::otpauth_uri::{format_otpauth_uri, parse_otpauth_uri};
use crate::sync::{
    build_webdav_conflicts, merge_webdav_snapshots, WebDavConflictChoice, WebDavConflictItem,
    WebDavConflictSelection, WebDavConflictType,
};
use crate::webdav::{
    append_webdav_path, create_webdav_manifest, normalize_webdav_root_url, sync_operation_label,
    tombstone_cutoff_epoch_seconds, trash_cutoff_epoch_seconds, OUTBOX_RETRY_SECONDS,
    TOMBSTONE_RETENTION_SECONDS, TRASH_RETENTION_SECONDS,
};
use serde_json::{json, Map, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn twofa_generate_otp(account_json: &str, epoch_seconds: u64) -> String {
    facade_result(|| {
        let account = parse_account_json(account_json)?;
        Ok(json!({
            "code": generate_account_code(&account, epoch_seconds)?,
        }))
    })
}

pub fn twofa_seconds_remaining(account_json: &str, epoch_seconds: u64) -> String {
    facade_result(|| {
        let account = parse_account_json(account_json)?;
        Ok(json!({
            "seconds_remaining": seconds_remaining(&account, epoch_seconds),
        }))
    })
}

pub fn twofa_parse_otpauth_uri(uri: &str) -> String {
    facade_result(|| account_to_json(&parse_otpauth_uri(uri)?))
}

pub fn twofa_format_otpauth_uri(account_json: &str) -> String {
    facade_result(|| {
        let account = parse_account_json(account_json)?;
        Ok(json!({
            "uri": format_otpauth_uri(&account)?,
        }))
    })
}

pub fn twofa_parse_google_migration(uri: &str) -> String {
    facade_result(|| {
        let accounts = parse_google_authenticator_migration_uri(uri)?;
        accounts_to_json(&accounts)
    })
}

pub fn twofa_decode_plaintext_import(text: &str) -> String {
    facade_result(|| match detect_backup_import_format(text)? {
        BackupImportFormat::PlaintextJson => {
            let accounts = decode_plaintext_backup_accounts(text)?;
            Ok(json!({
                "format": "PLAINTEXT_JSON",
                "accounts": accounts_to_json_array(&accounts)?,
            }))
        }
        BackupImportFormat::OtpAuthText => {
            let accounts = decode_otpauth_text(text)?;
            Ok(json!({
                "format": "OTPAUTH_TEXT",
                "accounts": accounts_to_json_array(&accounts)?,
            }))
        }
        BackupImportFormat::TwoFasJson => {
            let accounts = decode_twofas_json(text)?;
            Ok(json!({
                "format": "TWOFAS_JSON",
                "accounts": accounts_to_json_array(&accounts)?,
            }))
        }
        BackupImportFormat::FullPlaintextJson => {
            let snapshot = decode_webdav_plaintext_backup(text)?;
            Ok(json!({
                "format": "FULL_PLAINTEXT_JSON",
                "snapshot": snapshot_to_json(&snapshot)?,
            }))
        }
        BackupImportFormat::EncryptedJson | BackupImportFormat::FullEncryptedJson => {
            Err(CoreError::UnsupportedPlaintextFormat)
        }
    })
}

pub fn twofa_decode_encrypted_backup(document_json: &str, password: &str) -> String {
    facade_result(|| {
        let root = parse_json(document_json)?;
        let format = root
            .as_object()
            .and_then(|object| object.get("format"))
            .and_then(Value::as_str)
            .ok_or(CoreError::UnsupportedBackupFormat)?;
        if !matches!(
            format,
            "com.liaofl.2fa.backup" | "com.liaofl.2fa.webdav-sync"
        ) {
            return Err(CoreError::UnsupportedBackupFormat);
        }
        let payload = decrypt_backup_payload_value(document_json, password, format)?;
        Ok(json!({ "payload": payload }))
    })
}

pub fn twofa_encode_encrypted_backup(payload_json: &str, password: &str) -> String {
    facade_result(|| {
        let payload = parse_json(payload_json)?;
        let format = if payload
            .as_object()
            .is_some_and(|object| object.contains_key("schema_version"))
        {
            "com.liaofl.2fa.webdav-sync"
        } else {
            "com.liaofl.2fa.backup"
        };
        let document =
            encrypt_backup_payload_value(&payload, password, format, current_epoch_seconds())?;
        Ok(json!({
            "document": serde_json::from_str::<Value>(&document)
                .map_err(|_| CoreError::InvalidBackupPayload)?,
        }))
    })
}

pub fn twofa_build_webdav_conflicts(
    local_snapshot_json: &str,
    remote_snapshot_json: &str,
    last_sync_json: &str,
) -> String {
    facade_result(|| {
        let local = parse_snapshot_json(local_snapshot_json)?;
        let remote = parse_snapshot_json(remote_snapshot_json)?;
        let last_synced_at = parse_last_sync_json(last_sync_json)?;
        let conflicts = build_webdav_conflicts(&local, &remote, last_synced_at);
        Ok(json!({
            "conflicts": conflicts_to_json(&conflicts),
        }))
    })
}

pub fn twofa_merge_webdav_snapshot(
    local_snapshot_json: &str,
    remote_snapshot_json: &str,
    decisions_json: &str,
) -> String {
    facade_result(|| {
        let local = parse_snapshot_json(local_snapshot_json)?;
        let remote = parse_snapshot_json(remote_snapshot_json)?;
        let decisions = parse_decisions_json(decisions_json)?;
        // 本地导入仅规划新增/覆盖，不执行同步删除和时间戳优先规则。
        let options = if decisions_json.trim().is_empty() {
            Value::Null
        } else {
            parse_json(decisions_json)?
        };
        if options.get("mode").and_then(Value::as_str) == Some("LOCAL_IMPORT") {
            return crate::local_import::plan(&local, &remote, &options);
        }
        let result = merge_webdav_snapshots(
            &local,
            &remote,
            decisions.last_synced_at_epoch_seconds,
            &decisions.selections,
        );
        Ok(json!({
            "snapshot": snapshot_to_json(&result.snapshot)?,
            "conflicts": conflicts_to_json(&result.conflicts),
        }))
    })
}

pub fn twofa_normalize_webdav_root_url(raw_url: &str) -> String {
    facade_result(|| {
        Ok(json!({
            "url": normalize_webdav_root_url(raw_url)?,
        }))
    })
}

pub fn twofa_append_webdav_path(root_url: &str, child: &str) -> String {
    facade_result(|| {
        Ok(json!({
            "url": append_webdav_path(root_url, child),
        }))
    })
}

pub fn twofa_create_webdav_manifest(
    device_id: &str,
    app_version: &str,
    account_count: u64,
    vault_login_count: u64,
    updated_at_epoch_seconds: u64,
) -> String {
    facade_result(|| {
        Ok(json!({
            "manifest": create_webdav_manifest(
                device_id,
                app_version,
                account_count as usize,
                vault_login_count as usize,
                updated_at_epoch_seconds,
            )?,
        }))
    })
}

pub fn twofa_webdav_policy() -> String {
    facade_result(|| {
        Ok(json!({
            "outbox_retry_seconds": OUTBOX_RETRY_SECONDS,
            "trash_retention_seconds": TRASH_RETENTION_SECONDS,
            "tombstone_retention_seconds": TOMBSTONE_RETENTION_SECONDS,
        }))
    })
}

pub fn twofa_webdav_cutoffs(now_epoch_seconds: u64) -> String {
    facade_result(|| {
        Ok(json!({
            "trash_cutoff_epoch_seconds": trash_cutoff_epoch_seconds(now_epoch_seconds),
            "tombstone_cutoff_epoch_seconds": tombstone_cutoff_epoch_seconds(now_epoch_seconds),
        }))
    })
}

pub fn twofa_sync_operation_label_json(operation: &str) -> String {
    facade_result(|| {
        Ok(json!({
            "label": sync_operation_label(operation),
        }))
    })
}

pub fn twofa_plan_otp_import(
    existing_accounts_json: &str,
    imported_accounts_json: &str,
    overwrite_existing: bool,
    preserve_imported_state: bool,
    now_epoch_seconds: u64,
) -> String {
    facade_result(|| {
        match plan_otp_import(
            &parse_accounts_json(existing_accounts_json)?,
            &parse_accounts_json(imported_accounts_json)?,
            overwrite_existing,
            preserve_imported_state,
            now_epoch_seconds,
        ) {
            OtpImportPlan::Ready {
                accounts_to_upsert,
                imported_count,
            } => Ok(json!({
                "status": "READY",
                "accounts_to_upsert": accounts_to_json_array(&accounts_to_upsert)?,
                "imported_count": imported_count,
            })),
            OtpImportPlan::DuplicateSecret {
                imported_accounts,
                duplicate_count,
            } => Ok(json!({
                "status": "DUPLICATE_SECRET",
                "imported_accounts": accounts_to_json_array(&imported_accounts)?,
                "duplicate_count": duplicate_count,
            })),
        }
    })
}

fn facade_result(run: impl FnOnce() -> CoreResult<Value>) -> String {
    let result = catch_unwind(AssertUnwindSafe(run));
    match result {
        Ok(Ok(value)) => json!({
            "ok": true,
            "value": value,
        })
        .to_string(),
        Ok(Err(error)) => error_json(error.code()),
        Err(_) => error_json("panic"),
    }
}

fn error_json(code: &str) -> String {
    json!({
        "ok": false,
        "error": {
            "code": code,
            "message_key": code,
        },
    })
    .to_string()
}

fn parse_account_json(text: &str) -> CoreResult<OtpAccount> {
    let value = parse_json(text)?;
    if value
        .as_object()
        .is_some_and(|object| object.contains_key("accounts") || object.contains_key("payload"))
    {
        return decode_plaintext_backup_accounts(text)?
            .into_iter()
            .next()
            .ok_or(CoreError::InvalidBackupPayload);
    }
    let wrapper = json!({
        "accounts": [value],
    });
    decode_plaintext_backup_accounts(&wrapper.to_string())?
        .into_iter()
        .next()
        .ok_or(CoreError::InvalidBackupPayload)
}

fn parse_accounts_json(text: &str) -> CoreResult<Vec<OtpAccount>> {
    let value = parse_json(text)?;
    if value.as_array().is_some() {
        let wrapper = json!({
            "accounts": value,
        });
        return decode_plaintext_backup_accounts(&wrapper.to_string());
    }
    decode_plaintext_backup_accounts(text)
}

fn account_to_json(account: &OtpAccount) -> CoreResult<Value> {
    let accounts = accounts_to_json_array(std::slice::from_ref(account))?;
    Ok(accounts.into_iter().next().unwrap_or(Value::Null))
}

fn accounts_to_json(accounts: &[OtpAccount]) -> CoreResult<Value> {
    Ok(json!({
        "accounts": accounts_to_json_array(accounts)?,
    }))
}

fn accounts_to_json_array(accounts: &[OtpAccount]) -> CoreResult<Vec<Value>> {
    let document = export_plaintext_backup_accounts(accounts, "rust-core", "0.0.0", 0)?;
    let root = parse_json(&document)?;
    root.get("payload")
        .and_then(Value::as_object)
        .and_then(|payload| payload.get("accounts"))
        .and_then(Value::as_array)
        .cloned()
        .ok_or(CoreError::InvalidBackupPayload)
}

fn parse_snapshot_json(text: &str) -> CoreResult<WebDavSyncSnapshot> {
    let root = parse_json(text)?;
    if root
        .as_object()
        .and_then(|object| object.get("format"))
        .and_then(Value::as_str)
        == Some("com.liaofl.2fa.webdav-sync.plaintext")
    {
        return decode_webdav_plaintext_backup(text);
    }
    let wrapper = json!({
        "format": "com.liaofl.2fa.webdav-sync.plaintext",
        "version": 1,
        "created_at": "1970-01-01T00:00:00Z",
        "payload": root,
    });
    decode_webdav_plaintext_backup(&wrapper.to_string())
}

pub(crate) fn snapshot_to_json(snapshot: &WebDavSyncSnapshot) -> CoreResult<Value> {
    let document = export_webdav_plaintext_backup(snapshot, "rust-core", "0.0.0", "", true, 0)?;
    let root = parse_json(&document)?;
    root.get("payload")
        .cloned()
        .ok_or(CoreError::InvalidBackupPayload)
}

fn parse_last_sync_json(text: &str) -> CoreResult<Option<u64>> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(None);
    }
    let value = parse_json(trimmed)?;
    if let Some(number) = value.as_u64() {
        return Ok(Some(number));
    }
    Ok(value
        .as_object()
        .and_then(|object| object.get("last_synced_at_epoch_seconds"))
        .and_then(Value::as_u64))
}

fn parse_decisions_json(text: &str) -> CoreResult<ParsedDecisions> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(ParsedDecisions::default());
    }
    let value = parse_json(trimmed)?;
    let object = value.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    let last_synced_at_epoch_seconds = object
        .get("last_synced_at_epoch_seconds")
        .and_then(Value::as_u64);
    let selections = object
        .get("decisions")
        .or_else(|| object.get("selections"))
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .map(parse_selection)
                .collect::<CoreResult<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    Ok(ParsedDecisions {
        last_synced_at_epoch_seconds,
        selections,
    })
}

fn parse_selection(value: &Value) -> CoreResult<WebDavConflictSelection> {
    let object = value.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    Ok(WebDavConflictSelection {
        key: required_string(object, "key")?.to_string(),
        choice: parse_conflict_choice(required_string(object, "choice")?)?,
    })
}

fn conflicts_to_json(conflicts: &[WebDavConflictItem]) -> Vec<Value> {
    conflicts
        .iter()
        .map(|conflict| {
            json!({
                "key": conflict.key,
                "type": conflict_type_name(conflict.conflict_type),
                "local_id": conflict.local_id,
                "remote_id": conflict.remote_id,
                "title": conflict.title,
                "local_summary": conflict.local_summary,
                "remote_summary": conflict.remote_summary,
                "local_updated_at_epoch_seconds": conflict.local_updated_at_epoch_seconds,
                "remote_updated_at_epoch_seconds": conflict.remote_updated_at_epoch_seconds,
                "default_choice": conflict_choice_name(conflict.default_choice),
            })
        })
        .collect()
}

fn parse_json(text: &str) -> CoreResult<Value> {
    serde_json::from_str(text).map_err(|_| CoreError::InvalidBackupJson)
}

fn required_string<'a>(object: &'a Map<String, Value>, key: &str) -> CoreResult<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or(CoreError::InvalidBackupPayload)
}

fn parse_conflict_choice(value: &str) -> CoreResult<WebDavConflictChoice> {
    match value.to_ascii_uppercase().as_str() {
        "LOCAL" => Ok(WebDavConflictChoice::Local),
        "REMOTE" => Ok(WebDavConflictChoice::Remote),
        _ => Err(CoreError::InvalidBackupPayload),
    }
}

fn conflict_type_name(value: WebDavConflictType) -> &'static str {
    match value {
        WebDavConflictType::Otp => "OTP",
        WebDavConflictType::VaultGroup => "VAULT_GROUP",
        WebDavConflictType::VaultLogin => "VAULT_LOGIN",
    }
}

fn conflict_choice_name(value: WebDavConflictChoice) -> &'static str {
    match value {
        WebDavConflictChoice::Local => "LOCAL",
        WebDavConflictChoice::Remote => "REMOTE",
    }
}

fn current_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[derive(Default)]
struct ParsedDecisions {
    last_synced_at_epoch_seconds: Option<u64>,
    selections: Vec<WebDavConflictSelection>,
}
