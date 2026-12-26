use crate::base32::{decode_base32, encode_base32};
use crate::error::{CoreError, CoreResult};
use crate::google_migration::parse_google_authenticator_migration_uri;
use crate::model::{
    DeletedOtpTombstone, DeletedVaultTombstone, OtpAccount, OtpAccountInput, OtpAccountMetadata,
    OtpAlgorithm, OtpType, VaultGroup, VaultGroupUrl, VaultLogin, VaultSyncSnapshot,
    VaultTombstoneType, WebDavSyncSnapshot,
};
use crate::otpauth_uri::{format_otpauth_uri, parse_otpauth_uri};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupImportFormat {
    EncryptedJson,
    PlaintextJson,
    FullEncryptedJson,
    FullPlaintextJson,
    OtpAuthText,
    TwoFasJson,
}

pub fn detect_backup_import_format(text: &str) -> CoreResult<BackupImportFormat> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(CoreError::UnsupportedPlaintextFormat);
    }
    if is_otp_import_text(trimmed) {
        return Ok(BackupImportFormat::OtpAuthText);
    }

    let root = match parse_json_value(trimmed) {
        Ok(value) => value,
        Err(_) => return Err(CoreError::UnsupportedPlaintextFormat),
    };
    let object = root.as_object().ok_or(CoreError::UnsupportedBackupFormat)?;
    match object.get("format").and_then(Value::as_str) {
        Some(ENCRYPTED_FORMAT) => Ok(BackupImportFormat::EncryptedJson),
        // 早期 macOS 把完整密码库写在 OTP 备份容器内，不能只提取 accounts。
        Some(PLAINTEXT_FORMAT) if root.pointer("/payload/vault").is_some() => {
            Ok(BackupImportFormat::FullPlaintextJson)
        }
        Some(PLAINTEXT_FORMAT) => Ok(BackupImportFormat::PlaintextJson),
        Some(WEBDAV_SYNC_FORMAT) => Ok(BackupImportFormat::FullEncryptedJson),
        Some(WEBDAV_SYNC_PLAINTEXT_FORMAT) => Ok(BackupImportFormat::FullPlaintextJson),
        _ if object.contains_key("services") => Ok(BackupImportFormat::TwoFasJson),
        _ if object.contains_key("accounts") => Ok(BackupImportFormat::PlaintextJson),
        _ => Err(CoreError::UnsupportedBackupFormat),
    }
}

pub fn import_backup_accounts(text: &str, password: Option<&str>) -> CoreResult<Vec<OtpAccount>> {
    match detect_backup_import_format(text)? {
        BackupImportFormat::EncryptedJson => decrypt_accounts_backup(
            text,
            password.ok_or(CoreError::InvalidBackupPasswordOrData)?,
        ),
        BackupImportFormat::PlaintextJson => decode_plaintext_backup_accounts(text),
        BackupImportFormat::OtpAuthText => decode_otpauth_text(text),
        BackupImportFormat::TwoFasJson => decode_twofas_json(text),
        BackupImportFormat::FullEncryptedJson | BackupImportFormat::FullPlaintextJson => {
            Err(CoreError::UnsupportedBackupFormat)
        }
    }
}

pub fn export_plaintext_backup_accounts(
    accounts: &[OtpAccount],
    platform: &str,
    app_version: &str,
    created_at_epoch_seconds: u64,
) -> CoreResult<String> {
    let payload = accounts_payload(accounts, platform, app_version)?;
    let root = json!({
        "format": PLAINTEXT_FORMAT,
        "version": VERSION,
        "created_at": format_epoch_seconds(created_at_epoch_seconds)?,
        "payload": payload,
    });
    to_pretty_json(&root)
}

pub fn decode_plaintext_backup_accounts(text: &str) -> CoreResult<Vec<OtpAccount>> {
    let root = parse_json_value(text)?;
    let object = root.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    if let Some(format) = object.get("format").and_then(Value::as_str) {
        if format != PLAINTEXT_FORMAT {
            return Err(CoreError::UnsupportedBackupFormat);
        }
        require_version(object)?;
        return parse_accounts_payload(
            object
                .get("payload")
                .and_then(Value::as_object)
                .ok_or(CoreError::InvalidBackupPayload)?,
        );
    }
    parse_accounts_payload(object)
}

pub fn encrypt_accounts_backup(
    accounts: &[OtpAccount],
    password: &str,
    platform: &str,
    app_version: &str,
    created_at_epoch_seconds: u64,
) -> CoreResult<String> {
    encrypt_backup_payload_value(
        &accounts_payload(accounts, platform, app_version)?,
        password,
        ENCRYPTED_FORMAT,
        created_at_epoch_seconds,
    )
}

pub fn decrypt_accounts_backup(text: &str, password: &str) -> CoreResult<Vec<OtpAccount>> {
    let payload = decrypt_backup_payload_value(text, password, ENCRYPTED_FORMAT)?;
    parse_accounts_payload(payload.as_object().ok_or(CoreError::InvalidBackupPayload)?)
}

pub fn encrypt_backup_payload_value(
    payload: &Value,
    password: &str,
    format: &str,
    created_at_epoch_seconds: u64,
) -> CoreResult<String> {
    validate_password(password)?;
    let salt = random_bytes(SALT_BYTES);
    let nonce = random_bytes(NONCE_BYTES);
    let key = derive_key(password, &salt);
    let encrypted = encrypt_payload(payload.to_string().as_bytes(), &key, &nonce)?;

    let root = json!({
        "format": format,
        "version": VERSION,
        "created_at": format_epoch_seconds(created_at_epoch_seconds)?,
        "kdf": {
            "name": KDF_NAME,
            "iterations": KDF_ITERATIONS,
            "salt": encode_base64(&salt),
        },
        "cipher": {
            "name": CIPHER_NAME,
            "nonce": encode_base64(&nonce),
            "tag": encode_base64(&encrypted.tag),
        },
        "payload": encode_base64(&encrypted.ciphertext),
    });
    to_pretty_json(&root)
}

pub fn decrypt_backup_payload_value(
    text: &str,
    password: &str,
    expected_format: &str,
) -> CoreResult<Value> {
    validate_password(password)?;
    let root = parse_json_value(text)?;
    let object = root.as_object().ok_or(CoreError::InvalidBackupJson)?;
    if object.get("format").and_then(Value::as_str) != Some(expected_format) {
        return Err(CoreError::UnsupportedBackupFormat);
    }
    require_version(object)?;

    let kdf = object
        .get("kdf")
        .and_then(Value::as_object)
        .ok_or(CoreError::UnsupportedBackupKdf)?;
    if kdf.get("name").and_then(Value::as_str) != Some(KDF_NAME)
        || kdf.get("iterations").and_then(Value::as_u64) != Some(u64::from(KDF_ITERATIONS))
    {
        return Err(CoreError::UnsupportedBackupKdf);
    }

    let cipher = object
        .get("cipher")
        .and_then(Value::as_object)
        .ok_or(CoreError::UnsupportedBackupCipher)?;
    if cipher.get("name").and_then(Value::as_str) != Some(CIPHER_NAME) {
        return Err(CoreError::UnsupportedBackupCipher);
    }

    let salt = decode_base64_required(kdf, "salt")?;
    let nonce = decode_base64_required(cipher, "nonce")?;
    let tag = decode_base64_required(cipher, "tag")?;
    let ciphertext = object
        .get("payload")
        .and_then(Value::as_str)
        .ok_or(CoreError::InvalidBackupPayload)
        .and_then(decode_base64_flexible)?;

    let key = derive_key(password, &salt);
    let payload = decrypt_payload(&ciphertext, &tag, &key, &nonce)?;
    serde_json::from_slice(&payload).map_err(|_| CoreError::InvalidBackupPayload)
}

pub fn export_webdav_plaintext_backup(
    snapshot: &WebDavSyncSnapshot,
    platform: &str,
    app_version: &str,
    device_id: &str,
    include_deleted_records: bool,
    created_at_epoch_seconds: u64,
) -> CoreResult<String> {
    let payload = webdav_payload(
        snapshot,
        platform,
        app_version,
        device_id,
        include_deleted_records,
    )?;
    let root = json!({
        "format": WEBDAV_SYNC_PLAINTEXT_FORMAT,
        "version": VERSION,
        "created_at": format_epoch_seconds(created_at_epoch_seconds)?,
        "payload": payload,
    });
    to_pretty_json(&root)
}

pub fn decode_webdav_plaintext_backup(text: &str) -> CoreResult<WebDavSyncSnapshot> {
    let root = parse_json_value(text)?;
    let object = root.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    match object.get("format").and_then(Value::as_str) {
        Some(WEBDAV_SYNC_PLAINTEXT_FORMAT) => {}
        Some(PLAINTEXT_FORMAT) if root.pointer("/payload/vault").is_some() => {}
        _ => return Err(CoreError::UnsupportedBackupFormat),
    }
    require_version(object)?;
    parse_webdav_payload(
        object
            .get("payload")
            .and_then(Value::as_object)
            .ok_or(CoreError::InvalidBackupPayload)?,
    )
}

pub fn encrypt_webdav_sync_backup(
    snapshot: &WebDavSyncSnapshot,
    password: &str,
    platform: &str,
    app_version: &str,
    device_id: &str,
    include_deleted_records: bool,
    created_at_epoch_seconds: u64,
) -> CoreResult<String> {
    let payload = webdav_payload(
        snapshot,
        platform,
        app_version,
        device_id,
        include_deleted_records,
    )?;
    encrypt_backup_payload_value(
        &payload,
        password,
        WEBDAV_SYNC_FORMAT,
        created_at_epoch_seconds,
    )
}

pub fn decrypt_webdav_sync_backup(text: &str, password: &str) -> CoreResult<WebDavSyncSnapshot> {
    let payload = decrypt_backup_payload_value(text, password, WEBDAV_SYNC_FORMAT)?;
    parse_webdav_payload(payload.as_object().ok_or(CoreError::InvalidBackupPayload)?)
}

pub fn export_otpauth_text(accounts: &[OtpAccount]) -> CoreResult<String> {
    let mut lines = Vec::with_capacity(accounts.len());
    for account in accounts {
        lines.push(format_otpauth_uri(account)?);
    }
    Ok(format!("{}\n", lines.join("\n")))
}

pub fn decode_otpauth_text(text: &str) -> CoreResult<Vec<OtpAccount>> {
    let lines = otp_import_lines(text);
    if lines.is_empty() || !lines.iter().all(|line| is_supported_otp_import_value(line)) {
        return Err(CoreError::UnsupportedPlaintextFormat);
    }
    let mut accounts = Vec::new();
    for line in lines {
        accounts.extend(parse_otp_import_value(&line)?);
    }
    Ok(accounts)
}

pub fn decode_twofas_json(text: &str) -> CoreResult<Vec<OtpAccount>> {
    let root = parse_json_value(text)?;
    let services = root
        .as_object()
        .and_then(|object| object.get("services"))
        .and_then(Value::as_array)
        .ok_or(CoreError::UnsupportedPlaintextFormat)?;

    let mut accounts = Vec::new();
    for service in services {
        if let Some(account) = parse_twofas_service(service)? {
            accounts.push(account);
        }
    }
    if accounts.is_empty() {
        return Err(CoreError::InvalidBackupPayload);
    }
    Ok(accounts)
}

pub fn parse_otp_import_value(value: &str) -> CoreResult<Vec<OtpAccount>> {
    let trimmed = value.trim();
    if starts_with_ignore_ascii_case(trimmed, "otpauth-migration://") {
        parse_google_authenticator_migration_uri(trimmed)
    } else if starts_with_ignore_ascii_case(trimmed, "otpauth://") {
        Ok(vec![parse_otpauth_uri(trimmed)?])
    } else {
        Err(CoreError::UnsupportedPlaintextFormat)
    }
}

fn accounts_payload(
    accounts: &[OtpAccount],
    platform: &str,
    app_version: &str,
) -> CoreResult<Value> {
    let accounts = accounts
        .iter()
        .map(account_to_json)
        .collect::<CoreResult<Vec<_>>>()?;
    Ok(json!({
        "accounts": accounts,
        "exported_by": {
            "platform": platform,
            "app_version": app_version,
        },
    }))
}

fn parse_accounts_payload(payload: &Map<String, Value>) -> CoreResult<Vec<OtpAccount>> {
    let accounts = payload
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or(CoreError::InvalidBackupPayload)?;
    accounts.iter().map(account_from_json).collect()
}

fn webdav_payload(
    snapshot: &WebDavSyncSnapshot,
    platform: &str,
    app_version: &str,
    device_id: &str,
    include_deleted_records: bool,
) -> CoreResult<Value> {
    let accounts = snapshot
        .accounts
        .iter()
        .map(account_to_json)
        .collect::<CoreResult<Vec<_>>>()?;
    let mut payload = Map::new();
    payload.insert("schema_version".to_string(), json!(1));
    payload.insert("device_id".to_string(), json!(device_id));
    payload.insert("accounts".to_string(), Value::Array(accounts));
    if include_deleted_records {
        payload.insert(
            "deleted_otp_tombstones".to_string(),
            Value::Array(
                snapshot
                    .deleted_otp_tombstones
                    .iter()
                    .map(deleted_otp_tombstone_to_json)
                    .collect::<CoreResult<Vec<_>>>()?,
            ),
        );
    }
    payload.insert(
        "vault".to_string(),
        vault_snapshot_to_json(&snapshot.vault, include_deleted_records)?,
    );
    payload.insert(
        "exported_by".to_string(),
        json!({
            "platform": platform,
            "app_version": app_version,
        }),
    );
    Ok(Value::Object(payload))
}

fn parse_webdav_payload(payload: &Map<String, Value>) -> CoreResult<WebDavSyncSnapshot> {
    if payload
        .get("schema_version")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        != 1
    {
        return Err(CoreError::UnsupportedBackupVersion);
    }
    let accounts = payload
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or(CoreError::InvalidBackupPayload)?
        .iter()
        .map(account_from_json)
        .collect::<CoreResult<Vec<_>>>()?;
    let deleted_otp_tombstones = payload
        .get("deleted_otp_tombstones")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .map(deleted_otp_tombstone_from_json)
                .collect::<CoreResult<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    let vault = match payload.get("vault") {
        Some(value) => {
            let object = value.as_object().ok_or(CoreError::InvalidBackupPayload)?;
            for key in ["groups", "urls", "logins", "deleted_vault_tombstones"] {
                if object.get(key).is_some_and(|items| !items.is_array()) {
                    return Err(CoreError::InvalidBackupPayload);
                }
            }
            vault_snapshot_from_json(object)?
        }
        None => VaultSyncSnapshot::default(),
    };

    Ok(WebDavSyncSnapshot {
        accounts,
        deleted_otp_tombstones,
        vault,
    })
}

fn account_to_json(account: &OtpAccount) -> CoreResult<Value> {
    account.validate()?;
    Ok(json!({
        "id": account.id,
        "issuer": account.issuer,
        "account_name": account.account_name,
        "secret_base32": encode_base32(&account.secret)?.trim_end_matches('=').to_string(),
        "token_type": token_type_name(account.token_type),
        "algorithm": algorithm_name(account.algorithm),
        "digits": account.digits,
        "period_seconds": account.period_seconds,
        "counter": account.counter,
        "favorite": account.favorite,
        "sort_index": account.sort_index,
        "created_at": format_epoch_seconds(account.created_at_epoch_seconds)?,
        "updated_at": format_epoch_seconds(account.updated_at_epoch_seconds)?,
    }))
}

fn account_from_json(value: &Value) -> CoreResult<OtpAccount> {
    let object = value.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    let token_type = parse_token_type(optional_string(object, "token_type").unwrap_or("TOTP"))?;
    let account_name = optional_string(object, "account_name")
        .or_else(|| optional_string(object, "account"))
        .ok_or(CoreError::MissingAccount)?
        .to_string();
    OtpAccount::new_with_metadata(
        OtpAccountInput {
            issuer: required_string(object, "issuer")?.to_string(),
            account_name,
            secret: decode_base32(required_string(object, "secret_base32")?)
                .map_err(|_| CoreError::InvalidSecret)?,
            token_type,
            algorithm: parse_algorithm(optional_string(object, "algorithm").unwrap_or("SHA1"))?,
            digits: optional_u64(object, "digits").unwrap_or(if token_type == OtpType::Steam {
                5
            } else {
                6
            }) as u32,
            period_seconds: optional_u64(object, "period_seconds")
                .or_else(|| optional_u64(object, "period"))
                .unwrap_or(30),
            counter: optional_u64(object, "counter").unwrap_or(0),
        },
        OtpAccountMetadata {
            id: optional_string(object, "id")
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            favorite: optional_bool(object, "favorite").unwrap_or(false),
            sort_index: optional_i64(object, "sort_index").unwrap_or(0) as i32,
            created_at_epoch_seconds: optional_string(object, "created_at")
                .map(parse_epoch_seconds)
                .transpose()?
                .unwrap_or(0),
            updated_at_epoch_seconds: optional_string(object, "updated_at")
                .map(parse_epoch_seconds)
                .transpose()?
                .unwrap_or(0),
        },
    )
}

fn deleted_otp_tombstone_to_json(tombstone: &DeletedOtpTombstone) -> CoreResult<Value> {
    Ok(json!({
        "account_id": tombstone.account_id,
        "secret_hash": tombstone.secret_hash,
        "deleted_at": format_epoch_seconds(tombstone.deleted_at_epoch_seconds)?,
    }))
}

fn deleted_otp_tombstone_from_json(value: &Value) -> CoreResult<DeletedOtpTombstone> {
    let object = value.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    Ok(DeletedOtpTombstone {
        account_id: required_string(object, "account_id")?.to_string(),
        secret_hash: required_string(object, "secret_hash")?.to_string(),
        deleted_at_epoch_seconds: parse_epoch_seconds(required_string(object, "deleted_at")?)?,
    })
}

fn vault_snapshot_to_json(
    snapshot: &VaultSyncSnapshot,
    include_deleted_records: bool,
) -> CoreResult<Value> {
    let mut vault = Map::new();
    vault.insert(
        "groups".to_string(),
        Value::Array(
            snapshot
                .groups
                .iter()
                .map(vault_group_to_json)
                .collect::<CoreResult<Vec<_>>>()?,
        ),
    );
    vault.insert(
        "urls".to_string(),
        Value::Array(snapshot.urls.iter().map(vault_url_to_json).collect()),
    );
    vault.insert(
        "logins".to_string(),
        Value::Array(
            snapshot
                .logins
                .iter()
                .map(vault_login_to_json)
                .collect::<CoreResult<Vec<_>>>()?,
        ),
    );
    if include_deleted_records {
        vault.insert(
            "deleted_vault_tombstones".to_string(),
            Value::Array(
                snapshot
                    .deleted_tombstones
                    .iter()
                    .map(deleted_vault_tombstone_to_json)
                    .collect::<CoreResult<Vec<_>>>()?,
            ),
        );
    }
    Ok(Value::Object(vault))
}

fn vault_snapshot_from_json(object: &Map<String, Value>) -> CoreResult<VaultSyncSnapshot> {
    Ok(VaultSyncSnapshot {
        groups: optional_array(object, "groups")
            .iter()
            .map(vault_group_from_json)
            .collect::<CoreResult<Vec<_>>>()?,
        urls: optional_array(object, "urls")
            .iter()
            .map(vault_url_from_json)
            .collect::<CoreResult<Vec<_>>>()?,
        logins: optional_array(object, "logins")
            .iter()
            .map(vault_login_from_json)
            .collect::<CoreResult<Vec<_>>>()?,
        deleted_tombstones: optional_array(object, "deleted_vault_tombstones")
            .iter()
            .map(deleted_vault_tombstone_from_json)
            .collect::<CoreResult<Vec<_>>>()?,
    })
}

fn vault_group_to_json(group: &VaultGroup) -> CoreResult<Value> {
    Ok(json!({
        "id": group.id,
        "name": group.name,
        "sort_index": group.sort_index,
        "created_at": format_epoch_seconds(group.created_at_epoch_seconds)?,
        "updated_at": format_epoch_seconds(group.updated_at_epoch_seconds)?,
    }))
}

fn vault_group_from_json(value: &Value) -> CoreResult<VaultGroup> {
    let object = value.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    Ok(VaultGroup {
        id: required_string(object, "id")?.to_string(),
        name: required_string(object, "name")?.to_string(),
        sort_index: optional_i64(object, "sort_index").unwrap_or(0) as i32,
        created_at_epoch_seconds: optional_string(object, "created_at")
            .map(parse_epoch_seconds)
            .transpose()?
            .unwrap_or(0),
        updated_at_epoch_seconds: optional_string(object, "updated_at")
            .map(parse_epoch_seconds)
            .transpose()?
            .unwrap_or(0),
        deleted_at_epoch_seconds: optional_string(object, "deleted_at")
            .map(parse_epoch_seconds)
            .transpose()?,
    })
}

fn vault_url_to_json(url: &VaultGroupUrl) -> Value {
    json!({
        "id": url.id,
        "group_id": url.group_id,
        "label": url.label,
        "url": url.url,
        "sort_index": url.sort_index,
    })
}

fn vault_url_from_json(value: &Value) -> CoreResult<VaultGroupUrl> {
    let object = value.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    let url = required_string(object, "url")?.to_string();
    Ok(VaultGroupUrl {
        id: required_string(object, "id")?.to_string(),
        group_id: required_string(object, "group_id")?.to_string(),
        label: optional_string(object, "label")
            .filter(|label| !label.is_empty())
            .unwrap_or(&url)
            .to_string(),
        url,
        sort_index: optional_i64(object, "sort_index").unwrap_or(0) as i32,
    })
}

fn vault_login_to_json(login: &VaultLogin) -> CoreResult<Value> {
    Ok(json!({
        "id": login.id,
        "group_id": login.group_id,
        "title": login.title,
        "username": login.username,
        "password": login.password,
        "notes": login.notes,
        "sort_index": login.sort_index,
        "created_at": format_epoch_seconds(login.created_at_epoch_seconds)?,
        "updated_at": format_epoch_seconds(login.updated_at_epoch_seconds)?,
        "linked_otp_account_ids": login.linked_otp_account_ids,
    }))
}

fn vault_login_from_json(value: &Value) -> CoreResult<VaultLogin> {
    let object = value.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    Ok(VaultLogin {
        id: required_string(object, "id")?.to_string(),
        group_id: required_string(object, "group_id")?.to_string(),
        title: required_string(object, "title")?.to_string(),
        username: required_string(object, "username")?.to_string(),
        password: required_string(object, "password")?.to_string(),
        notes: optional_string(object, "notes")
            .or_else(|| optional_string(object, "note"))
            .unwrap_or("")
            .to_string(),
        sort_index: optional_i64(object, "sort_index").unwrap_or(0) as i32,
        created_at_epoch_seconds: optional_string(object, "created_at")
            .map(parse_epoch_seconds)
            .transpose()?
            .unwrap_or(0),
        updated_at_epoch_seconds: optional_string(object, "updated_at")
            .map(parse_epoch_seconds)
            .transpose()?
            .unwrap_or(0),
        deleted_at_epoch_seconds: optional_string(object, "deleted_at")
            .map(parse_epoch_seconds)
            .transpose()?,
        linked_otp_account_ids: optional_array(object, "linked_otp_account_ids")
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect(),
    })
}

fn deleted_vault_tombstone_to_json(tombstone: &DeletedVaultTombstone) -> CoreResult<Value> {
    Ok(json!({
        "entity_type": vault_tombstone_type_name(tombstone.entity_type),
        "entity_id": tombstone.entity_id,
        "deleted_at": format_epoch_seconds(tombstone.deleted_at_epoch_seconds)?,
    }))
}

fn deleted_vault_tombstone_from_json(value: &Value) -> CoreResult<DeletedVaultTombstone> {
    let object = value.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    Ok(DeletedVaultTombstone {
        entity_type: parse_vault_tombstone_type(required_string(object, "entity_type")?)?,
        entity_id: required_string(object, "entity_id")?.to_string(),
        deleted_at_epoch_seconds: parse_epoch_seconds(required_string(object, "deleted_at")?)?,
    })
}

fn parse_twofas_service(value: &Value) -> CoreResult<Option<OtpAccount>> {
    let object = value.as_object().ok_or(CoreError::InvalidBackupPayload)?;
    let otp = object.get("otp").and_then(Value::as_object);
    let token_type_text = otp
        .and_then(|otp| optional_string(otp, "tokenType"))
        .unwrap_or("TOTP");
    let token_type = match token_type_text.to_ascii_uppercase().as_str() {
        "" | "TOTP" => OtpType::Totp,
        "HOTP" => OtpType::Hotp,
        "STEAM" => OtpType::Steam,
        _ => return Ok(None),
    };

    if let Some(link) = otp.and_then(|otp| optional_string(otp, "link")) {
        let trimmed = link.trim();
        if starts_with_ignore_ascii_case(trimmed, "otpauth://") {
            return parse_otpauth_uri(trimmed).map(Some);
        }
    }

    let issuer = otp
        .and_then(|otp| optional_string(otp, "issuer"))
        .or_else(|| optional_string(object, "name"))
        .ok_or(CoreError::MissingIssuer)?;
    let account_name = otp
        .and_then(|otp| optional_string(otp, "account"))
        .or_else(|| otp.and_then(|otp| optional_string(otp, "label")))
        .or_else(|| optional_string(object, "name"))
        .ok_or(CoreError::MissingAccount)?;
    let secret = required_string(object, "secret")?;

    OtpAccount::new_with_metadata(
        OtpAccountInput {
            issuer: issuer.to_string(),
            account_name: account_name.to_string(),
            secret: decode_base32(secret).map_err(|_| CoreError::InvalidSecret)?,
            token_type,
            algorithm: OtpAlgorithm::Sha1,
            digits: if token_type == OtpType::Steam { 5 } else { 6 },
            period_seconds: 30,
            counter: if token_type == OtpType::Hotp {
                otp.and_then(|otp| optional_u64(otp, "counter"))
                    .or_else(|| optional_u64(object, "counter"))
                    .unwrap_or(0)
            } else {
                0
            },
        },
        OtpAccountMetadata {
            id: Uuid::new_v4().to_string(),
            ..OtpAccountMetadata::default()
        },
    )
    .map(Some)
}

fn encrypt_payload(
    payload: &[u8],
    key: &[u8; AES_KEY_BYTES],
    nonce: &[u8],
) -> CoreResult<EncryptedPayload> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CoreError::InvalidBackupPayload)?;
    let combined = cipher
        .encrypt(Nonce::from_slice(nonce), payload)
        .map_err(|_| CoreError::InvalidBackupPayload)?;
    if combined.len() < GCM_TAG_BYTES {
        return Err(CoreError::InvalidBackupPayload);
    }
    let split_at = combined.len() - GCM_TAG_BYTES;
    Ok(EncryptedPayload {
        ciphertext: combined[..split_at].to_vec(),
        tag: combined[split_at..].to_vec(),
    })
}

fn decrypt_payload(
    ciphertext: &[u8],
    tag: &[u8],
    key: &[u8; AES_KEY_BYTES],
    nonce: &[u8],
) -> CoreResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CoreError::InvalidBackupPayload)?;
    let mut combined = Vec::with_capacity(ciphertext.len() + tag.len());
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(tag);
    cipher
        .decrypt(Nonce::from_slice(nonce), combined.as_ref())
        .map_err(|_| CoreError::InvalidBackupPasswordOrData)
}

fn derive_key(password: &str, salt: &[u8]) -> [u8; AES_KEY_BYTES] {
    let mut key = [0u8; AES_KEY_BYTES];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, KDF_ITERATIONS, &mut key);
    key
}

fn validate_password(password: &str) -> CoreResult<()> {
    if password.len() < MIN_PASSWORD_LENGTH {
        Err(CoreError::BackupPasswordTooShort)
    } else {
        Ok(())
    }
}

fn random_bytes(size: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; size];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

fn parse_json_value(text: &str) -> CoreResult<Value> {
    serde_json::from_str(text).map_err(|_| CoreError::InvalidBackupJson)
}

fn to_pretty_json(value: &Value) -> CoreResult<String> {
    serde_json::to_string_pretty(value).map_err(|_| CoreError::InvalidBackupPayload)
}

fn require_version(object: &Map<String, Value>) -> CoreResult<()> {
    if object.get("version").and_then(Value::as_u64) == Some(u64::from(VERSION)) {
        Ok(())
    } else {
        Err(CoreError::UnsupportedBackupVersion)
    }
}

fn decode_base64_required(object: &Map<String, Value>, key: &str) -> CoreResult<Vec<u8>> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or(CoreError::InvalidBackupPayload)
        .and_then(decode_base64_flexible)
}

fn encode_base64(bytes: &[u8]) -> String {
    STANDARD_NO_PAD.encode(bytes)
}

fn decode_base64_flexible(value: &str) -> CoreResult<Vec<u8>> {
    STANDARD_NO_PAD
        .decode(value.as_bytes())
        .or_else(|_| STANDARD.decode(value.as_bytes()))
        .or_else(|_| URL_SAFE_NO_PAD.decode(value.as_bytes()))
        .or_else(|_| URL_SAFE.decode(value.as_bytes()))
        .map_err(|_| CoreError::InvalidBackupPayload)
}

fn format_epoch_seconds(epoch_seconds: u64) -> CoreResult<String> {
    OffsetDateTime::from_unix_timestamp(epoch_seconds as i64)
        .map_err(|_| CoreError::InvalidBackupPayload)?
        .format(&Rfc3339)
        .map_err(|_| CoreError::InvalidBackupPayload)
}

fn parse_epoch_seconds(value: &str) -> CoreResult<u64> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let timestamp = OffsetDateTime::parse(trimmed, &Rfc3339)
        .map_err(|_| CoreError::InvalidBackupPayload)?
        .unix_timestamp();
    if timestamp < 0 {
        return Err(CoreError::InvalidBackupPayload);
    }
    Ok(timestamp as u64)
}

fn is_otp_import_text(value: &str) -> bool {
    let lines = otp_import_lines(value);
    !lines.is_empty() && lines.iter().all(|line| is_supported_otp_import_value(line))
}

fn otp_import_lines(value: &str) -> Vec<String> {
    value
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect()
}

fn is_supported_otp_import_value(value: &str) -> bool {
    let trimmed = value.trim();
    starts_with_ignore_ascii_case(trimmed, "otpauth://")
        || starts_with_ignore_ascii_case(trimmed, "otpauth-migration://")
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

fn required_string<'a>(object: &'a Map<String, Value>, key: &str) -> CoreResult<&'a str> {
    optional_string(object, key)
        .filter(|value| !value.is_empty())
        .ok_or(CoreError::InvalidBackupPayload)
}

fn optional_string<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str).map(str::trim)
}

fn optional_u64(object: &Map<String, Value>, key: &str) -> Option<u64> {
    object.get(key).and_then(|value| {
        value
            .as_u64()
            .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
    })
}

fn optional_i64(object: &Map<String, Value>, key: &str) -> Option<i64> {
    object.get(key).and_then(|value| {
        value
            .as_i64()
            .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
    })
}

fn optional_bool(object: &Map<String, Value>, key: &str) -> Option<bool> {
    object.get(key).and_then(Value::as_bool)
}

fn optional_array<'a>(object: &'a Map<String, Value>, key: &str) -> &'a [Value] {
    object
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn parse_token_type(value: &str) -> CoreResult<OtpType> {
    match value.to_ascii_uppercase().as_str() {
        "TOTP" => Ok(OtpType::Totp),
        "HOTP" => Ok(OtpType::Hotp),
        "STEAM" => Ok(OtpType::Steam),
        _ => Err(CoreError::UnsupportedType),
    }
}

fn parse_algorithm(value: &str) -> CoreResult<OtpAlgorithm> {
    match value.to_ascii_uppercase().as_str() {
        "SHA1" => Ok(OtpAlgorithm::Sha1),
        "SHA256" => Ok(OtpAlgorithm::Sha256),
        "SHA512" => Ok(OtpAlgorithm::Sha512),
        _ => Err(CoreError::UnsupportedAlgorithm),
    }
}

fn parse_vault_tombstone_type(value: &str) -> CoreResult<VaultTombstoneType> {
    match value.to_ascii_uppercase().as_str() {
        "GROUP" => Ok(VaultTombstoneType::Group),
        "URL" => Ok(VaultTombstoneType::Url),
        "LOGIN" => Ok(VaultTombstoneType::Login),
        _ => Err(CoreError::InvalidBackupPayload),
    }
}

fn token_type_name(value: OtpType) -> &'static str {
    match value {
        OtpType::Totp => "TOTP",
        OtpType::Hotp => "HOTP",
        OtpType::Steam => "STEAM",
    }
}

fn algorithm_name(value: OtpAlgorithm) -> &'static str {
    match value {
        OtpAlgorithm::Sha1 => "SHA1",
        OtpAlgorithm::Sha256 => "SHA256",
        OtpAlgorithm::Sha512 => "SHA512",
    }
}

fn vault_tombstone_type_name(value: VaultTombstoneType) -> &'static str {
    match value {
        VaultTombstoneType::Group => "GROUP",
        VaultTombstoneType::Url => "URL",
        VaultTombstoneType::Login => "LOGIN",
    }
}

struct EncryptedPayload {
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
}

const AES_KEY_BYTES: usize = 32;
const CIPHER_NAME: &str = "AES-256-GCM";
const ENCRYPTED_FORMAT: &str = "com.liaofl.2fa.backup";
const GCM_TAG_BYTES: usize = 16;
const KDF_ITERATIONS: u32 = 600_000;
const KDF_NAME: &str = "PBKDF2-HMAC-SHA256";
const MIN_PASSWORD_LENGTH: usize = 8;
const NONCE_BYTES: usize = 12;
const PLAINTEXT_FORMAT: &str = "com.liaofl.2fa.backup.plaintext";
const SALT_BYTES: usize = 16;
const VERSION: u32 = 1;
const WEBDAV_SYNC_FORMAT: &str = "com.liaofl.2fa.webdav-sync";
const WEBDAV_SYNC_PLAINTEXT_FORMAT: &str = "com.liaofl.2fa.webdav-sync.plaintext";
