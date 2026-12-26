use crate::error::{CoreError, CoreResult};
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use url::Url;

pub const OUTBOX_RETRY_SECONDS: u64 = 7 * 24 * 60 * 60;
pub const TRASH_RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;
pub const TOMBSTONE_RETENTION_SECONDS: u64 = 90 * 24 * 60 * 60;

pub fn normalize_webdav_root_url(raw_url: &str) -> CoreResult<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidWebDavUrl);
    }
    let mut url = Url::parse(trimmed).map_err(|_| CoreError::InvalidWebDavUrl)?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(CoreError::InvalidWebDavUrl);
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(CoreError::InvalidWebDavUrl);
    }

    let raw_path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let trimmed_path = raw_path.trim_end_matches('/');
    let last_segment = trimmed_path.rsplit('/').next().unwrap_or(trimmed_path);
    let root_path = if last_segment == "2fa" {
        format!("{}/", trimmed_path.trim_end_matches('/'))
    } else {
        format!("{}/2fa/", trimmed_path.trim_end_matches('/'))
    };
    let normalized_path = if root_path.starts_with('/') {
        root_path
    } else {
        format!("/{root_path}")
    };

    url.set_path(&normalized_path);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

pub fn append_webdav_path(root_url: &str, child: &str) -> String {
    format!(
        "{}/{}",
        root_url.trim_end_matches('/'),
        child.trim_start_matches('/')
    )
}

pub fn create_webdav_manifest(
    device_id: &str,
    app_version: &str,
    account_count: usize,
    vault_login_count: usize,
    updated_at_epoch_seconds: u64,
) -> CoreResult<String> {
    let manifest = json!({
        "schemaVersion": 1,
        "app": "2FA App",
        "updatedAt": format_epoch_seconds(updated_at_epoch_seconds)?,
        "deviceId": device_id,
        "appVersion": app_version,
        "backupFile": "backup.enc.json",
        "accountCount": account_count,
        "vaultLoginCount": vault_login_count,
    });
    serde_json::to_string_pretty(&manifest).map_err(|_| CoreError::InvalidBackupPayload)
}

pub fn sync_operation_label(operation: &str) -> &str {
    match operation {
        "OTP_UPSERT" => "保存 2FA 账号",
        "OTP_DELETE" => "删除 2FA 账号",
        "OTP_RESTORE" => "恢复 2FA 账号",
        "OTP_PERMANENT_DELETE" => "彻底删除 2FA 账号",
        "HOTP_COUNTER" => "更新 HOTP 计数器",
        "OTP_REORDER" => "调整 2FA 顺序",
        "OTP_IMPORT" => "导入 2FA 账号",
        "VAULT_GROUP_UPSERT" => "保存密码库分组",
        "VAULT_GROUP_DELETE" => "删除密码库分组",
        "VAULT_GROUP_DELETE_WITH_LOGINS" => "删除密码库分组和组内账号",
        "VAULT_GROUP_RESTORE" => "恢复密码库分组",
        "VAULT_GROUP_PERMANENT_DELETE" => "彻底删除密码库分组",
        "VAULT_GROUP_PERMANENT_DELETE_WITH_LOGINS" => "彻底删除密码库分组和组内账号",
        "VAULT_URL_UPSERT" => "保存网站地址",
        "VAULT_URL_DELETE" => "删除网站地址",
        "VAULT_LOGIN_UPSERT" => "保存账号密码",
        "VAULT_LOGIN_DELETE" => "删除账号密码",
        "VAULT_LOGIN_RESTORE" => "恢复账号密码",
        "VAULT_LOGIN_PERMANENT_DELETE" => "彻底删除账号密码",
        "VAULT_OTP_LINK_UPSERT" => "关联 2FA",
        "VAULT_OTP_LINK_DELETE" => "取消 2FA 关联",
        "VAULT_SYNC_IMPORT" => "导入密码库同步数据",
        "BACKUP_IMPORT" => "导入本地备份",
        other => other,
    }
}

pub fn is_sync_outbox_expired(created_at_epoch_seconds: u64, now_epoch_seconds: u64) -> bool {
    created_at_epoch_seconds < now_epoch_seconds.saturating_sub(OUTBOX_RETRY_SECONDS)
}

pub fn trash_cutoff_epoch_seconds(now_epoch_seconds: u64) -> u64 {
    now_epoch_seconds.saturating_sub(TRASH_RETENTION_SECONDS)
}

pub fn tombstone_cutoff_epoch_seconds(now_epoch_seconds: u64) -> u64 {
    now_epoch_seconds.saturating_sub(TOMBSTONE_RETENTION_SECONDS)
}

fn format_epoch_seconds(epoch_seconds: u64) -> CoreResult<String> {
    OffsetDateTime::from_unix_timestamp(epoch_seconds as i64)
        .map_err(|_| CoreError::InvalidBackupPayload)?
        .format(&Rfc3339)
        .map_err(|_| CoreError::InvalidBackupPayload)
}
