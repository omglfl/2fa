#[uniffi::export]
pub fn twofa_generate_otp_json(account_json: String, epoch_seconds: u64) -> String {
    crate::facade::twofa_generate_otp(&account_json, epoch_seconds)
}

#[uniffi::export]
pub fn twofa_seconds_remaining_json(account_json: String, epoch_seconds: u64) -> String {
    crate::facade::twofa_seconds_remaining(&account_json, epoch_seconds)
}

#[uniffi::export]
pub fn twofa_format_otpauth_uri_json(account_json: String) -> String {
    crate::facade::twofa_format_otpauth_uri(&account_json)
}

#[uniffi::export]
pub fn twofa_parse_otpauth_uri_json(uri: String) -> String {
    crate::facade::twofa_parse_otpauth_uri(&uri)
}

#[uniffi::export]
pub fn twofa_parse_google_migration_json(uri: String) -> String {
    crate::facade::twofa_parse_google_migration(&uri)
}

#[uniffi::export]
pub fn twofa_decode_plaintext_import_json(text: String) -> String {
    crate::facade::twofa_decode_plaintext_import(&text)
}

#[uniffi::export]
pub fn twofa_decode_encrypted_backup_json(document_json: String, password: String) -> String {
    crate::facade::twofa_decode_encrypted_backup(&document_json, &password)
}

#[uniffi::export]
pub fn twofa_encode_encrypted_backup_json(payload_json: String, password: String) -> String {
    crate::facade::twofa_encode_encrypted_backup(&payload_json, &password)
}

#[uniffi::export]
pub fn twofa_build_webdav_conflicts_json(
    local_snapshot_json: String,
    remote_snapshot_json: String,
    last_sync_json: String,
) -> String {
    crate::facade::twofa_build_webdav_conflicts(
        &local_snapshot_json,
        &remote_snapshot_json,
        &last_sync_json,
    )
}

#[uniffi::export]
pub fn twofa_merge_webdav_snapshot_json(
    local_snapshot_json: String,
    remote_snapshot_json: String,
    decisions_json: String,
) -> String {
    crate::facade::twofa_merge_webdav_snapshot(
        &local_snapshot_json,
        &remote_snapshot_json,
        &decisions_json,
    )
}

#[uniffi::export]
pub fn twofa_normalize_webdav_root_url_json(raw_url: String) -> String {
    crate::facade::twofa_normalize_webdav_root_url(&raw_url)
}

#[uniffi::export]
pub fn twofa_append_webdav_path_json(root_url: String, child: String) -> String {
    crate::facade::twofa_append_webdav_path(&root_url, &child)
}

#[uniffi::export]
pub fn twofa_create_webdav_manifest_json(
    device_id: String,
    app_version: String,
    account_count: u64,
    vault_login_count: u64,
    updated_at_epoch_seconds: u64,
) -> String {
    crate::facade::twofa_create_webdav_manifest(
        &device_id,
        &app_version,
        account_count,
        vault_login_count,
        updated_at_epoch_seconds,
    )
}

#[uniffi::export]
pub fn twofa_webdav_policy_json() -> String {
    crate::facade::twofa_webdav_policy()
}

#[uniffi::export]
pub fn twofa_webdav_cutoffs_json(now_epoch_seconds: u64) -> String {
    crate::facade::twofa_webdav_cutoffs(now_epoch_seconds)
}

#[uniffi::export]
pub fn twofa_sync_operation_label_json(operation: String) -> String {
    crate::facade::twofa_sync_operation_label_json(&operation)
}

#[uniffi::export]
pub fn twofa_plan_otp_import_json(
    existing_accounts_json: String,
    imported_accounts_json: String,
    overwrite_existing: bool,
    preserve_imported_state: bool,
    now_epoch_seconds: u64,
) -> String {
    crate::facade::twofa_plan_otp_import(
        &existing_accounts_json,
        &imported_accounts_json,
        overwrite_existing,
        preserve_imported_state,
        now_epoch_seconds,
    )
}
