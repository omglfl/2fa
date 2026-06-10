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
