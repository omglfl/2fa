use std::ffi::{CStr, CString};
use std::os::raw::c_char;

#[no_mangle]
/// # Safety
///
/// `account_json` must be a valid, NUL-terminated UTF-8 C string for the duration of this call.
/// The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_generate_otp_c(
    account_json: *const c_char,
    epoch_seconds: u64,
) -> *mut c_char {
    match c_string(account_json) {
        Ok(account_json) => into_raw_string(crate::facade::twofa_generate_otp(
            account_json,
            epoch_seconds,
        )),
        Err(code) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `account_json` must be a valid, NUL-terminated UTF-8 C string for the duration of this call.
/// The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_seconds_remaining_c(
    account_json: *const c_char,
    epoch_seconds: u64,
) -> *mut c_char {
    match c_string(account_json) {
        Ok(account_json) => into_raw_string(crate::facade::twofa_seconds_remaining(
            account_json,
            epoch_seconds,
        )),
        Err(code) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `uri` must be a valid, NUL-terminated UTF-8 C string for the duration of this call.
/// The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_parse_otpauth_uri_c(uri: *const c_char) -> *mut c_char {
    match c_string(uri) {
        Ok(uri) => into_raw_string(crate::facade::twofa_parse_otpauth_uri(uri)),
        Err(code) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `account_json` must be a valid, NUL-terminated UTF-8 C string for the duration of this call.
/// The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_format_otpauth_uri_c(account_json: *const c_char) -> *mut c_char {
    match c_string(account_json) {
        Ok(account_json) => into_raw_string(crate::facade::twofa_format_otpauth_uri(account_json)),
        Err(code) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `uri` must be a valid, NUL-terminated UTF-8 C string for the duration of this call.
/// The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_parse_google_migration_c(uri: *const c_char) -> *mut c_char {
    match c_string(uri) {
        Ok(uri) => into_raw_string(crate::facade::twofa_parse_google_migration(uri)),
        Err(code) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `text` must be a valid, NUL-terminated UTF-8 C string for the duration of this call.
/// The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_decode_plaintext_import_c(text: *const c_char) -> *mut c_char {
    match c_string(text) {
        Ok(text) => into_raw_string(crate::facade::twofa_decode_plaintext_import(text)),
        Err(code) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `document_json` and `password` must be valid, NUL-terminated UTF-8 C strings for the duration
/// of this call. The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_decode_encrypted_backup_c(
    document_json: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    match (c_string(document_json), c_string(password)) {
        (Ok(document_json), Ok(password)) => into_raw_string(
            crate::facade::twofa_decode_encrypted_backup(document_json, password),
        ),
        (Err(code), _) | (_, Err(code)) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `payload_json` and `password` must be valid, NUL-terminated UTF-8 C strings for the duration
/// of this call. The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_encode_encrypted_backup_c(
    payload_json: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    match (c_string(payload_json), c_string(password)) {
        (Ok(payload_json), Ok(password)) => into_raw_string(
            crate::facade::twofa_encode_encrypted_backup(payload_json, password),
        ),
        (Err(code), _) | (_, Err(code)) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `local_snapshot_json`, `remote_snapshot_json` and `last_sync_json` must be valid,
/// NUL-terminated UTF-8 C strings for the duration of this call. The returned pointer must be
/// released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_build_webdav_conflicts_c(
    local_snapshot_json: *const c_char,
    remote_snapshot_json: *const c_char,
    last_sync_json: *const c_char,
) -> *mut c_char {
    match (
        c_string(local_snapshot_json),
        c_string(remote_snapshot_json),
        c_string(last_sync_json),
    ) {
        (Ok(local_snapshot_json), Ok(remote_snapshot_json), Ok(last_sync_json)) => {
            into_raw_string(crate::facade::twofa_build_webdav_conflicts(
                local_snapshot_json,
                remote_snapshot_json,
                last_sync_json,
            ))
        }
        (Err(code), _, _) | (_, Err(code), _) | (_, _, Err(code)) => {
            into_raw_string(error_json(code))
        }
    }
}

#[no_mangle]
/// # Safety
///
/// `local_snapshot_json`, `remote_snapshot_json` and `decisions_json` must be valid,
/// NUL-terminated UTF-8 C strings for the duration of this call. The returned pointer must be
/// released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_merge_webdav_snapshot_c(
    local_snapshot_json: *const c_char,
    remote_snapshot_json: *const c_char,
    decisions_json: *const c_char,
) -> *mut c_char {
    match (
        c_string(local_snapshot_json),
        c_string(remote_snapshot_json),
        c_string(decisions_json),
    ) {
        (Ok(local_snapshot_json), Ok(remote_snapshot_json), Ok(decisions_json)) => {
            into_raw_string(crate::facade::twofa_merge_webdav_snapshot(
                local_snapshot_json,
                remote_snapshot_json,
                decisions_json,
            ))
        }
        (Err(code), _, _) | (_, Err(code), _) | (_, _, Err(code)) => {
            into_raw_string(error_json(code))
        }
    }
}

#[no_mangle]
/// # Safety
///
/// `raw_url` must be a valid, NUL-terminated UTF-8 C string for the duration of this call.
/// The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_normalize_webdav_root_url_c(raw_url: *const c_char) -> *mut c_char {
    match c_string(raw_url) {
        Ok(raw_url) => into_raw_string(crate::facade::twofa_normalize_webdav_root_url(raw_url)),
        Err(code) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `root_url` and `child` must be valid, NUL-terminated UTF-8 C strings for the duration of this
/// call. The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_append_webdav_path_c(
    root_url: *const c_char,
    child: *const c_char,
) -> *mut c_char {
    match (c_string(root_url), c_string(child)) {
        (Ok(root_url), Ok(child)) => {
            into_raw_string(crate::facade::twofa_append_webdav_path(root_url, child))
        }
        (Err(code), _) | (_, Err(code)) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `device_id` and `app_version` must be valid, NUL-terminated UTF-8 C strings for the duration of
/// this call. The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_create_webdav_manifest_c(
    device_id: *const c_char,
    app_version: *const c_char,
    account_count: u64,
    vault_login_count: u64,
    updated_at_epoch_seconds: u64,
) -> *mut c_char {
    match (c_string(device_id), c_string(app_version)) {
        (Ok(device_id), Ok(app_version)) => {
            into_raw_string(crate::facade::twofa_create_webdav_manifest(
                device_id,
                app_version,
                account_count,
                vault_login_count,
                updated_at_epoch_seconds,
            ))
        }
        (Err(code), _) | (_, Err(code)) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_webdav_policy_c() -> *mut c_char {
    into_raw_string(crate::facade::twofa_webdav_policy())
}

#[no_mangle]
/// # Safety
///
/// The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_webdav_cutoffs_c(now_epoch_seconds: u64) -> *mut c_char {
    into_raw_string(crate::facade::twofa_webdav_cutoffs(now_epoch_seconds))
}

#[no_mangle]
/// # Safety
///
/// `operation` must be a valid, NUL-terminated UTF-8 C string for the duration of this call.
/// The returned pointer must be released with `twofa_string_free`.
pub unsafe extern "C" fn twofa_sync_operation_label_c(operation: *const c_char) -> *mut c_char {
    match c_string(operation) {
        Ok(operation) => into_raw_string(crate::facade::twofa_sync_operation_label_json(operation)),
        Err(code) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `existing_accounts_json` and `imported_accounts_json` must be valid, NUL-terminated UTF-8 C
/// strings for the duration of this call. The returned pointer must be released with
/// `twofa_string_free`.
pub unsafe extern "C" fn twofa_plan_otp_import_c(
    existing_accounts_json: *const c_char,
    imported_accounts_json: *const c_char,
    overwrite_existing: bool,
    preserve_imported_state: bool,
    now_epoch_seconds: u64,
) -> *mut c_char {
    match (
        c_string(existing_accounts_json),
        c_string(imported_accounts_json),
    ) {
        (Ok(existing_accounts_json), Ok(imported_accounts_json)) => {
            into_raw_string(crate::facade::twofa_plan_otp_import(
                existing_accounts_json,
                imported_accounts_json,
                overwrite_existing,
                preserve_imported_state,
                now_epoch_seconds,
            ))
        }
        (Err(code), _) | (_, Err(code)) => into_raw_string(error_json(code)),
    }
}

#[no_mangle]
/// # Safety
///
/// `value` must be a pointer returned by this crate's C API and must not be freed more than once.
pub unsafe extern "C" fn twofa_string_free(value: *mut c_char) {
    if !value.is_null() {
        drop(CString::from_raw(value));
    }
}

unsafe fn c_string<'a>(value: *const c_char) -> Result<&'a str, &'static str> {
    if value.is_null() {
        return Err("null_c_string");
    }
    CStr::from_ptr(value)
        .to_str()
        .map_err(|_| "invalid_utf8_c_string")
}

fn into_raw_string(value: String) -> *mut c_char {
    let sanitized = value.replace('\0', "");
    match CString::new(sanitized) {
        Ok(value) => value.into_raw(),
        Err(_) => CString::new(error_json("invalid_c_string_output"))
            .expect("static error JSON must not contain NUL")
            .into_raw(),
    }
}

fn error_json(code: &str) -> String {
    format!(r#"{{"ok":false,"error":{{"code":"{code}","message_key":"{code}"}}}}"#)
}
