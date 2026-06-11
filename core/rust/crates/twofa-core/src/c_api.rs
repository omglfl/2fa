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
