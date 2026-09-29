pub mod account;
pub mod backup;
pub mod base32;
pub mod c_api;
pub mod error;
pub mod facade;
pub mod ffi;
pub mod google_migration;
pub mod hotp;
pub mod import;
mod local_import;
pub mod model;
pub mod otpauth_uri;
pub mod steam;
pub mod sync;
pub mod totp;
pub mod webdav;

pub use account::{generate_account_code, seconds_remaining};
pub use backup::{
    decode_otpauth_text, decode_plaintext_backup_accounts, decode_twofas_json,
    decode_webdav_plaintext_backup, decrypt_accounts_backup, decrypt_backup_payload_value,
    decrypt_webdav_sync_backup, detect_backup_import_format, encrypt_accounts_backup,
    encrypt_backup_payload_value, encrypt_webdav_sync_backup, export_otpauth_text,
    export_plaintext_backup_accounts, export_webdav_plaintext_backup, import_backup_accounts,
    parse_otp_import_value, BackupImportFormat,
};
pub use base32::{decode_base32, encode_base32};
pub use error::{CoreError, CoreResult};
pub use facade::{
    twofa_append_webdav_path, twofa_build_webdav_conflicts, twofa_create_webdav_manifest,
    twofa_decode_encrypted_backup, twofa_decode_plaintext_import, twofa_encode_encrypted_backup,
    twofa_format_otpauth_uri, twofa_generate_otp, twofa_merge_webdav_snapshot,
    twofa_normalize_webdav_root_url, twofa_parse_google_migration, twofa_parse_otpauth_uri,
    twofa_plan_otp_import, twofa_seconds_remaining, twofa_sync_operation_label_json,
    twofa_webdav_cutoffs, twofa_webdav_policy,
};
pub use google_migration::parse_google_authenticator_migration_uri;
pub use hotp::{generate_hotp, generate_hotp_truncated_integer};
pub use import::{deduplication_key, plan_otp_import, OtpImportPlan};
pub use model::{
    DeletedOtpTombstone, DeletedVaultTombstone, OtpAccount, OtpAccountInput, OtpAccountMetadata,
    OtpAlgorithm, OtpType, VaultGroup, VaultGroupUrl, VaultLogin, VaultSyncSnapshot,
    VaultTombstoneType, WebDavSyncSnapshot,
};
pub use otpauth_uri::{format_otpauth_uri, parse_otpauth_uri};
pub use steam::generate_steam_otp;
pub use sync::{
    build_webdav_conflicts, merge_webdav_snapshots, WebDavConflictChoice, WebDavConflictItem,
    WebDavConflictSelection, WebDavConflictType, WebDavMergeResult,
};
pub use totp::generate_totp;
pub use webdav::{
    append_webdav_path, create_webdav_manifest, is_sync_outbox_expired, normalize_webdav_root_url,
    sync_operation_label, tombstone_cutoff_epoch_seconds, trash_cutoff_epoch_seconds,
    OUTBOX_RETRY_SECONDS, TOMBSTONE_RETENTION_SECONDS, TRASH_RETENTION_SECONDS,
};

uniffi::setup_scaffolding!();
