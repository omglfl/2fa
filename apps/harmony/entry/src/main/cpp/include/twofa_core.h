#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

char *twofa_generate_otp_c(const char *account_json, uint64_t epoch_seconds);
char *twofa_seconds_remaining_c(const char *account_json, uint64_t epoch_seconds);
char *twofa_parse_otpauth_uri_c(const char *uri);
char *twofa_format_otpauth_uri_c(const char *account_json);
char *twofa_parse_google_migration_c(const char *uri);
char *twofa_decode_plaintext_import_c(const char *text);
char *twofa_decode_encrypted_backup_c(const char *document_json, const char *password);
char *twofa_encode_encrypted_backup_c(const char *payload_json, const char *password);
char *twofa_build_webdav_conflicts_c(
    const char *local_snapshot_json,
    const char *remote_snapshot_json,
    const char *last_sync_json
);
char *twofa_merge_webdav_snapshot_c(
    const char *local_snapshot_json,
    const char *remote_snapshot_json,
    const char *decisions_json
);
char *twofa_normalize_webdav_root_url_c(const char *raw_url);
char *twofa_append_webdav_path_c(const char *root_url, const char *child);
char *twofa_create_webdav_manifest_c(
    const char *device_id,
    const char *app_version,
    uint64_t account_count,
    uint64_t vault_login_count,
    uint64_t updated_at_epoch_seconds
);
char *twofa_webdav_policy_c();
char *twofa_webdav_cutoffs_c(uint64_t now_epoch_seconds);
char *twofa_sync_operation_label_c(const char *operation);
char *twofa_plan_otp_import_c(
    const char *existing_accounts_json,
    const char *imported_accounts_json,
    bool overwrite_existing,
    bool preserve_imported_state,
    uint64_t now_epoch_seconds
);
void twofa_string_free(char *value);

#ifdef __cplusplus
}
#endif
