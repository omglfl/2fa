#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

char *twofa_generate_otp_c(const char *account_json, uint64_t epoch_seconds);
char *twofa_seconds_remaining_c(const char *account_json, uint64_t epoch_seconds);
char *twofa_parse_otpauth_uri_c(const char *uri);
char *twofa_format_otpauth_uri_c(const char *account_json);
char *twofa_parse_google_migration_c(const char *uri);
char *twofa_decode_encrypted_backup_c(const char *document_json, const char *password);
char *twofa_encode_encrypted_backup_c(const char *payload_json, const char *password);
void twofa_string_free(char *value);

#ifdef __cplusplus
}
#endif
