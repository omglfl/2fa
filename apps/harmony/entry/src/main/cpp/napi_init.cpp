#include <napi/native_api.h>

napi_value GenerateOtp(napi_env env, napi_callback_info info);
napi_value SecondsRemaining(napi_env env, napi_callback_info info);
napi_value ParseOtpAuthUri(napi_env env, napi_callback_info info);
napi_value FormatOtpAuthUri(napi_env env, napi_callback_info info);
napi_value ParseGoogleMigration(napi_env env, napi_callback_info info);
napi_value DecodeEncryptedBackup(napi_env env, napi_callback_info info);
napi_value EncodeEncryptedBackup(napi_env env, napi_callback_info info);

static napi_value Init(napi_env env, napi_value exports) {
    napi_property_descriptor properties[] = {
        { "generateOtp", nullptr, GenerateOtp, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "secondsRemaining", nullptr, SecondsRemaining, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "parseOtpAuthUri", nullptr, ParseOtpAuthUri, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "formatOtpAuthUri", nullptr, FormatOtpAuthUri, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "parseGoogleMigration", nullptr, ParseGoogleMigration, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "decodeEncryptedBackup", nullptr, DecodeEncryptedBackup, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "encodeEncryptedBackup", nullptr, EncodeEncryptedBackup, nullptr, nullptr, nullptr, napi_default, nullptr },
    };
    napi_define_properties(env, exports, sizeof(properties) / sizeof(properties[0]), properties);
    return exports;
}

NAPI_MODULE(twofa_rust, Init)
