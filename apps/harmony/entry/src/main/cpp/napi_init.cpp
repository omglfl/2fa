#include <napi/native_api.h>

napi_value GenerateOtp(napi_env env, napi_callback_info info);
napi_value SecondsRemaining(napi_env env, napi_callback_info info);
napi_value ParseOtpAuthUri(napi_env env, napi_callback_info info);
napi_value FormatOtpAuthUri(napi_env env, napi_callback_info info);
napi_value ParseGoogleMigration(napi_env env, napi_callback_info info);
napi_value DecodePlaintextImport(napi_env env, napi_callback_info info);
napi_value DecodeEncryptedBackup(napi_env env, napi_callback_info info);
napi_value EncodeEncryptedBackup(napi_env env, napi_callback_info info);
napi_value BuildWebDavConflicts(napi_env env, napi_callback_info info);
napi_value MergeWebDavSnapshot(napi_env env, napi_callback_info info);
napi_value NormalizeWebDavRootUrl(napi_env env, napi_callback_info info);
napi_value AppendWebDavPath(napi_env env, napi_callback_info info);
napi_value CreateWebDavManifest(napi_env env, napi_callback_info info);
napi_value WebDavPolicy(napi_env env, napi_callback_info info);
napi_value WebDavCutoffs(napi_env env, napi_callback_info info);
napi_value SyncOperationLabel(napi_env env, napi_callback_info info);
napi_value PlanOtpImport(napi_env env, napi_callback_info info);

static napi_value Init(napi_env env, napi_value exports) {
    napi_property_descriptor properties[] = {
        { "generateOtp", nullptr, GenerateOtp, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "secondsRemaining", nullptr, SecondsRemaining, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "parseOtpAuthUri", nullptr, ParseOtpAuthUri, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "formatOtpAuthUri", nullptr, FormatOtpAuthUri, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "parseGoogleMigration", nullptr, ParseGoogleMigration, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "decodePlaintextImport", nullptr, DecodePlaintextImport, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "decodeEncryptedBackup", nullptr, DecodeEncryptedBackup, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "encodeEncryptedBackup", nullptr, EncodeEncryptedBackup, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "buildWebDavConflicts", nullptr, BuildWebDavConflicts, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "mergeWebDavSnapshot", nullptr, MergeWebDavSnapshot, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "normalizeWebDavRootUrl", nullptr, NormalizeWebDavRootUrl, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "appendWebDavPath", nullptr, AppendWebDavPath, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "createWebDavManifest", nullptr, CreateWebDavManifest, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "webDavPolicy", nullptr, WebDavPolicy, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "webDavCutoffs", nullptr, WebDavCutoffs, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "syncOperationLabel", nullptr, SyncOperationLabel, nullptr, nullptr, nullptr, napi_default, nullptr },
        { "planOtpImport", nullptr, PlanOtpImport, nullptr, nullptr, nullptr, napi_default, nullptr },
    };
    napi_define_properties(env, exports, sizeof(properties) / sizeof(properties[0]), properties);
    return exports;
}

NAPI_MODULE(twofa_rust, Init)
