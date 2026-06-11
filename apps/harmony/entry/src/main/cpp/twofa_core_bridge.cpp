#include "twofa_core.h"

#include <napi/native_api.h>

#include <cstdint>
#include <string>
#include <vector>

namespace {

napi_value Undefined(napi_env env) {
    napi_value value = nullptr;
    napi_get_undefined(env, &value);
    return value;
}

napi_value ThrowError(napi_env env, const char *message) {
    napi_throw_error(env, nullptr, message);
    return Undefined(env);
}

bool ReadStringArg(napi_env env, napi_value value, std::string *output) {
    size_t size = 0;
    napi_status status = napi_get_value_string_utf8(env, value, nullptr, 0, &size);
    if (status != napi_ok) {
        napi_throw_error(env, nullptr, "accountJson 必须是字符串。");
        return false;
    }
    std::vector<char> buffer(size + 1);
    status = napi_get_value_string_utf8(env, value, buffer.data(), buffer.size(), &size);
    if (status != napi_ok) {
        napi_throw_error(env, nullptr, "读取 accountJson 失败。");
        return false;
    }
    output->assign(buffer.data(), size);
    return true;
}

bool ReadEpochSecondsArg(napi_env env, napi_value value, uint64_t *output) {
    double epochSeconds = 0;
    napi_status status = napi_get_value_double(env, value, &epochSeconds);
    if (status != napi_ok || epochSeconds < 0) {
        napi_throw_error(env, nullptr, "epochSeconds 必须是非负数字。");
        return false;
    }
    *output = static_cast<uint64_t>(epochSeconds);
    return true;
}

bool ReadBoolArg(napi_env env, napi_value value, bool *output) {
    bool result = false;
    napi_status status = napi_get_value_bool(env, value, &result);
    if (status != napi_ok) {
        napi_throw_error(env, nullptr, "Rust bool 参数必须是布尔值。");
        return false;
    }
    *output = result;
    return true;
}

napi_value CreateStringResult(napi_env env, char *rustResult, const char *context) {
    if (rustResult == nullptr) {
        return ThrowError(env, context);
    }

    std::string resultText(rustResult);
    twofa_string_free(rustResult);

    napi_value result = nullptr;
    napi_status status = napi_create_string_utf8(env, resultText.c_str(), resultText.size(), &result);
    if (status != napi_ok) {
        return ThrowError(env, "创建 Rust 返回值失败。");
    }
    return result;
}

napi_value CallRustNoArgs(
    napi_env env,
    napi_callback_info info,
    char *(*rustFunction)()
) {
    size_t argc = 0;
    napi_status status = napi_get_cb_info(env, info, &argc, nullptr, nullptr, nullptr);
    if (status != napi_ok) {
        return ThrowError(env, "Rust 无参接口读取参数失败。");
    }

    return CreateStringResult(env, rustFunction(), "Rust 无参接口返回空结果。");
}

napi_value CallRust(
    napi_env env,
    napi_callback_info info,
    char *(*rustFunction)(const char *, uint64_t)
) {
    size_t argc = 2;
    napi_value args[2] = { nullptr, nullptr };
    napi_status status = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (status != napi_ok || argc < 2) {
        return ThrowError(env, "Rust OTP 接口需要 accountJson 和 epochSeconds。");
    }

    std::string accountJson;
    uint64_t epochSeconds = 0;
    if (!ReadStringArg(env, args[0], &accountJson) || !ReadEpochSecondsArg(env, args[1], &epochSeconds)) {
        return Undefined(env);
    }

    return CreateStringResult(env, rustFunction(accountJson.c_str(), epochSeconds), "Rust OTP 接口返回空结果。");
}

napi_value CallRustString(
    napi_env env,
    napi_callback_info info,
    char *(*rustFunction)(const char *)
) {
    size_t argc = 1;
    napi_value args[1] = { nullptr };
    napi_status status = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (status != napi_ok || argc < 1) {
        return ThrowError(env, "Rust 字符串接口需要一个字符串参数。");
    }

    std::string input;
    if (!ReadStringArg(env, args[0], &input)) {
        return Undefined(env);
    }

    return CreateStringResult(env, rustFunction(input.c_str()), "Rust 字符串接口返回空结果。");
}

napi_value CallRustTwoStrings(
    napi_env env,
    napi_callback_info info,
    char *(*rustFunction)(const char *, const char *)
) {
    size_t argc = 2;
    napi_value args[2] = { nullptr, nullptr };
    napi_status status = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (status != napi_ok || argc < 2) {
        return ThrowError(env, "Rust 双字符串接口需要两个字符串参数。");
    }

    std::string first;
    std::string second;
    if (!ReadStringArg(env, args[0], &first) || !ReadStringArg(env, args[1], &second)) {
        return Undefined(env);
    }

    return CreateStringResult(env, rustFunction(first.c_str(), second.c_str()), "Rust 双字符串接口返回空结果。");
}

napi_value CallRustThreeStrings(
    napi_env env,
    napi_callback_info info,
    char *(*rustFunction)(const char *, const char *, const char *)
) {
    size_t argc = 3;
    napi_value args[3] = { nullptr, nullptr, nullptr };
    napi_status status = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (status != napi_ok || argc < 3) {
        return ThrowError(env, "Rust 三字符串接口需要三个字符串参数。");
    }

    std::string first;
    std::string second;
    std::string third;
    if (!ReadStringArg(env, args[0], &first) ||
        !ReadStringArg(env, args[1], &second) ||
        !ReadStringArg(env, args[2], &third)) {
        return Undefined(env);
    }

    return CreateStringResult(
        env,
        rustFunction(first.c_str(), second.c_str(), third.c_str()),
        "Rust 三字符串接口返回空结果。"
    );
}

napi_value CallRustNumber(
    napi_env env,
    napi_callback_info info,
    char *(*rustFunction)(uint64_t)
) {
    size_t argc = 1;
    napi_value args[1] = { nullptr };
    napi_status status = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (status != napi_ok || argc < 1) {
        return ThrowError(env, "Rust 数字接口需要一个数字参数。");
    }

    uint64_t value = 0;
    if (!ReadEpochSecondsArg(env, args[0], &value)) {
        return Undefined(env);
    }

    return CreateStringResult(env, rustFunction(value), "Rust 数字接口返回空结果。");
}

} // namespace

napi_value GenerateOtp(napi_env env, napi_callback_info info) {
    return CallRust(env, info, twofa_generate_otp_c);
}

napi_value SecondsRemaining(napi_env env, napi_callback_info info) {
    return CallRust(env, info, twofa_seconds_remaining_c);
}

napi_value ParseOtpAuthUri(napi_env env, napi_callback_info info) {
    return CallRustString(env, info, twofa_parse_otpauth_uri_c);
}

napi_value FormatOtpAuthUri(napi_env env, napi_callback_info info) {
    return CallRustString(env, info, twofa_format_otpauth_uri_c);
}

napi_value ParseGoogleMigration(napi_env env, napi_callback_info info) {
    return CallRustString(env, info, twofa_parse_google_migration_c);
}

napi_value DecodePlaintextImport(napi_env env, napi_callback_info info) {
    return CallRustString(env, info, twofa_decode_plaintext_import_c);
}

napi_value DecodeEncryptedBackup(napi_env env, napi_callback_info info) {
    return CallRustTwoStrings(env, info, twofa_decode_encrypted_backup_c);
}

napi_value EncodeEncryptedBackup(napi_env env, napi_callback_info info) {
    return CallRustTwoStrings(env, info, twofa_encode_encrypted_backup_c);
}

napi_value BuildWebDavConflicts(napi_env env, napi_callback_info info) {
    return CallRustThreeStrings(env, info, twofa_build_webdav_conflicts_c);
}

napi_value MergeWebDavSnapshot(napi_env env, napi_callback_info info) {
    return CallRustThreeStrings(env, info, twofa_merge_webdav_snapshot_c);
}

napi_value NormalizeWebDavRootUrl(napi_env env, napi_callback_info info) {
    return CallRustString(env, info, twofa_normalize_webdav_root_url_c);
}

napi_value AppendWebDavPath(napi_env env, napi_callback_info info) {
    return CallRustTwoStrings(env, info, twofa_append_webdav_path_c);
}

napi_value CreateWebDavManifest(napi_env env, napi_callback_info info) {
    size_t argc = 5;
    napi_value args[5] = { nullptr, nullptr, nullptr, nullptr, nullptr };
    napi_status status = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (status != napi_ok || argc < 5) {
        return ThrowError(env, "Rust WebDAV manifest 接口需要五个参数。");
    }

    std::string deviceId;
    std::string appVersion;
    uint64_t accountCount = 0;
    uint64_t vaultLoginCount = 0;
    uint64_t updatedAtEpochSeconds = 0;
    if (!ReadStringArg(env, args[0], &deviceId) ||
        !ReadStringArg(env, args[1], &appVersion) ||
        !ReadEpochSecondsArg(env, args[2], &accountCount) ||
        !ReadEpochSecondsArg(env, args[3], &vaultLoginCount) ||
        !ReadEpochSecondsArg(env, args[4], &updatedAtEpochSeconds)) {
        return Undefined(env);
    }

    return CreateStringResult(
        env,
        twofa_create_webdav_manifest_c(
            deviceId.c_str(),
            appVersion.c_str(),
            accountCount,
            vaultLoginCount,
            updatedAtEpochSeconds
        ),
        "Rust WebDAV manifest 接口返回空结果。"
    );
}

napi_value WebDavPolicy(napi_env env, napi_callback_info info) {
    return CallRustNoArgs(env, info, twofa_webdav_policy_c);
}

napi_value WebDavCutoffs(napi_env env, napi_callback_info info) {
    return CallRustNumber(env, info, twofa_webdav_cutoffs_c);
}

napi_value SyncOperationLabel(napi_env env, napi_callback_info info) {
    return CallRustString(env, info, twofa_sync_operation_label_c);
}

napi_value PlanOtpImport(napi_env env, napi_callback_info info) {
    size_t argc = 5;
    napi_value args[5] = { nullptr, nullptr, nullptr, nullptr, nullptr };
    napi_status status = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (status != napi_ok || argc < 5) {
        return ThrowError(env, "Rust OTP 导入规划接口需要五个参数。");
    }

    std::string existingAccountsJson;
    std::string importedAccountsJson;
    bool overwriteExisting = false;
    bool preserveImportedState = false;
    uint64_t nowEpochSeconds = 0;
    if (!ReadStringArg(env, args[0], &existingAccountsJson) ||
        !ReadStringArg(env, args[1], &importedAccountsJson) ||
        !ReadBoolArg(env, args[2], &overwriteExisting) ||
        !ReadBoolArg(env, args[3], &preserveImportedState) ||
        !ReadEpochSecondsArg(env, args[4], &nowEpochSeconds)) {
        return Undefined(env);
    }

    return CreateStringResult(
        env,
        twofa_plan_otp_import_c(
            existingAccountsJson.c_str(),
            importedAccountsJson.c_str(),
            overwriteExisting,
            preserveImportedState,
            nowEpochSeconds
        ),
        "Rust OTP 导入规划接口返回空结果。"
    );
}
