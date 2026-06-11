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

    char *rustResult = rustFunction(accountJson.c_str(), epochSeconds);
    if (rustResult == nullptr) {
        return ThrowError(env, "Rust OTP 接口返回空结果。");
    }

    std::string resultText(rustResult);
    twofa_string_free(rustResult);

    napi_value result = nullptr;
    status = napi_create_string_utf8(env, resultText.c_str(), resultText.size(), &result);
    if (status != napi_ok) {
        return ThrowError(env, "创建 Rust OTP 返回值失败。");
    }
    return result;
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

    char *rustResult = rustFunction(input.c_str());
    if (rustResult == nullptr) {
        return ThrowError(env, "Rust 字符串接口返回空结果。");
    }

    std::string resultText(rustResult);
    twofa_string_free(rustResult);

    napi_value result = nullptr;
    status = napi_create_string_utf8(env, resultText.c_str(), resultText.size(), &result);
    if (status != napi_ok) {
        return ThrowError(env, "创建 Rust 字符串返回值失败。");
    }
    return result;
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

    char *rustResult = rustFunction(first.c_str(), second.c_str());
    if (rustResult == nullptr) {
        return ThrowError(env, "Rust 双字符串接口返回空结果。");
    }

    std::string resultText(rustResult);
    twofa_string_free(rustResult);

    napi_value result = nullptr;
    status = napi_create_string_utf8(env, resultText.c_str(), resultText.size(), &result);
    if (status != napi_ok) {
        return ThrowError(env, "创建 Rust 双字符串返回值失败。");
    }
    return result;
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

napi_value DecodeEncryptedBackup(napi_env env, napi_callback_info info) {
    return CallRustTwoStrings(env, info, twofa_decode_encrypted_backup_c);
}

napi_value EncodeEncryptedBackup(napi_env env, napi_callback_info info) {
    return CallRustTwoStrings(env, info, twofa_encode_encrypted_backup_c);
}
