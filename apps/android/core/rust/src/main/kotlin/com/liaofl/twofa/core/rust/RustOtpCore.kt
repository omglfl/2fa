package com.liaofl.twofa.core.rust

import com.liaofl.twofa.core.totp.Base32
import com.liaofl.twofa.core.totp.TotpAccount
import org.json.JSONObject
import java.time.Instant
import uniffi.twofa_core.twofaGenerateOtpJson
import uniffi.twofa_core.twofaSecondsRemainingJson

object RustOtpCore {
    fun currentCodeOrNull(account: TotpAccount, unixTimeSeconds: Long): String? =
        runCatching { currentCode(account, unixTimeSeconds) }.getOrNull()

    fun secondsRemainingOrNull(account: TotpAccount, unixTimeSeconds: Long): Int? =
        runCatching { secondsRemaining(account, unixTimeSeconds) }.getOrNull()

    fun currentCode(account: TotpAccount, unixTimeSeconds: Long): String {
        val result = JSONObject(
            twofaGenerateOtpJson(
                accountJson = account.toRustJson(),
                epochSeconds = unixTimeSeconds.toULong(),
            ),
        )
        return result.requireOkValue().getString("code")
    }

    fun secondsRemaining(account: TotpAccount, unixTimeSeconds: Long): Int {
        val result = JSONObject(
            twofaSecondsRemainingJson(
                accountJson = account.toRustJson(),
                epochSeconds = unixTimeSeconds.toULong(),
            ),
        )
        return result.requireOkValue().getInt("seconds_remaining")
    }

    private fun TotpAccount.toRustJson(): String =
        JSONObject()
            .put("id", id)
            .put("issuer", issuer)
            .put("account_name", accountName)
            .put("secret_base32", Base32.encode(secret).trimEnd('='))
            .put("token_type", type.name)
            .put("algorithm", algorithm.name)
            .put("digits", digits)
            .put("period_seconds", periodSeconds)
            .put("counter", counter)
            .put("favorite", favorite)
            .put("sort_index", sortIndex)
            .put("created_at", Instant.ofEpochSecond(createdAtEpochSeconds).toString())
            .put("updated_at", Instant.ofEpochSecond(updatedAtEpochSeconds).toString())
            .toString()

    private fun JSONObject.requireOkValue(): JSONObject {
        if (optBoolean("ok")) {
            return getJSONObject("value")
        }
        val error = optJSONObject("error")?.optString("code").orEmpty()
        throw IllegalArgumentException(error.ifBlank { "rust_core_error" })
    }
}
