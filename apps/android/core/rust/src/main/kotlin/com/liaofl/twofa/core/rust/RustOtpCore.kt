package com.liaofl.twofa.core.rust

import com.liaofl.twofa.core.totp.Base32
import com.liaofl.twofa.core.totp.OtpType
import com.liaofl.twofa.core.totp.TotpAccount
import com.liaofl.twofa.core.totp.TotpAlgorithm
import org.json.JSONObject
import java.time.Instant
import java.util.UUID
import uniffi.twofa_core.twofaBuildWebdavConflictsJson
import uniffi.twofa_core.twofaDecodeEncryptedBackupJson
import uniffi.twofa_core.twofaDecodePlaintextImportJson
import uniffi.twofa_core.twofaEncodeEncryptedBackupJson
import uniffi.twofa_core.twofaFormatOtpauthUriJson
import uniffi.twofa_core.twofaGenerateOtpJson
import uniffi.twofa_core.twofaMergeWebdavSnapshotJson
import uniffi.twofa_core.twofaSecondsRemainingJson

object RustOtpCore {
    fun currentCodeOrNull(account: TotpAccount, unixTimeSeconds: Long): String? =
        runCatching { currentCode(account, unixTimeSeconds) }.getOrNull()

    fun secondsRemainingOrNull(account: TotpAccount, unixTimeSeconds: Long): Int? =
        runCatching { secondsRemaining(account, unixTimeSeconds) }.getOrNull()

    fun formatOtpAuthUriOrNull(account: TotpAccount): String? =
        runCatching { formatOtpAuthUri(account) }.getOrNull()

    fun parseOtpImportOrNull(text: String): List<TotpAccount>? =
        decodePlaintextImportOrNull(text, "OTPAUTH_TEXT")

    fun decodePlaintextJsonAccountsOrNull(text: String): List<TotpAccount>? =
        decodePlaintextImportOrNull(text, "PLAINTEXT_JSON")

    fun decodeTwoFasAccountsOrNull(text: String): List<TotpAccount>? =
        decodePlaintextImportOrNull(text, "TWOFAS_JSON")

    fun encodeEncryptedBackupOrNull(payload: JSONObject, password: String): String? =
        runCatching {
            val result = JSONObject(
                twofaEncodeEncryptedBackupJson(
                    payloadJson = payload.toString(),
                    password = password,
                ),
            )
            result.requireOkValue().getJSONObject("document").toString(2)
        }.getOrNull()

    fun decodeEncryptedPayloadOrNull(documentJson: String, password: String): JSONObject? =
        runCatching {
            val result = JSONObject(
                twofaDecodeEncryptedBackupJson(
                    documentJson = documentJson,
                    password = password,
                ),
            )
            result.requireOkValue().getJSONObject("payload")
        }.getOrNull()

    fun buildWebDavConflictsJsonOrNull(
        localSnapshotPayload: JSONObject,
        remoteSnapshotPayload: JSONObject,
        lastSyncedAtEpochSeconds: Long?,
    ): JSONObject? =
        runCatching {
            val result = JSONObject(
                twofaBuildWebdavConflictsJson(
                    localSnapshotJson = localSnapshotPayload.toString(),
                    remoteSnapshotJson = remoteSnapshotPayload.toString(),
                    lastSyncJson = lastSyncedAtEpochSeconds?.toString() ?: "null",
                ),
            )
            result.requireOkValue()
        }.getOrNull()

    fun mergeWebDavSnapshotJsonOrNull(
        localSnapshotPayload: JSONObject,
        remoteSnapshotPayload: JSONObject,
        decisions: JSONObject,
    ): JSONObject? =
        runCatching {
            val result = JSONObject(
                twofaMergeWebdavSnapshotJson(
                    localSnapshotJson = localSnapshotPayload.toString(),
                    remoteSnapshotJson = remoteSnapshotPayload.toString(),
                    decisionsJson = decisions.toString(),
                ),
            )
            result.requireOkValue()
        }.getOrNull()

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

    fun formatOtpAuthUri(account: TotpAccount): String {
        val result = JSONObject(
            twofaFormatOtpauthUriJson(accountJson = account.toRustJson()),
        )
        return result.requireOkValue().getString("uri")
    }

    private fun decodePlaintextImportOrNull(text: String, vararg acceptedFormats: String): List<TotpAccount>? =
        runCatching {
            val result = JSONObject(twofaDecodePlaintextImportJson(text = text))
            val value = result.requireOkValue()
            val format = value.getString("format")
            if (format !in acceptedFormats) {
                return@runCatching null
            }
            value.accountsArray().toTotpAccounts()
        }.getOrNull()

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

    private fun JSONObject.accountsArray() =
        optJSONArray("accounts")
            ?: optJSONObject("snapshot")?.optJSONArray("accounts")
            ?: throw IllegalArgumentException("missing_accounts")

    private fun org.json.JSONArray.toTotpAccounts(): List<TotpAccount> =
        buildList {
            for (index in 0 until length()) {
                add(getJSONObject(index).toTotpAccount())
            }
        }

    private fun JSONObject.toTotpAccount(): TotpAccount {
        val type = OtpType.valueOf(optString("token_type", OtpType.TOTP.name).uppercase())
        return TotpAccount(
            id = optString("id").takeIf { value -> value.isNotBlank() } ?: UUID.randomUUID().toString(),
            issuer = getString("issuer"),
            accountName = optString("account_name").ifBlank { getString("account") },
            secret = Base32.decode(getString("secret_base32")),
            type = type,
            algorithm = TotpAlgorithm.valueOf(optString("algorithm", TotpAlgorithm.SHA1.name).uppercase()),
            digits = optInt("digits", if (type == OtpType.STEAM) 5 else 6),
            periodSeconds = optInt("period_seconds", optInt("period", 30)),
            counter = optLong("counter", 0),
            favorite = optBoolean("favorite", false),
            sortIndex = optInt("sort_index", 0),
            createdAtEpochSeconds = optInstantEpochSeconds("created_at"),
            updatedAtEpochSeconds = optInstantEpochSeconds("updated_at"),
        )
    }

    private fun JSONObject.optInstantEpochSeconds(name: String): Long =
        optString(name)
            .takeIf { value -> value.isNotBlank() }
            ?.let { value -> Instant.parse(value).epochSecond }
            ?: currentEpochSeconds()

    private fun JSONObject.requireOkValue(): JSONObject {
        if (optBoolean("ok")) {
            return getJSONObject("value")
        }
        val error = optJSONObject("error")?.optString("code").orEmpty()
        throw IllegalArgumentException(error.ifBlank { "rust_core_error" })
    }

    private fun currentEpochSeconds(): Long =
        System.currentTimeMillis() / 1000
}
