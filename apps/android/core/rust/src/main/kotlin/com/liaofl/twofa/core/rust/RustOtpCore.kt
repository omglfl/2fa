package com.liaofl.twofa.core.rust

import com.liaofl.twofa.core.totp.Base32
import com.liaofl.twofa.core.totp.OtpType
import com.liaofl.twofa.core.totp.TotpAccount
import com.liaofl.twofa.core.totp.TotpAlgorithm
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.util.UUID
import uniffi.twofa_core.twofaAppendWebdavPathJson
import uniffi.twofa_core.twofaBuildWebdavConflictsJson
import uniffi.twofa_core.twofaCreateWebdavManifestJson
import uniffi.twofa_core.twofaDecodeEncryptedBackupJson
import uniffi.twofa_core.twofaDecodePlaintextImportJson
import uniffi.twofa_core.twofaEncodeEncryptedBackupJson
import uniffi.twofa_core.twofaFormatOtpauthUriJson
import uniffi.twofa_core.twofaGenerateOtpJson
import uniffi.twofa_core.twofaMergeWebdavSnapshotJson
import uniffi.twofa_core.twofaNormalizeWebdavRootUrlJson
import uniffi.twofa_core.twofaParseGoogleMigrationJson
import uniffi.twofa_core.twofaParseOtpauthUriJson
import uniffi.twofa_core.twofaPlanOtpImportJson
import uniffi.twofa_core.twofaSecondsRemainingJson
import uniffi.twofa_core.twofaSyncOperationLabelJson
import uniffi.twofa_core.twofaWebdavCutoffsJson
import uniffi.twofa_core.twofaWebdavPolicyJson

sealed class RustOtpImportPlan {
    data class Ready(
        val accountsToUpsert: List<TotpAccount>,
        val importedCount: Int,
    ) : RustOtpImportPlan()

    data class DuplicateSecret(
        val importedAccounts: List<TotpAccount>,
        val duplicateCount: Int,
    ) : RustOtpImportPlan()
}

object RustOtpCore {
    fun currentCodeOrNull(account: TotpAccount, unixTimeSeconds: Long): String? =
        runCatching { currentCode(account, unixTimeSeconds) }.getOrNull()

    fun secondsRemainingOrNull(account: TotpAccount, unixTimeSeconds: Long): Int? =
        runCatching { secondsRemaining(account, unixTimeSeconds) }.getOrNull()

    fun formatOtpAuthUriOrNull(account: TotpAccount): String? =
        runCatching { formatOtpAuthUri(account) }.getOrNull()

    fun parseOtpImportOrNull(text: String): List<TotpAccount>? {
        val trimmed = text.trim()
        parseOtpAuthUriOrNull(trimmed)?.let { account -> return listOf(account) }
        parseGoogleMigrationOrNull(trimmed)?.let { accounts -> return accounts }
        return decodePlaintextImportOrNull(text, "OTPAUTH_TEXT")
    }

    fun parseOtpAuthUriOrNull(uri: String): TotpAccount? =
        runCatching {
            JSONObject(twofaParseOtpauthUriJson(uri = uri))
                .requireOkValue()
                .toTotpAccount()
        }.getOrNull()

    fun parseGoogleMigrationOrNull(uri: String): List<TotpAccount>? =
        runCatching {
            JSONObject(twofaParseGoogleMigrationJson(uri = uri))
                .requireOkValue()
                .accountsArray()
                .toTotpAccounts()
        }.getOrNull()

    fun decodePlaintextJsonAccountsOrNull(text: String): List<TotpAccount>? =
        decodePlaintextImportOrNull(text, "PLAINTEXT_JSON")

    fun decodeTwoFasAccountsOrNull(text: String): List<TotpAccount>? =
        decodePlaintextImportOrNull(text, "TWOFAS_JSON")

    fun decodeWebDavPlaintextSnapshotPayloadOrNull(text: String): JSONObject? =
        runCatching {
            val result = JSONObject(twofaDecodePlaintextImportJson(text = text))
            val value = result.requireOkValue()
            if (value.getString("format") != "FULL_PLAINTEXT_JSON") {
                return@runCatching null
            }
            value.getJSONObject("snapshot")
        }.getOrNull()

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

    fun normalizeWebDavRootUrlOrNull(rawUrl: String): String? =
        runCatching {
            JSONObject(twofaNormalizeWebdavRootUrlJson(rawUrl = rawUrl))
                .requireOkValue()
                .getString("url")
        }.getOrNull()

    fun appendWebDavPathOrNull(rootUrl: String, child: String): String? =
        runCatching {
            JSONObject(
                twofaAppendWebdavPathJson(
                    rootUrl = rootUrl,
                    child = child,
                ),
            ).requireOkValue().getString("url")
        }.getOrNull()

    fun createWebDavManifestOrNull(
        deviceId: String,
        appVersion: String,
        accountCount: Int,
        vaultLoginCount: Int,
        updatedAtEpochSeconds: Long,
    ): String? =
        runCatching {
            JSONObject(
                twofaCreateWebdavManifestJson(
                    deviceId = deviceId,
                    appVersion = appVersion,
                    accountCount = accountCount.toULong(),
                    vaultLoginCount = vaultLoginCount.toULong(),
                    updatedAtEpochSeconds = updatedAtEpochSeconds.toULong(),
                ),
            ).requireOkValue().getString("manifest")
        }.getOrNull()

    fun webDavOutboxRetrySecondsOrNull(): Long? =
        runCatching { webDavPolicyOrNull()?.getLong("outbox_retry_seconds") }.getOrNull()

    fun trashCutoffEpochSecondsOrNull(nowEpochSeconds: Long): Long? =
        runCatching {
            webDavCutoffsOrNull(nowEpochSeconds)?.getLong("trash_cutoff_epoch_seconds")
        }.getOrNull()

    fun tombstoneCutoffEpochSecondsOrNull(nowEpochSeconds: Long): Long? =
        runCatching {
            webDavCutoffsOrNull(nowEpochSeconds)?.getLong("tombstone_cutoff_epoch_seconds")
        }.getOrNull()

    fun syncOperationLabelOrNull(operation: String): String? =
        runCatching {
            JSONObject(twofaSyncOperationLabelJson(operation = operation))
                .requireOkValue()
                .getString("label")
        }.getOrNull()

    fun planOtpImportOrNull(
        existingAccounts: List<TotpAccount>,
        importedAccounts: List<TotpAccount>,
        overwriteExisting: Boolean,
        preserveImportedState: Boolean,
        nowEpochSeconds: Long,
    ): RustOtpImportPlan? =
        runCatching {
            val result = JSONObject(
                twofaPlanOtpImportJson(
                    existingAccountsJson = existingAccounts.toRustAccountsDocumentJson(),
                    importedAccountsJson = importedAccounts.toRustAccountsDocumentJson(),
                    overwriteExisting = overwriteExisting,
                    preserveImportedState = preserveImportedState,
                    nowEpochSeconds = nowEpochSeconds.toULong(),
                ),
            )
            val value = result.requireOkValue()
            when (value.getString("status")) {
                "READY" -> RustOtpImportPlan.Ready(
                    accountsToUpsert = value.getJSONArray("accounts_to_upsert").toTotpAccounts(),
                    importedCount = value.getInt("imported_count"),
                )

                "DUPLICATE_SECRET" -> RustOtpImportPlan.DuplicateSecret(
                    importedAccounts = value.getJSONArray("imported_accounts").toTotpAccounts(),
                    duplicateCount = value.getInt("duplicate_count"),
                )

                else -> throw IllegalArgumentException("unknown_import_plan")
            }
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

    private fun List<TotpAccount>.toRustAccountsDocumentJson(): String =
        JSONObject()
            .put(
                "accounts",
                JSONArray().also { accounts ->
                    forEach { account -> accounts.put(JSONObject(account.toRustJson())) }
                },
            )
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

    private fun webDavPolicyOrNull(): JSONObject? =
        runCatching { JSONObject(twofaWebdavPolicyJson()).requireOkValue() }.getOrNull()

    private fun webDavCutoffsOrNull(nowEpochSeconds: Long): JSONObject? =
        runCatching {
            JSONObject(twofaWebdavCutoffsJson(nowEpochSeconds = nowEpochSeconds.toULong()))
                .requireOkValue()
        }.getOrNull()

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
