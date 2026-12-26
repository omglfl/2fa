package com.liaofl.twofa.data

import com.liaofl.twofa.core.rust.RustOtpCore
import com.liaofl.twofa.core.totp.Base32
import com.liaofl.twofa.core.totp.OtpAuthImportParser
import com.liaofl.twofa.core.totp.OtpAuthUriParseException
import com.liaofl.twofa.core.totp.OtpAuthUriParser
import com.liaofl.twofa.core.totp.OtpType
import com.liaofl.twofa.core.totp.TotpAccount
import com.liaofl.twofa.core.totp.TotpAlgorithm
import java.time.Instant
import java.util.UUID
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

object PlaintextBackupCodec {
    fun exportJson(
        accounts: List<TotpAccount>,
        appVersion: String,
    ): String =
        JSONObject()
            .put("format", PLAINTEXT_FORMAT)
            .put("version", VERSION)
            .put("created_at", Instant.now().toString())
            .put("payload", createPayload(accounts = accounts, appVersion = appVersion))
            .toString(2)

    fun detect(text: String): BackupImportFormat {
        val trimmed = text.trim()
        require(trimmed.isNotEmpty()) { "备份文件为空。" }

        if (isOtpImportText(trimmed)) {
            return BackupImportFormat.OtpAuthText
        }

        val root = parseJsonObjectOrNull(trimmed) ?: throw IllegalArgumentException("备份文件格式不受支持。")
        return when {
            root.optString("format") == ENCRYPTED_FORMAT -> BackupImportFormat.EncryptedJson
            // 旧版 macOS 明文完整备份沿用 OTP 格式标识。
            root.optString("format") == PLAINTEXT_FORMAT && root.optJSONObject("payload")?.has("vault") == true ->
                BackupImportFormat.FullPlaintextJson
            root.optString("format") == PLAINTEXT_FORMAT -> BackupImportFormat.PlaintextJson
            root.optString("format") == WEBDAV_SYNC_FORMAT -> BackupImportFormat.FullEncryptedJson
            root.optString("format") == WEBDAV_SYNC_PLAINTEXT_FORMAT -> BackupImportFormat.FullPlaintextJson
            root.has("services") -> BackupImportFormat.TwoFasJson
            root.has("accounts") -> BackupImportFormat.PlaintextJson
            else -> throw IllegalArgumentException("备份文件格式不受支持。")
        }
    }

    fun decodePlaintextJson(text: String): List<TotpAccount> {
        RustOtpCore.decodePlaintextJsonAccountsOrNull(text)?.let { accounts ->
            return accounts
        }

        val root = parseJsonObject(text)
        val payload = if (root.optString("format") == PLAINTEXT_FORMAT) {
            root.getJSONObject("payload")
        } else {
            root
        }

        val accounts = payload.getJSONArray("accounts")
        return buildList {
            for (index in 0 until accounts.length()) {
                add(accounts.getJSONObject(index).toAccount())
            }
        }
    }

    fun decodeOtpAuthText(text: String): List<TotpAccount> {
        RustOtpCore.parseOtpImportOrNull(text)?.let { accounts ->
            return accounts
        }

        val lines = text.lineSequence()
            .map { line -> line.trim() }
            .filter { line -> line.isNotEmpty() && !line.startsWith("#") }
            .toList()

        require(lines.isNotEmpty()) { "明文导入文件中没有 OTP 账号。" }
        require(lines.all { line -> OtpAuthImportParser.isSupported(line) }) {
            "明文导入仅支持一行一个 otpauth:// 或 otpauth-migration:// URI。"
        }

        return lines.flatMap { line -> parseOtpImportValue(line) }
    }

    fun decodeTwoFasJson(text: String): List<TotpAccount> {
        RustOtpCore.decodeTwoFasAccountsOrNull(text)?.let { accounts ->
            return accounts
        }

        val services = parseJsonObject(text).getJSONArray("services")
        return buildList {
            for (index in 0 until services.length()) {
                services.getJSONObject(index).toTwoFasAccountOrNull()?.let { account -> add(account) }
            }
        }.also { accounts ->
            require(accounts.isNotEmpty()) { "2FAS 备份中没有可导入的 OTP 账号。" }
        }
    }

    private fun createPayload(accounts: List<TotpAccount>, appVersion: String): JSONObject =
        JSONObject()
            .put(
                "accounts",
                JSONArray().apply {
                    accounts.forEach { account -> put(account.toJson()) }
                },
            )
            .put(
                "exported_by",
                JSONObject()
                    .put("platform", "android")
                    .put("app_version", appVersion),
            )

    private fun TotpAccount.toJson(): JSONObject =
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

    private fun JSONObject.toAccount(): TotpAccount {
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

    private fun JSONObject.toTwoFasAccountOrNull(): TotpAccount? {
        val otp = optJSONObject("otp")
        val tokenType = otp?.optString("tokenType").orEmpty()
        val type = when {
            tokenType.isBlank() || tokenType.equals("TOTP", ignoreCase = true) -> OtpType.TOTP
            tokenType.equals("HOTP", ignoreCase = true) -> OtpType.HOTP
            tokenType.equals("STEAM", ignoreCase = true) -> OtpType.STEAM
            else -> null
        }
        if (type == null) {
            return null
        }

        val link = otp?.optString("link").orEmpty().trim()
        if (link.startsWith("otpauth://", ignoreCase = true)) {
            return parseOtpAuthUri(link)
        }

        val issuer = otp?.optString("issuer")?.takeIf { value -> value.isNotBlank() }
            ?: optString("name").takeIf { value -> value.isNotBlank() }
            ?: throw IllegalArgumentException("2FAS 备份中存在缺少 issuer 的账号。")
        val accountName = otp?.optString("account")?.takeIf { value -> value.isNotBlank() }
            ?: otp?.optString("label")?.takeIf { value -> value.isNotBlank() }
            ?: optString("name").takeIf { value -> value.isNotBlank() }
            ?: throw IllegalArgumentException("2FAS 备份中存在缺少账号名的账号。")
        val secret = optString("secret").takeIf { value -> value.isNotBlank() }
            ?: throw IllegalArgumentException("2FAS 备份中存在缺少 secret 的账号。")

        return TotpAccount(
            issuer = issuer,
            accountName = accountName,
            secret = Base32.decode(secret),
            type = type,
            digits = if (type == OtpType.STEAM) 5 else 6,
            counter = if (type == OtpType.HOTP) otp?.optLong("counter", optLong("counter", 0)) ?: optLong("counter", 0) else 0,
        )
    }

    private fun JSONObject.optInstantEpochSeconds(name: String): Long =
        optString(name)
            .takeIf { value -> value.isNotBlank() }
            ?.let { value -> Instant.parse(value).epochSecond }
            ?: currentEpochSeconds()

    private fun parseOtpAuthUri(uri: String): TotpAccount =
        RustOtpCore.parseOtpAuthUriOrNull(uri)
            ?: try {
                OtpAuthUriParser.parse(uri)
            } catch (error: OtpAuthUriParseException) {
                throw IllegalArgumentException("备份文件包含无效 otpauth:// URI。", error)
            }

    private fun parseOtpImportValue(value: String): List<TotpAccount> =
        try {
            OtpAuthImportParser.parse(value)
        } catch (error: OtpAuthUriParseException) {
            throw IllegalArgumentException("备份文件包含无效 otpauth:// URI。", error)
        }

    private fun isOtpImportText(value: String): Boolean {
        val lines = value.lineSequence()
            .map { line -> line.trim() }
            .filter { line -> line.isNotEmpty() && !line.startsWith("#") }
            .toList()
        return lines.isNotEmpty() && lines.all { line -> OtpAuthImportParser.isSupported(line) }
    }

    private fun parseJsonObject(value: String): JSONObject =
        try {
            JSONObject(value)
        } catch (error: JSONException) {
            throw IllegalArgumentException("备份文件不是合法 JSON。", error)
        }

    private fun parseJsonObjectOrNull(value: String): JSONObject? =
        try {
            JSONObject(value)
        } catch (error: JSONException) {
            null
        }

    private fun currentEpochSeconds(): Long =
        System.currentTimeMillis() / 1000

    private const val ENCRYPTED_FORMAT = "com.liaofl.2fa.backup"
    private const val PLAINTEXT_FORMAT = "com.liaofl.2fa.backup.plaintext"
    private const val WEBDAV_SYNC_FORMAT = "com.liaofl.2fa.webdav-sync"
    private const val WEBDAV_SYNC_PLAINTEXT_FORMAT = "com.liaofl.2fa.webdav-sync.plaintext"
    private const val VERSION = 1
}

enum class BackupImportFormat {
    EncryptedJson,
    PlaintextJson,
    FullEncryptedJson,
    FullPlaintextJson,
    OtpAuthText,
    TwoFasJson,
}
