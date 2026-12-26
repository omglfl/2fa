package com.liaofl.twofa.data

import com.liaofl.twofa.core.rust.RustOtpCore
import com.liaofl.twofa.core.totp.Base32
import com.liaofl.twofa.core.totp.OtpType
import com.liaofl.twofa.core.totp.TotpAccount
import com.liaofl.twofa.core.totp.TotpAlgorithm
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

object EncryptedBackupCodec {
    fun encrypt(
        accounts: List<TotpAccount>,
        password: String,
        appVersion: String,
    ): String {
        validatePassword(password)

        val payloadJson = createPayload(accounts = accounts, appVersion = appVersion)
        RustOtpCore.encodeEncryptedBackupOrNull(payload = payloadJson, password = password)?.let { backup ->
            return backup
        }

        val salt = randomBytes(SALT_BYTES)
        val nonce = randomBytes(NONCE_BYTES)
        val key = deriveKey(password = password, salt = salt)
        val payload = payloadJson.toString().toByteArray(Charsets.UTF_8)
        val encrypted = encryptPayload(payload = payload, key = key, nonce = nonce)

        return JSONObject()
            .put("format", FORMAT)
            .put("version", VERSION)
            .put("created_at", Instant.now().toString())
            .put(
                "kdf",
                JSONObject()
                    .put("name", KDF_NAME)
                    .put("iterations", KDF_ITERATIONS)
                    .put("salt", salt.toBase64()),
            )
            .put(
                "cipher",
                JSONObject()
                    .put("name", CIPHER_NAME)
                    .put("nonce", nonce.toBase64())
                    .put("tag", encrypted.tag.toBase64()),
            )
            .put("payload", encrypted.ciphertext.toBase64())
            .toString(2)
    }

    fun decrypt(json: String, password: String): List<TotpAccount> =
        decodeAccounts(decryptPayloadJson(json, password))

    // 解密后才能区分普通 OTP 备份和旧版 macOS 含 vault 的完整备份。
    internal fun decryptPayloadJson(json: String, password: String): JSONObject {
        validatePassword(password)

        try {
            RustOtpCore.decodeEncryptedPayloadOrNull(documentJson = json, password = password)?.let { payloadJson ->
                return payloadJson
            }

            val container = JSONObject(json)
            require(container.getString("format") == FORMAT) { "备份格式不受支持。" }
            require(container.getInt("version") == VERSION) { "备份版本不受支持。" }

            val kdf = container.getJSONObject("kdf")
            require(kdf.getString("name") == KDF_NAME) { "备份 KDF 不受支持。" }
            require(kdf.getInt("iterations") == KDF_ITERATIONS) { "备份 KDF 参数不受支持。" }

            val cipherInfo = container.getJSONObject("cipher")
            require(cipherInfo.getString("name") == CIPHER_NAME) { "备份加密算法不受支持。" }

            val key = deriveKey(
                password = password,
                salt = kdf.getString("salt").fromBase64(),
            )
            val payload = decryptPayload(
                ciphertext = container.getString("payload").fromBase64(),
                tag = cipherInfo.getString("tag").fromBase64(),
                key = key,
                nonce = cipherInfo.getString("nonce").fromBase64(),
            )
            return JSONObject(payload.toString(Charsets.UTF_8))
        } catch (error: JSONException) {
            throw IllegalArgumentException("备份文件不是合法 JSON。", error)
        } catch (error: IllegalArgumentException) {
            throw error
        } catch (error: Exception) {
            throw IllegalArgumentException("备份密码错误，或备份文件已损坏。", error)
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
            .put("secret_base32", Base32.encode(secret))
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
            id = getString("id"),
            issuer = getString("issuer"),
            accountName = getString("account_name"),
            secret = Base32.decode(getString("secret_base32")),
            type = type,
            algorithm = TotpAlgorithm.valueOf(optString("algorithm", TotpAlgorithm.SHA1.name).uppercase()),
            digits = optInt("digits", if (type == OtpType.STEAM) 5 else 6),
            periodSeconds = optInt("period_seconds", 30),
            counter = optLong("counter", 0),
            favorite = optBoolean("favorite", false),
            sortIndex = optInt("sort_index", 0),
            createdAtEpochSeconds = optInstantEpochSeconds("created_at"),
            updatedAtEpochSeconds = optInstantEpochSeconds("updated_at"),
        )
    }

    internal fun decodeAccounts(payload: JSONObject): List<TotpAccount> = try {
        val accounts = payload.getJSONArray("accounts")
        buildList {
            for (index in 0 until accounts.length()) {
                add(accounts.getJSONObject(index).toAccount())
            }
        }
    } catch (error: JSONException) {
        throw IllegalArgumentException("备份账号数据不完整。", error)
    } catch (error: java.time.format.DateTimeParseException) {
        throw IllegalArgumentException("备份账号时间格式错误。", error)
    }

    private fun JSONObject.optInstantEpochSeconds(name: String): Long =
        optString(name)
            .takeIf { value -> value.isNotBlank() }
            ?.let { value -> Instant.parse(value).epochSecond }
            ?: currentEpochSeconds()

    private fun encryptPayload(
        payload: ByteArray,
        key: SecretKeySpec,
        nonce: ByteArray,
    ): EncryptedPayload {
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, nonce))
        val combined = cipher.doFinal(payload)
        return EncryptedPayload(
            ciphertext = combined.copyOfRange(0, combined.size - GCM_TAG_BYTES),
            tag = combined.copyOfRange(combined.size - GCM_TAG_BYTES, combined.size),
        )
    }

    private fun decryptPayload(
        ciphertext: ByteArray,
        tag: ByteArray,
        key: SecretKeySpec,
        nonce: ByteArray,
    ): ByteArray {
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, nonce))
        return cipher.doFinal(ciphertext + tag)
    }

    private fun deriveKey(password: String, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(password.toCharArray(), salt, KDF_ITERATIONS, AES_KEY_BITS)
        val keyBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        return SecretKeySpec(keyBytes, "AES")
    }

    private fun validatePassword(password: String) {
        require(password.toByteArray(Charsets.UTF_8).size >= MIN_PASSWORD_BYTES) { "备份密码至少需要 8 个 UTF-8 字节。" }
    }

    private fun randomBytes(size: Int): ByteArray =
        ByteArray(size).also { bytes -> secureRandom.nextBytes(bytes) }

    private fun ByteArray.toBase64(): String =
        Base64.getEncoder().withoutPadding().encodeToString(this)

    private fun String.fromBase64(): ByteArray =
        Base64.getDecoder().decode(this)

    private fun currentEpochSeconds(): Long =
        System.currentTimeMillis() / 1000

    private val secureRandom = SecureRandom()

    private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val AES_KEY_BITS = 256
    private const val CIPHER_NAME = "AES-256-GCM"
    private const val FORMAT = "com.liaofl.2fa.backup"
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = 16
    private const val KDF_ITERATIONS = 600_000
    private const val KDF_NAME = "PBKDF2-HMAC-SHA256"
    private const val MIN_PASSWORD_BYTES = 8
    private const val NONCE_BYTES = 12
    private const val SALT_BYTES = 16
    private const val VERSION = 1
}

private data class EncryptedPayload(
    val ciphertext: ByteArray,
    val tag: ByteArray,
)
