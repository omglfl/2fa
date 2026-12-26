package com.liaofl.twofa.data

import com.liaofl.twofa.core.rust.RustOtpCore
import com.liaofl.twofa.core.totp.Base32
import com.liaofl.twofa.core.totp.OtpAuthUriFormatter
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

object WebDavSyncBackupCodec {
    fun encrypt(
        snapshot: WebDavSyncSnapshot,
        password: String,
        appVersion: String,
        deviceId: String,
        includeDeletedRecords: Boolean = true,
    ): String {
        validatePassword(password)

        val payloadJson = createPayload(
            snapshot = snapshot,
            appVersion = appVersion,
            deviceId = deviceId,
            includeDeletedRecords = includeDeletedRecords,
        )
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

    fun decrypt(json: String, password: String): WebDavSyncSnapshot {
        validatePassword(password)

        try {
            RustOtpCore.decodeEncryptedPayloadOrNull(documentJson = json, password = password)?.let { payload ->
                return parsePayload(payload)
            }

            val container = JSONObject(json)
            require(container.getString("format") == FORMAT) { "WebDAV 同步备份格式不受支持。" }
            require(container.getInt("version") == VERSION) { "WebDAV 同步备份版本不受支持。" }

            val kdf = container.getJSONObject("kdf")
            require(kdf.getString("name") == KDF_NAME) { "WebDAV 同步备份 KDF 不受支持。" }
            require(kdf.getInt("iterations") == KDF_ITERATIONS) { "WebDAV 同步备份 KDF 参数不受支持。" }

            val cipherInfo = container.getJSONObject("cipher")
            require(cipherInfo.getString("name") == CIPHER_NAME) { "WebDAV 同步备份加密算法不受支持。" }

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
            return parsePayload(JSONObject(payload.toString(Charsets.UTF_8)))
        } catch (error: JSONException) {
            throw IllegalArgumentException("WebDAV 同步备份不是合法 JSON。", error)
        } catch (error: IllegalArgumentException) {
            throw error
        } catch (error: Exception) {
            throw IllegalArgumentException("WebDAV 同步备份密码错误，或文件已损坏。", error)
        }
    }

    fun exportPlaintextJson(
        snapshot: WebDavSyncSnapshot,
        appVersion: String,
        deviceId: String,
        includeDeletedRecords: Boolean = true,
    ): String =
        JSONObject()
            .put("format", PLAINTEXT_FORMAT)
            .put("version", VERSION)
            .put("created_at", Instant.now().toString())
            .put(
                "payload",
                createPayload(
                    snapshot = snapshot,
                    appVersion = appVersion,
                    deviceId = deviceId,
                    includeDeletedRecords = includeDeletedRecords,
                ),
            )
            .toString(2)

    fun decodePlaintextJson(json: String): WebDavSyncSnapshot {
        RustOtpCore.decodeWebDavPlaintextSnapshotPayloadOrNull(json)?.let { payload ->
            return parsePayload(payload)
        }

        try {
            val container = JSONObject(json)
            require(PlaintextBackupCodec.detect(json) == BackupImportFormat.FullPlaintextJson) { "WebDAV 明文备份格式不受支持。" }
            require(container.getInt("version") == VERSION) { "WebDAV 明文备份版本不受支持。" }
            return parsePayload(container.getJSONObject("payload"))
        } catch (error: JSONException) {
            throw IllegalArgumentException("WebDAV 明文备份不是合法 JSON。", error)
        }
    }

    internal fun exportSnapshotPayloadJson(
        snapshot: WebDavSyncSnapshot,
        appVersion: String,
        deviceId: String,
        includeDeletedRecords: Boolean = true,
    ): JSONObject =
        createPayload(
            snapshot = snapshot,
            appVersion = appVersion,
            deviceId = deviceId,
            includeDeletedRecords = includeDeletedRecords,
        )

    internal fun decodeSnapshotPayloadJson(payload: JSONObject): WebDavSyncSnapshot =
        parsePayload(payload)

    fun exportOtpAuthText(accounts: List<TotpAccount>): String =
        accounts.joinToString(separator = "\n") { account ->
            RustOtpCore.formatOtpAuthUriOrNull(account) ?: OtpAuthUriFormatter.format(account)
        } + "\n"

    private fun createPayload(
        snapshot: WebDavSyncSnapshot,
        appVersion: String,
        deviceId: String,
        includeDeletedRecords: Boolean,
    ): JSONObject {
        val payload = JSONObject()
            .put("schema_version", 1)
            .put("device_id", deviceId)
            .put(
                "accounts",
                JSONArray().apply {
                    snapshot.accounts.forEach { account -> put(account.toJson()) }
                },
            )
        if (includeDeletedRecords) {
            payload.put(
                "deleted_otp_tombstones",
                JSONArray().apply {
                    snapshot.deletedOtpTombstones.forEach { tombstone -> put(tombstone.toJson()) }
                },
            )
        }
        return payload
            .put("vault", snapshot.vault.toJson(includeDeletedRecords = includeDeletedRecords))
            .put(
                "exported_by",
                JSONObject()
                    .put("platform", "android")
                    .put("app_version", appVersion),
            )
    }

    private fun parsePayload(payload: JSONObject): WebDavSyncSnapshot = try {
        require(payload.optInt("schema_version", 1) == 1) { "WebDAV 同步备份数据版本不受支持。" }
        val accounts = payload.getJSONArray("accounts").mapObjects { item -> item.toAccount() }
        val tombstones = payload.optJSONArray("deleted_otp_tombstones")
            ?.mapObjects { item -> item.toDeletedOtpTombstone() }
            .orEmpty()
        if (payload.has("vault")) {
            val vault = payload.getJSONObject("vault")
            for (key in listOf("groups", "urls", "logins", "deleted_vault_tombstones")) {
                require(!vault.has(key) || vault.optJSONArray(key) != null) { "密码库备份数据损坏。" }
            }
        }
        val vault = payload.optJSONObject("vault")?.toVaultSyncSnapshot()
            ?: VaultSyncSnapshot(groups = emptyList(), urls = emptyList(), logins = emptyList(), deletedTombstones = emptyList())
        WebDavSyncSnapshot(
            accounts = accounts,
            deletedOtpTombstones = tombstones,
            vault = vault,
        )
    } catch (error: JSONException) {
        throw IllegalArgumentException("完整备份数据不完整。", error)
    } catch (error: java.time.format.DateTimeParseException) {
        throw IllegalArgumentException("完整备份时间格式错误。", error)
    }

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
            id = optString("id"),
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

    private fun DeletedOtpTombstone.toJson(): JSONObject =
        JSONObject()
            .put("account_id", accountId)
            .put("secret_hash", secretHash)
            .put("deleted_at", Instant.ofEpochSecond(deletedAtEpochSeconds).toString())

    private fun JSONObject.toDeletedOtpTombstone(): DeletedOtpTombstone =
        DeletedOtpTombstone(
            accountId = getString("account_id"),
            secretHash = getString("secret_hash"),
            deletedAtEpochSeconds = optInstantEpochSeconds("deleted_at"),
        )

    private fun VaultSyncSnapshot.toJson(includeDeletedRecords: Boolean): JSONObject {
        val vault = JSONObject()
            .put(
                "groups",
                JSONArray().apply {
                    groups.forEach { group -> put(group.toJson()) }
                },
            )
            .put(
                "urls",
                JSONArray().apply {
                    urls.forEach { url -> put(url.toJson()) }
                },
            )
            .put(
                "logins",
                JSONArray().apply {
                    logins.forEach { login -> put(login.toJson()) }
                },
            )
        if (includeDeletedRecords) {
            vault.put(
                "deleted_vault_tombstones",
                JSONArray().apply {
                    deletedTombstones.forEach { tombstone -> put(tombstone.toJson()) }
                },
            )
        }
        return vault
    }

    private fun JSONObject.toVaultSyncSnapshot(): VaultSyncSnapshot =
        VaultSyncSnapshot(
            groups = optJSONArray("groups")?.mapObjects { item -> item.toVaultGroup() }.orEmpty(),
            urls = optJSONArray("urls")?.mapObjects { item -> item.toVaultGroupUrl() }.orEmpty(),
            logins = optJSONArray("logins")?.mapObjects { item -> item.toVaultLogin() }.orEmpty(),
            deletedTombstones = optJSONArray("deleted_vault_tombstones")
                ?.mapObjects { item -> item.toDeletedVaultTombstone() }
                .orEmpty(),
        )

    private fun DeletedVaultTombstone.toJson(): JSONObject =
        JSONObject()
            .put("entity_type", entityType.name)
            .put("entity_id", entityId)
            .put("deleted_at", Instant.ofEpochSecond(deletedAtEpochSeconds).toString())

    private fun JSONObject.toDeletedVaultTombstone(): DeletedVaultTombstone =
        DeletedVaultTombstone(
            entityType = VaultTombstoneType.valueOf(getString("entity_type")),
            entityId = getString("entity_id"),
            deletedAtEpochSeconds = optInstantEpochSeconds("deleted_at"),
        )

    private fun VaultGroup.toJson(): JSONObject =
        JSONObject()
            .put("id", id)
            .put("name", name)
            .put("sort_index", sortIndex)
            .put("created_at", Instant.ofEpochSecond(createdAtEpochSeconds).toString())
            .put("updated_at", Instant.ofEpochSecond(updatedAtEpochSeconds).toString())

    private fun JSONObject.toVaultGroup(): VaultGroup =
        VaultGroup(
            id = getString("id"),
            name = getString("name"),
            sortIndex = optInt("sort_index", 0),
            createdAtEpochSeconds = optInstantEpochSeconds("created_at"),
            updatedAtEpochSeconds = optInstantEpochSeconds("updated_at"),
            urlCount = 0,
            loginCount = 0,
            otpCount = 0,
        )

    private fun VaultGroupUrl.toJson(): JSONObject =
        JSONObject()
            .put("id", id)
            .put("group_id", groupId)
            .put("label", label)
            .put("url", url)
            .put("sort_index", sortIndex)

    private fun JSONObject.toVaultGroupUrl(): VaultGroupUrl =
        VaultGroupUrl(
            id = getString("id"),
            groupId = getString("group_id"),
            label = optString("label").ifBlank { getString("url") },
            url = getString("url"),
            sortIndex = optInt("sort_index", 0),
        )

    private fun VaultLogin.toJson(): JSONObject =
        JSONObject()
            .put("id", id)
            .put("group_id", groupId)
            .put("title", title)
            .put("username", username)
            .put("password", password)
            .put("notes", notes)
            .put("sort_index", sortIndex)
            .put("created_at", Instant.ofEpochSecond(createdAtEpochSeconds).toString())
            .put("updated_at", Instant.ofEpochSecond(updatedAtEpochSeconds).toString())
            .put(
                "linked_otp_account_ids",
                JSONArray().apply {
                    linkedOtpAccountIds.forEach { id -> put(id) }
                },
            )

    private fun JSONObject.toVaultLogin(): VaultLogin =
        VaultLogin(
            id = getString("id"),
            groupId = getString("group_id"),
            title = getString("title"),
            username = getString("username"),
            password = getString("password"),
            notes = optString("notes").ifBlank { optString("note") },
            sortIndex = optInt("sort_index", 0),
            createdAtEpochSeconds = optInstantEpochSeconds("created_at"),
            updatedAtEpochSeconds = optInstantEpochSeconds("updated_at"),
            deletedAtEpochSeconds = null,
            linkedOtpAccountIds = optJSONArray("linked_otp_account_ids")?.mapStrings().orEmpty(),
        )

    private fun JSONObject.optInstantEpochSeconds(name: String): Long =
        optString(name)
            .takeIf { value -> value.isNotBlank() }
            ?.let { value -> Instant.parse(value).epochSecond }
            ?: currentEpochSeconds()

    private fun JSONArray.mapStrings(): List<String> =
        buildList {
            for (index in 0 until length()) {
                add(getString(index))
            }
        }

    private fun <T> JSONArray.mapObjects(transform: (JSONObject) -> T): List<T> =
        buildList {
            for (index in 0 until length()) {
                add(transform(getJSONObject(index)))
            }
        }

    private fun encryptPayload(
        payload: ByteArray,
        key: SecretKeySpec,
        nonce: ByteArray,
    ): SyncEncryptedPayload {
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, nonce))
        val combined = cipher.doFinal(payload)
        return SyncEncryptedPayload(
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
        require(password.toByteArray(Charsets.UTF_8).size >= MIN_PASSWORD_BYTES) { "同步加密密码至少需要 8 个 UTF-8 字节。" }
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
    private const val FORMAT = "com.liaofl.2fa.webdav-sync"
    private const val PLAINTEXT_FORMAT = "com.liaofl.2fa.webdav-sync.plaintext"
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = 16
    private const val KDF_ITERATIONS = 600_000
    private const val KDF_NAME = "PBKDF2-HMAC-SHA256"
    private const val MIN_PASSWORD_BYTES = 8
    private const val NONCE_BYTES = 12
    private const val SALT_BYTES = 16
    private const val VERSION = 1
}

private data class SyncEncryptedPayload(
    val ciphertext: ByteArray,
    val tag: ByteArray,
)
