package com.liaofl.twofa.data

import com.liaofl.twofa.core.totp.TotpAccount
import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class BackupCodecCompatibilityTest {
    @Test
    fun plaintextBackupImportsSharedVectors() {
        val vector = readVector("plaintext-otpauth-export-cases.json")
        val plaintextJsonCases = vector.getJSONArray("plaintext_json_cases")
        for (index in 0 until plaintextJsonCases.length()) {
            val case = plaintextJsonCases.getJSONObject(index)
            val input = case.getJSONObject("input").toString()
            assertEquals(BackupImportFormat.PlaintextJson, PlaintextBackupCodec.detect(input))
            assertEquals(
                case.getInt("expected_account_count"),
                PlaintextBackupCodec.decodePlaintextJson(input).size,
            )
        }

        val otpauthTextCases = vector.getJSONArray("legacy_otpauth_text_cases")
        for (index in 0 until otpauthTextCases.length()) {
            val case = otpauthTextCases.getJSONObject(index)
            val input = case.getString("input")
            assertEquals(BackupImportFormat.OtpAuthText, PlaintextBackupCodec.detect(input))
            assertEquals(
                case.getInt("expected_account_count"),
                PlaintextBackupCodec.decodeOtpAuthText(input).size,
            )
        }

        val invalidCases = vector.getJSONArray("invalid_cases")
        for (index in 0 until invalidCases.length()) {
            val case = invalidCases.getJSONObject(index)
            assertThrows(case.getString("name"), IllegalArgumentException::class.java) {
                PlaintextBackupCodec.detect(case.getString("input"))
            }
        }
    }

    @Test
    fun twofasImportsSharedVectors() {
        val vector = readVector("plaintext-otpauth-export-cases.json")
        val cases = vector.getJSONArray("twofas_json_cases")

        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            val accounts = PlaintextBackupCodec.decodeTwoFasJson(case.getJSONObject("input").toString())
            assertEquals(case.getString("name"), case.getInt("expected_account_count"), accounts.size)
            if (case.has("expected")) {
                val expected = case.getJSONObject("expected")
                if (expected.has("token_type")) {
                    assertEquals(expected.getString("token_type"), accounts[0].type.name)
                }
                if (expected.has("counter")) {
                    assertEquals(expected.getLong("counter"), accounts[0].counter)
                }
                if (expected.has("digits")) {
                    assertEquals(expected.getInt("digits"), accounts[0].digits)
                }
            }
        }
    }

    @Test
    fun encryptedBackupRoundTripsSharedVectors() {
        val vector = readVector("backup-format-cases.json")
        val cases = vector.getJSONArray("cases")

        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            val payload = case.getJSONObject("plaintext_payload")
            val accounts = PlaintextBackupCodec.decodePlaintextJson(payload.toString())
            val encrypted = EncryptedBackupCodec.encrypt(
                accounts = accounts,
                password = case.getString("password"),
                appVersion = "0.0.0",
            )
            val restored = EncryptedBackupCodec.decrypt(encrypted, case.getString("password"))

            assertEquals(case.getString("name"), accounts.size, restored.size)
            accounts.zip(restored).forEach { (expected, actual) ->
                assertAccountEquals(expected, actual)
            }
        }
    }

    @Test
    fun webdavPlaintextBackupRestoresSharedVectors() {
        val vector = readVector("backup-format-cases.json")
        val cases = vector.getJSONArray("full_sync_plaintext_cases")

        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            val expected = case.getJSONObject("expected")
            val snapshot = WebDavSyncBackupCodec.decodePlaintextJson(case.getJSONObject("input").toString())

            assertEquals(case.getString("name"), expected.getInt("account_count"), snapshot.accounts.size)
            assertEquals(case.getString("name"), expected.getInt("vault_group_count"), snapshot.vault.groups.size)
            assertEquals(case.getString("name"), expected.getInt("vault_url_count"), snapshot.vault.urls.size)
            assertEquals(case.getString("name"), expected.getInt("vault_login_count"), snapshot.vault.logins.size)
            assertEquals(
                case.getString("name"),
                expected.getInt("deleted_otp_tombstone_count"),
                snapshot.deletedOtpTombstones.size,
            )
            assertEquals(
                case.getString("name"),
                expected.getInt("deleted_vault_tombstone_count"),
                snapshot.vault.deletedTombstones.size,
            )
        }
    }

    @Test
    fun passwordLengthUsesUtf8BytesWithoutTrimming() {
        val cases = readVector("backup-format-cases.json").getJSONArray("password_length_cases")
        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            val password = case.getString("password")
            val message = assertThrows(IllegalArgumentException::class.java) {
                EncryptedBackupCodec.decrypt("{}", password)
            }.message.orEmpty()
            val syncMessage = assertThrows(IllegalArgumentException::class.java) {
                WebDavSyncBackupCodec.decrypt("{}", password)
            }.message.orEmpty()
            assertEquals(case.getBoolean("valid"), !message.contains("8 个 UTF-8 字节"))
            assertEquals(case.getBoolean("valid"), !syncMessage.contains("8 个 UTF-8 字节"))
        }
    }

    @Test
    fun webdavPlaintextBackupKeepsLegacyUrlAndNoteCompatibility() {
        val case = readVector("backup-format-cases.json")
            .getJSONArray("full_sync_plaintext_cases")
            .getJSONObject(0)
        val snapshot = WebDavSyncBackupCodec.decodePlaintextJson(case.getJSONObject("input").toString())

        assertEquals("https://example.com", snapshot.vault.urls[0].label)
        assertEquals("https://example.com", snapshot.vault.urls[0].url)
        assertEquals("linked to SHA512 OTP", snapshot.vault.logins[0].notes)
    }

    private fun assertAccountEquals(expected: TotpAccount, actual: TotpAccount) {
        assertEquals(expected.id, actual.id)
        assertEquals(expected.issuer, actual.issuer)
        assertEquals(expected.accountName, actual.accountName)
        assertArrayEquals(expected.secret, actual.secret)
        assertEquals(expected.type, actual.type)
        assertEquals(expected.algorithm, actual.algorithm)
        assertEquals(expected.digits, actual.digits)
        assertEquals(expected.periodSeconds, actual.periodSeconds)
        assertEquals(expected.counter, actual.counter)
        assertEquals(expected.favorite, actual.favorite)
        assertEquals(expected.sortIndex, actual.sortIndex)
        assertEquals(expected.createdAtEpochSeconds, actual.createdAtEpochSeconds)
        assertEquals(expected.updatedAtEpochSeconds, actual.updatedAtEpochSeconds)
    }

    private fun readVector(name: String): JSONObject =
        JSONObject(vectorFile(name).readText())

    private fun vectorFile(name: String): File {
        var directory = File(System.getProperty("user.dir") ?: ".").absoluteFile
        var depth = 0
        while (depth < 8) {
            val candidate = File(directory, "test-vectors/$name")
            if (candidate.isFile) {
                return candidate
            }
            val parent = directory.parentFile ?: break
            directory = parent
            depth += 1
        }
        error("找不到测试向量：$name")
    }
}
