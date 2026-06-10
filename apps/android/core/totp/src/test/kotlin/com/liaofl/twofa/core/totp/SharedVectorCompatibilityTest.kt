package com.liaofl.twofa.core.totp

import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class SharedVectorCompatibilityTest {
    @Test
    fun hotpMatchesSharedRfc4226Vectors() {
        val vector = readVector("rfc4226.json")
        val secret = vector.getString("secret_ascii").toByteArray(Charsets.US_ASCII)
        val digits = vector.getInt("digits")
        val algorithm = TotpAlgorithm.valueOf(vector.getString("algorithm"))
        val cases = vector.getJSONArray("cases")

        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            assertEquals(
                case.getString("code"),
                HotpGenerator.generate(
                    secret = secret,
                    counter = case.getLong("counter"),
                    digits = digits,
                    algorithm = algorithm,
                ),
            )
        }
    }

    @Test
    fun totpMatchesSharedRfc6238Vectors() {
        val vector = readVector("rfc6238.json")
        val secrets = vector.getJSONObject("secrets")
        val sha1Secret = secrets.getString("SHA1_ASCII").toByteArray(Charsets.US_ASCII)
        val sha256Secret = secrets.getString("SHA256_ASCII").toByteArray(Charsets.US_ASCII)
        val sha512Secret = secrets.getString("SHA512_ASCII").toByteArray(Charsets.US_ASCII)
        val cases = vector.getJSONArray("cases")

        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            val time = case.getLong("time")
            val expected = case.getJSONObject("expected")
            assertEquals(expected.getString("SHA1"), generateTotp(sha1Secret, time, TotpAlgorithm.SHA1, vector))
            assertEquals(expected.getString("SHA256"), generateTotp(sha256Secret, time, TotpAlgorithm.SHA256, vector))
            assertEquals(expected.getString("SHA512"), generateTotp(sha512Secret, time, TotpAlgorithm.SHA512, vector))
        }
    }

    @Test
    fun steamMatchesSharedVectors() {
        val vector = readVector("steam-otp-cases.json")
        val cases = vector.getJSONArray("cases")

        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            assertEquals(
                case.getString("code"),
                SteamOtpGenerator.generate(
                    secret = Base32.decode(case.getString("secret_base32")),
                    unixTimeSeconds = case.getLong("unix_time"),
                ),
            )
        }
    }

    @Test
    fun otpauthParserMatchesSharedVectors() {
        val vector = readVector("otpauth-uri-cases.json")
        val cases = vector.getJSONArray("cases")

        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            if (case.getBoolean("valid")) {
                val account = OtpAuthUriParser.parse(case.getString("uri"))
                val expected = case.getJSONObject("account")
                assertEquals(expected.getString("issuer"), account.issuer)
                assertEquals(expected.getString("account_name"), account.accountName)
                assertEquals(OtpType.valueOf(expected.getString("token_type")), account.type)
                assertEquals(TotpAlgorithm.valueOf(expected.getString("algorithm")), account.algorithm)
                assertEquals(expected.getInt("digits"), account.digits)
                if (expected.has("period_seconds")) {
                    assertEquals(expected.getInt("period_seconds"), account.periodSeconds)
                }
                if (expected.has("counter")) {
                    assertEquals(expected.getLong("counter"), account.counter)
                }
            } else {
                val error = assertThrows(OtpAuthUriParseException::class.java) {
                    OtpAuthUriParser.parse(case.getString("uri"))
                }
                assertEquals(case.getString("error"), error.error.code)
            }
        }
    }

    @Test
    fun googleMigrationParserMatchesSharedVectors() {
        val vector = readVector("google-authenticator-migration-cases.json")
        val cases = vector.getJSONArray("cases")

        for (caseIndex in 0 until cases.length()) {
            val case = cases.getJSONObject(caseIndex)
            val accounts = OtpAuthImportParser.parse(case.getString("uri"))
            val expectedAccounts = case.getJSONArray("accounts")
            assertEquals(expectedAccounts.length(), accounts.size)
            for (accountIndex in 0 until expectedAccounts.length()) {
                val expected = expectedAccounts.getJSONObject(accountIndex)
                val account = accounts[accountIndex]
                assertEquals(expected.getString("issuer"), account.issuer)
                assertEquals(expected.getString("account_name"), account.accountName)
                assertEquals(expected.getString("secret_base32"), Base32.encode(account.secret).trimEnd('='))
                assertArrayEquals(Base32.decode(expected.getString("secret_base32")), account.secret)
                assertEquals(OtpType.valueOf(expected.getString("token_type")), account.type)
                assertEquals(TotpAlgorithm.valueOf(expected.getString("algorithm")), account.algorithm)
                assertEquals(expected.getInt("digits"), account.digits)
                assertEquals(expected.getInt("period_seconds"), account.periodSeconds)
                assertEquals(expected.getLong("counter"), account.counter)
            }
        }
    }

    private fun generateTotp(
        secret: ByteArray,
        unixTimeSeconds: Long,
        algorithm: TotpAlgorithm,
        vector: JSONObject,
    ): String =
        TotpGenerator.generate(
            secret = secret,
            unixTimeSeconds = unixTimeSeconds,
            periodSeconds = vector.getInt("period_seconds"),
            digits = vector.getInt("digits"),
            algorithm = algorithm,
        )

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
