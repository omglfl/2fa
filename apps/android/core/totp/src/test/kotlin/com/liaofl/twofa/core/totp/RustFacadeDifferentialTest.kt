package com.liaofl.twofa.core.totp

import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RustFacadeDifferentialTest {
    @Test
    fun otpGenerationAndRemainingMatchRustFacade() {
        val accounts = listOf(
            TotpAccount(
                issuer = "OpenAI",
                accountName = "liaofl@example.com",
                secret = Base32.decode("JBSWY3DPEHPK3PXP"),
                algorithm = TotpAlgorithm.SHA1,
                digits = 6,
                periodSeconds = 30,
            ),
            TotpAccount(
                issuer = "GitHub",
                accountName = "dev",
                secret = "12345678901234567890123456789012".toByteArray(Charsets.US_ASCII),
                algorithm = TotpAlgorithm.SHA256,
                digits = 8,
                periodSeconds = 45,
            ),
            TotpAccount(
                issuer = "SHA512",
                accountName = "wide",
                secret = "1234567890123456789012345678901234567890123456789012345678901234"
                    .toByteArray(Charsets.US_ASCII),
                algorithm = TotpAlgorithm.SHA512,
                digits = 8,
                periodSeconds = 60,
            ),
            TotpAccount(
                issuer = "Counter",
                accountName = "hotp",
                secret = "12345678901234567890".toByteArray(Charsets.US_ASCII),
                type = OtpType.HOTP,
                counter = 42,
            ),
            TotpAccount(
                issuer = "Steam",
                accountName = "steam-user",
                secret = Base32.decode("JBSWY3DPEHPK3PXP"),
                type = OtpType.STEAM,
                digits = 5,
            ),
        )
        val epochs = listOf(0L, 59L, 1111111109L, 1779191967L)

        accounts.forEach { account ->
            epochs.forEach { epoch ->
                val accountJson = account.toFacadeJson()
                val code = rustOkValue(
                    command = "generate-otp",
                    args = listOf(epoch.toString()),
                    stdin = accountJson,
                ).getString("code")
                assertEquals(account.currentCode(epoch), code)

                val secondsRemaining = rustOkValue(
                    command = "seconds-remaining",
                    args = listOf(epoch.toString()),
                    stdin = accountJson,
                ).getLong("seconds_remaining")
                assertEquals(account.secondsRemaining(epoch).toLong(), secondsRemaining)
            }
        }
    }

    @Test
    fun otpauthParserMatchesRustFacade() {
        val vector = readVector("otpauth-uri-cases.json")
        val cases = vector.getJSONArray("cases")
        val extraUris = JSONArray()
            .put(
                JSONObject()
                    .put("name", "mixed-case scheme")
                    .put(
                        "uri",
                        "OtPaUtH://totp/Example:case@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
                    )
                    .put("valid", true)
                    .put(
                        "account",
                        JSONObject()
                            .put("issuer", "Example")
                            .put("account_name", "case@example.com")
                            .put("token_type", "TOTP")
                            .put("algorithm", "SHA1")
                            .put("digits", 6)
                            .put("period_seconds", 30),
                    ),
            )

        for (index in 0 until cases.length() + extraUris.length()) {
            val case = if (index < cases.length()) {
                cases.getJSONObject(index)
            } else {
                extraUris.getJSONObject(index - cases.length())
            }
            val androidResult = runCatching { OtpAuthUriParser.parse(case.getString("uri")) }
            val rustResult = rustJson(command = "parse-otpauth-uri", args = listOf(case.getString("uri")))
            if (case.getBoolean("valid")) {
                assertTrue(case.getString("name"), rustResult.getBoolean("ok"))
                assertAccountEquals(androidResult.getOrThrow(), rustResult.getJSONObject("value"))
            } else {
                assertFalse(case.getString("name"), rustResult.getBoolean("ok"))
                val androidError = androidResult.exceptionOrNull() as OtpAuthUriParseException
                assertEquals(
                    androidError.error.code,
                    rustResult.getJSONObject("error").getString("code"),
                )
            }
        }
    }

    @Test
    fun otpauthFormatterMatchesRustFacade() {
        val accounts = listOf(
            TotpAccount(
                issuer = "Example Inc",
                accountName = "alice+work@example.com",
                secret = Base32.decode("JBSWY3DPEHPK3PXP"),
            ),
            TotpAccount(
                issuer = "Hotp",
                accountName = "counter",
                secret = Base32.decode("JBSWY3DPEHPK3PXP"),
                type = OtpType.HOTP,
                algorithm = TotpAlgorithm.SHA512,
                digits = 8,
                counter = 9,
            ),
            TotpAccount(
                issuer = "Steam",
                accountName = "deck",
                secret = Base32.decode("JBSWY3DPEHPK3PXP"),
                type = OtpType.STEAM,
                digits = 5,
            ),
        )

        accounts.forEach { account ->
            val uri = rustOkValue(command = "format-otpauth-uri", stdin = account.toFacadeJson())
                .getString("uri")
            assertEquals(OtpAuthUriFormatter.format(account), uri)
        }
    }

    @Test
    fun googleMigrationParserMatchesRustFacade() {
        val vector = readVector("google-authenticator-migration-cases.json")
        val cases = vector.getJSONArray("cases")

        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            val androidAccounts = OtpAuthImportParser.parse(case.getString("uri"))
            val rustAccounts = rustOkValue(
                command = "parse-google-migration",
                args = listOf(case.getString("uri")),
            ).getJSONArray("accounts")
            assertEquals(androidAccounts.size, rustAccounts.length())
            androidAccounts.forEachIndexed { accountIndex, account ->
                assertAccountEquals(account, rustAccounts.getJSONObject(accountIndex))
            }
        }

        val mixedCaseUri = cases.getJSONObject(0)
            .getString("uri")
            .replace("otpauth-migration://", "OtPaUtH-MiGrAtIoN://")
        val androidAccounts = OtpAuthImportParser.parse(mixedCaseUri)
        val rustAccounts = rustOkValue(command = "parse-google-migration", args = listOf(mixedCaseUri))
            .getJSONArray("accounts")
        assertEquals(androidAccounts.size, rustAccounts.length())
    }

    private fun rustOkValue(
        command: String,
        args: List<String> = emptyList(),
        stdin: String = "",
    ): JSONObject {
        val result = rustJson(command = command, args = args, stdin = stdin)
        assertTrue(result.toString(), result.getBoolean("ok"))
        return result.getJSONObject("value")
    }

    private fun rustJson(
        command: String,
        args: List<String> = emptyList(),
        stdin: String = "",
    ): JSONObject {
        val process = ProcessBuilder(
            listOf(cargoExecutable(), "run", "-p", "twofa-core", "--bin", "twofa_core_cli", "--quiet", "--", command) + args,
        )
            .directory(rustWorkspace())
            .start()

        process.outputStream.bufferedWriter().use { writer -> writer.write(stdin) }
        val output = process.inputStream.bufferedReader().readText()
        val error = process.errorStream.bufferedReader().readText()
        val exitCode = process.waitFor()
        assertEquals(error, 0, exitCode)
        return JSONObject(output)
    }

    private fun cargoExecutable(): String {
        val configured = System.getenv("CARGO")?.let(::File)
        if (configured?.canExecute() == true) {
            return configured.absolutePath
        }
        val homeCargo = File(System.getProperty("user.home"), ".cargo/bin/cargo")
        if (homeCargo.canExecute()) {
            return homeCargo.absolutePath
        }
        return "cargo"
    }

    private fun rustWorkspace(): File =
        File(repoRoot(), "core/rust")

    private fun repoRoot(): File {
        var directory = File(System.getProperty("user.dir") ?: ".").absoluteFile
        var depth = 0
        while (depth < 8) {
            if (File(directory, "core/rust/Cargo.toml").isFile && File(directory, "test-vectors").isDirectory) {
                return directory
            }
            val parent = directory.parentFile ?: break
            directory = parent
            depth += 1
        }
        error("找不到仓库根目录")
    }

    private fun readVector(name: String): JSONObject =
        JSONObject(File(repoRoot(), "test-vectors/$name").readText())

    private fun TotpAccount.toFacadeJson(): String =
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
            .toString()

    private fun assertAccountEquals(account: TotpAccount, value: JSONObject) {
        assertEquals(account.issuer, value.getString("issuer"))
        assertEquals(account.accountName, value.getString("account_name"))
        assertEquals(Base32.encode(account.secret).trimEnd('='), value.getString("secret_base32"))
        assertEquals(account.type.name, value.getString("token_type"))
        assertEquals(account.algorithm.name, value.getString("algorithm"))
        assertEquals(account.digits, value.getInt("digits"))
        assertEquals(account.periodSeconds, value.getInt("period_seconds"))
        assertEquals(account.counter, value.getLong("counter"))
    }
}
