package com.liaofl.twofa.data

import com.liaofl.twofa.core.rust.RustOtpCore
import com.liaofl.twofa.core.totp.Base32
import com.liaofl.twofa.core.totp.TotpAccount
import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RustBackupDifferentialTest {
    @Test
    fun localBackupMergeVectorsMatchNativeAndCli() {
        val cases = readVector("local-backup-merge-cases.json").getJSONArray("cases")
        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            val result = RustOtpCore.mergeWebDavSnapshotJsonOrNull(
                case.getJSONObject("local"), case.getJSONObject("backup"), case.getJSONObject("options"),
            )
            if (!case.getBoolean("valid")) {
                assertEquals(case.getString("name"), null, result)
                continue
            }
            val actual = requireNotNull(result) { case.getString("name") }
            val cli = rustOkValue("merge-webdav-snapshot", emptyList(), JSONObject()
                .put("local", case.getJSONObject("local")).put("remote", case.getJSONObject("backup"))
                .put("options", case.getJSONObject("options")).toString())
            assertEquals(case.getString("name"), normalizedJson(cli), normalizedJson(actual))
            val conflicts = actual.getJSONArray("conflicts")
            val keys = JSONArray((0 until conflicts.length()).map { conflicts.getJSONObject(it).getString("key") })
            assertEquals(case.getString("name"), normalizedJson(case.getJSONArray("expected_conflicts")), normalizedJson(keys))
            val snapshot = actual.getJSONObject("snapshot")
            for (kind in listOf("accounts", "groups", "urls", "logins")) {
                val entries = (if (kind == "accounts") snapshot else snapshot.getJSONObject("vault")).getJSONArray(kind)
                val ids = JSONArray((0 until entries.length()).map { entries.getJSONObject(it).getString("id") })
                assertEquals("${case.getString("name")} / $kind",
                    normalizedJson(case.getJSONObject("expected_ids").getJSONArray(kind)), normalizedJson(ids))
            }
        }
    }

    private fun normalizedJson(value: Any?): Any? = when (value) {
        is JSONObject -> value.keys().asSequence().sorted().associateWith { normalizedJson(value.get(it)) }
        is JSONArray -> (0 until value.length()).map { normalizedJson(value.get(it)) }
        JSONObject.NULL -> null
        else -> value
    }

    @Test
    fun plaintextImportResultsMatchRustFacade() {
        val vector = readVector("plaintext-otpauth-export-cases.json")

        compareAccountImports(
            cases = vector.getJSONArray("plaintext_json_cases"),
            androidDecode = { input -> PlaintextBackupCodec.decodePlaintextJson(JSONObject(input).toString()) },
        )
        compareAccountImports(
            cases = vector.getJSONArray("legacy_otpauth_text_cases"),
            androidDecode = { input -> PlaintextBackupCodec.decodeOtpAuthText(input) },
        )
        compareAccountImports(
            cases = vector.getJSONArray("twofas_json_cases"),
            androidDecode = { input -> PlaintextBackupCodec.decodeTwoFasJson(JSONObject(input).toString()) },
        )
    }

    @Test
    fun directRustOtpImportParsersMatchRustFacade() {
        val uriCases = readVector("otpauth-uri-cases.json").getJSONArray("cases")
        for (index in 0 until uriCases.length()) {
            val case = uriCases.getJSONObject(index)
            val uri = case.getString("uri")
            val account = RustOtpCore.parseOtpAuthUriOrNull(uri)
            val rust = rustJson(command = "parse-otpauth-uri", args = listOf(uri))
            if (case.getBoolean("valid")) {
                assertTrue(case.getString("name"), rust.getBoolean("ok"))
                assertAccountEquals(requireNotNull(account) { case.getString("name") }, rust.getJSONObject("value"))
                assertEquals(case.getString("name"), 1, RustOtpCore.parseOtpImportOrNull(uri)?.size)
            } else {
                assertEquals(case.getString("name"), false, rust.getBoolean("ok"))
                assertEquals(case.getString("name"), null, account)
            }
        }

        val migrationCases = readVector("google-authenticator-migration-cases.json").getJSONArray("cases")
        for (index in 0 until migrationCases.length()) {
            val case = migrationCases.getJSONObject(index)
            val uri = case.getString("uri")
            val accounts = RustOtpCore.parseGoogleMigrationOrNull(uri)
            val rustAccounts = rustOkValue(command = "parse-google-migration", args = listOf(uri))
                .getJSONArray("accounts")
            assertEquals(case.getString("name"), rustAccounts.length(), accounts?.size)
            requireNotNull(accounts) { case.getString("name") }
                .forEachIndexed { accountIndex, account ->
                    assertAccountEquals(account, rustAccounts.getJSONObject(accountIndex))
                }
            assertEquals(case.getString("name"), rustAccounts.length(), RustOtpCore.parseOtpImportOrNull(uri)?.size)
        }
    }

    @Test
    fun webdavPlaintextRestoreResultsMatchRustFacade() {
        val cases = readVector("backup-format-cases.json").getJSONArray("full_sync_plaintext_cases")

        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            val input = case.getJSONObject("input").toString()
            val androidSnapshot = WebDavSyncBackupCodec.decodePlaintextJson(input)
            val rustSnapshot = rustOkValue(command = "decode-plaintext-import", stdin = input)
                .getJSONObject("snapshot")

            assertEquals(case.getString("name"), androidSnapshot.accounts.size, rustSnapshot.getJSONArray("accounts").length())
            assertEquals(
                case.getString("name"),
                androidSnapshot.deletedOtpTombstones.size,
                rustSnapshot.getJSONArray("deleted_otp_tombstones").length(),
            )
            val rustVault = rustSnapshot.getJSONObject("vault")
            assertEquals(case.getString("name"), androidSnapshot.vault.groups.size, rustVault.getJSONArray("groups").length())
            assertEquals(case.getString("name"), androidSnapshot.vault.urls.size, rustVault.getJSONArray("urls").length())
            assertEquals(case.getString("name"), androidSnapshot.vault.logins.size, rustVault.getJSONArray("logins").length())
            assertEquals(
                case.getString("name"),
                androidSnapshot.vault.deletedTombstones.size,
                rustVault.optJSONArrayLength("deleted_tombstones"),
            )
        }
    }

    @Test
    fun encryptedBackupCodecsCrossDecryptWithRustFacade() {
        val backupVector = readVector("backup-format-cases.json")
        val accountCases = backupVector.getJSONArray("cases")
        for (index in 0 until accountCases.length()) {
            val case = accountCases.getJSONObject(index)
            val password = case.getString("password")
            val payload = case.getJSONObject("plaintext_payload")
            val accounts = PlaintextBackupCodec.decodePlaintextJson(payload.toString())

            val androidEncrypted = EncryptedBackupCodec.encrypt(accounts, password, "0.0.0")
            val rustPayload = rustOkValue(
                command = "decode-encrypted-backup",
                args = listOf(password),
                stdin = androidEncrypted,
            ).getJSONObject("payload")
            assertEquals(accounts.size, rustPayload.getJSONArray("accounts").length())

            val rustEncrypted = rustOkValue(
                command = "encode-encrypted-backup",
                args = listOf(password),
                stdin = payload.toString(),
            ).getJSONObject("document").toString()
            val androidRestored = EncryptedBackupCodec.decrypt(rustEncrypted, password)
            assertEquals(accounts.size, androidRestored.size)
            accounts.zip(androidRestored).forEach { (expected, actual) ->
                assertTotpAccountEquals(expected, actual)
            }
        }

        val webDavCases = backupVector.getJSONArray("full_sync_plaintext_cases")
        for (index in 0 until webDavCases.length()) {
            val password = "webdav-password"
            val snapshot = WebDavSyncBackupCodec.decodePlaintextJson(
                webDavCases.getJSONObject(index).getJSONObject("input").toString(),
            )
            val androidEncrypted = WebDavSyncBackupCodec.encrypt(snapshot, password, "0.0.0", "android")
            val rustPayload = rustOkValue(
                command = "decode-encrypted-backup",
                args = listOf(password),
                stdin = androidEncrypted,
            ).getJSONObject("payload")
            assertEquals(snapshot.accounts.size, rustPayload.getJSONArray("accounts").length())

            val payload = JSONObject(WebDavSyncBackupCodec.exportPlaintextJson(snapshot, "0.0.0", "android"))
                .getJSONObject("payload")
            val rustEncrypted = rustOkValue(
                command = "encode-encrypted-backup",
                args = listOf(password),
                stdin = payload.toString(),
            ).getJSONObject("document").toString()
            val androidRestored = WebDavSyncBackupCodec.decrypt(rustEncrypted, password)
            assertEquals(snapshot.accounts.size, androidRestored.accounts.size)
            assertEquals(snapshot.vault.groups.size, androidRestored.vault.groups.size)
            assertEquals(snapshot.vault.urls.size, androidRestored.vault.urls.size)
            assertEquals(snapshot.vault.logins.size, androidRestored.vault.logins.size)
        }
    }

    @Test
    fun webdavConflictPlannerResultsMatchRustFacade() {
        val remote = snapshot(accounts = listOf(otpAccount(issuer = "Remote", updatedAt = 30)))
        val localUnchanged = snapshot(accounts = listOf(otpAccount(issuer = "Local", updatedAt = 10)))
        assertEquals(
            emptyList<WebDavConflictItem>(),
            WebDavConflictPlanner.buildConflicts(
                localSnapshot = localUnchanged,
                remoteSnapshot = remote,
                lastSyncedAtEpochSeconds = 10,
            ),
        )
        assertEquals(0, rustConflicts(localUnchanged, remote, lastSyncedAtEpochSeconds = 10).length())

        val localChanged = snapshot(accounts = listOf(otpAccount(issuer = "Local", updatedAt = 20)))
        assertConflictListEquals(
            WebDavConflictPlanner.buildConflicts(
                localSnapshot = localChanged,
                remoteSnapshot = remote,
                lastSyncedAtEpochSeconds = 10,
            ),
            rustConflicts(localChanged, remote, lastSyncedAtEpochSeconds = 10),
        )

        val localGroup = snapshot(groups = listOf(vaultGroup(name = "Local", updatedAt = 40)))
        val remoteGroup = snapshot(groups = listOf(vaultGroup(name = "Remote", updatedAt = 30)))
        assertConflictListEquals(
            WebDavConflictPlanner.buildConflicts(
                localSnapshot = localGroup,
                remoteSnapshot = remoteGroup,
                lastSyncedAtEpochSeconds = 10,
            ),
            rustConflicts(localGroup, remoteGroup, lastSyncedAtEpochSeconds = 10),
        )

        val localLogin = snapshot(logins = listOf(vaultLogin(password = "local-secret", updatedAt = 20)))
        val remoteLogin = snapshot(logins = listOf(vaultLogin(password = "remote-secret", updatedAt = 30)))
        assertConflictListEquals(
            WebDavConflictPlanner.buildConflicts(
                localSnapshot = localLogin,
                remoteSnapshot = remoteLogin,
                lastSyncedAtEpochSeconds = 10,
            ),
            rustConflicts(localLogin, remoteLogin, lastSyncedAtEpochSeconds = 10),
        )
    }

    private fun compareAccountImports(
        cases: JSONArray,
        androidDecode: (String) -> List<TotpAccount>,
    ) {
        for (index in 0 until cases.length()) {
            val case = cases.getJSONObject(index)
            val input = if (case.get("input") is JSONObject) {
                case.getJSONObject("input").toString()
            } else {
                case.getString("input")
            }
            val androidAccounts = androidDecode(input)
            val rustAccounts = rustOkValue(command = "decode-plaintext-import", stdin = input)
                .getJSONArray("accounts")
            assertEquals(case.getString("name"), androidAccounts.size, rustAccounts.length())
            androidAccounts.forEachIndexed { accountIndex, account ->
                assertAccountEquals(account, rustAccounts.getJSONObject(accountIndex))
            }
        }
    }

    private fun rustConflicts(
        local: WebDavSyncSnapshot,
        remote: WebDavSyncSnapshot,
        lastSyncedAtEpochSeconds: Long,
    ): JSONArray {
        val input = JSONObject()
            .put("local", JSONObject(WebDavSyncBackupCodec.exportPlaintextJson(local, "0.0.0", "local")))
            .put("remote", JSONObject(WebDavSyncBackupCodec.exportPlaintextJson(remote, "0.0.0", "remote")))
            .toString()
        val lastSync = JSONObject()
            .put("last_synced_at_epoch_seconds", lastSyncedAtEpochSeconds)
            .toString()
        return rustOkValue(
            command = "build-webdav-conflicts",
            args = listOf(lastSync),
            stdin = input,
        ).getJSONArray("conflicts")
    }

    private fun assertConflictListEquals(
        androidConflicts: List<WebDavConflictItem>,
        rustConflicts: JSONArray,
    ) {
        assertEquals(androidConflicts.size, rustConflicts.length())
        androidConflicts.forEachIndexed { index, conflict ->
            val rust = rustConflicts.getJSONObject(index)
            assertEquals(conflict.key, rust.getString("key"))
            assertEquals(conflict.type.name, rust.getString("type"))
            assertEquals(conflict.localId, rust.getString("local_id"))
            assertEquals(conflict.remoteId, rust.getString("remote_id"))
            assertEquals(conflict.title, rust.getString("title"))
            assertEquals(conflict.localSummary, rust.getString("local_summary"))
            assertEquals(conflict.remoteSummary, rust.getString("remote_summary"))
            assertEquals(conflict.localUpdatedAtEpochSeconds, rust.optLongOrNull("local_updated_at_epoch_seconds"))
            assertEquals(conflict.remoteUpdatedAtEpochSeconds, rust.optLongOrNull("remote_updated_at_epoch_seconds"))
            assertEquals(conflict.defaultChoice.name, rust.getString("default_choice"))
        }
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

    private fun assertTotpAccountEquals(expected: TotpAccount, actual: TotpAccount) {
        assertEquals(expected.id, actual.id)
        assertEquals(expected.issuer, actual.issuer)
        assertEquals(expected.accountName, actual.accountName)
        assertEquals(Base32.encode(expected.secret), Base32.encode(actual.secret))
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

    private fun snapshot(
        accounts: List<TotpAccount> = emptyList(),
        groups: List<VaultGroup> = emptyList(),
        logins: List<VaultLogin> = emptyList(),
    ): WebDavSyncSnapshot =
        WebDavSyncSnapshot(
            accounts = accounts,
            deletedOtpTombstones = emptyList(),
            vault = VaultSyncSnapshot(
                groups = groups,
                urls = emptyList(),
                logins = logins,
                deletedTombstones = emptyList(),
            ),
        )

    private fun otpAccount(
        issuer: String,
        updatedAt: Long,
    ): TotpAccount =
        TotpAccount(
            id = "otp-1",
            issuer = issuer,
            accountName = "alice@example.com",
            secret = Base32.decode("JBSWY3DPEHPK3PXP"),
            updatedAtEpochSeconds = updatedAt,
            createdAtEpochSeconds = 1,
        )

    private fun vaultGroup(
        name: String,
        updatedAt: Long,
    ): VaultGroup =
        VaultGroup(
            id = "group-1",
            name = name,
            sortIndex = 0,
            createdAtEpochSeconds = 1,
            updatedAtEpochSeconds = updatedAt,
            urlCount = 0,
            loginCount = 0,
            otpCount = 0,
        )

    private fun vaultLogin(
        password: String,
        updatedAt: Long,
    ): VaultLogin =
        VaultLogin(
            id = "login-1",
            groupId = "group-1",
            title = "Example",
            username = "alice",
            password = password,
            notes = "note",
            sortIndex = 0,
            createdAtEpochSeconds = 1,
            updatedAtEpochSeconds = updatedAt,
            deletedAtEpochSeconds = null,
            linkedOtpAccountIds = listOf("otp-1"),
        )

    private fun JSONObject.optLongOrNull(name: String): Long? =
        if (isNull(name)) null else getLong(name)

    private fun JSONObject.optJSONArrayLength(name: String): Int =
        optJSONArray(name)?.length() ?: 0
}
