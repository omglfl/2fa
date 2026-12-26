package com.liaofl.twofa.data

import androidx.room.Room
import com.sun.net.httpserver.HttpServer
import com.liaofl.twofa.core.totp.OtpType
import com.liaofl.twofa.core.totp.TotpAccount
import javax.crypto.KeyGenerator
import java.net.InetSocketAddress
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [29], manifest = Config.NONE)
class RepositoryAtomicityTest {
    private lateinit var database: TwoFaDatabase
    private lateinit var otp: TotpAccountRepository
    private lateinit var vault: VaultRepository
    private lateinit var cipher: SecretCipher

    @Before
    fun setUp() {
        database = Room.databaseBuilder(RuntimeEnvironment.getApplication(), TwoFaDatabase::class.java, "atomicity-${UUID.randomUUID()}.db").build()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        cipher = SecretCipher { key }
        otp = TotpAccountRepository(database.totpAccountDao(), cipher, database.webDavSyncDao(), database)
        vault = VaultRepository(database.vaultDao(), cipher, database.webDavSyncDao(), database)
    }

    @After
    fun tearDown() { database.close() }

    @Test
    fun outboxFailureRollsBackOtpCreation() = runBlocking {
        rejectOutboxWrites()
        assertThrows(Exception::class.java) { runBlocking { otp.add(account()) } }
        assertTrue(database.totpAccountDao().getAllIncludingDeleted().isEmpty())
    }

    @Test
    fun urlEditsAndDeletesSurviveOldSnapshotsWithoutChangingOtherRows() = runBlocking {
        val group = vault.addGroup("group", "first")
        vault.saveUrl(group, "second", "second")
        vault.saveUrl(group, "third", "third")
        vault.addLogin(group, "title", "user", "password", "", emptyList())
        val old = vault.exportSyncSnapshot()
        val (first, second, third) = old.urls
        vault.saveUrl(group, " edited ", " new ", second)
        vault.importSyncSnapshot(old)
        val edited = second.copy(label = "edited", url = "new")
        assertEquals(listOf(first, edited, third), vault.exportSyncSnapshot().urls)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { vault.deleteUrl(second) } }
        vault.deleteUrl(edited)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { vault.saveUrl(group, "", "late", edited) } }
        vault.importSyncSnapshot(old)
        vault.saveUrl(group, "", "new-last")
        val result = vault.exportSyncSnapshot()
        assertEquals(listOf(first, third), result.urls.take(2))
        assertEquals(third.sortIndex + 1, result.urls.last().sortIndex)
        assertEquals("group", result.urls.last().label)
        assertEquals(old.logins, result.logins)
        assertEquals(VaultTombstoneType.URL, result.deletedTombstones.single().entityType)
        assertEquals(second.id, result.deletedTombstones.single().entityId)
        assertTrue(database.webDavSyncDao().getPendingOutbox().any {
            it.operation == "VAULT_URL_DELETE" && it.entityId == edited.id
        })
    }

    @Test
    fun failedUrlDeleteRollsBackBothRowAndTombstone() = runBlocking {
        vault.addGroup("group", "first")
        val before = vault.exportSyncSnapshot()
        rejectOutboxWrites()
        assertThrows(Exception::class.java) { runBlocking { vault.deleteUrl(before.urls.single()) } }
        assertEquals(before, vault.exportSyncSnapshot())
    }

    @Test
    fun failedAccountEditRestoresPasswordAndOldLink() = runBlocking {
        val firstOtp = account()
        val secondOtp = account().copy(secret = byteArrayOf(4, 5, 6))
        otp.add(firstOtp)
        otp.add(secondOtp)
        val group = vault.addGroup("group", null)
        vault.addLogin(group, "title", "user", "old-password", "notes", listOf(firstOtp.id))
        val login = vault.observeAllLogins().first().single()
        val pendingBefore = database.webDavSyncDao().getPendingOutbox().size
        rejectOutboxWrites()
        assertThrows(Exception::class.java) {
            runBlocking { vault.updateLogin(login, "new-title", "user", "new-password", "notes", listOf(secondOtp.id)) }
        }
        val restored = vault.observeAllLogins().first().single()
        assertEquals("title", restored.title)
        assertEquals("old-password", restored.password)
        assertEquals(listOf(firstOtp.id), restored.linkedOtpAccountIds)
        assertEquals(pendingBefore, database.webDavSyncDao().getPendingOutbox().size)
    }

    @Test
    fun concurrentLinkChangesKeepOnlyOneOwner() = runBlocking {
        val account = account()
        otp.add(account)
        val group = vault.addGroup("group", null)
        val owners = (0..1).map { vault.addLogin(group, "title-$it", "user-$it", "password", "", emptyList()) }
        val results = (0 until 20).map { index -> async(Dispatchers.IO) {
            runCatching { vault.linkOtp(owners[index % 2], account.id) }
        } }.awaitAll()
        // 第一个抢到关联的账号可重复提交，另一个账号不能抢走该关联。
        assertEquals(10, results.count { it.isSuccess })
        assertEquals(10, results.count { it.exceptionOrNull() is IllegalArgumentException })
        assertEquals(1, vault.observeAllLogins().first().count { account.id in it.linkedOtpAccountIds })
    }

    @Test
    fun groupDeletionChecksHiddenLoginsAndProtectsTheirOtpLinks() = runBlocking {
        val code = account()
        otp.add(code)
        val id = vault.addGroup("private", "https://example.test")
        val empty = vault.observeGroups().first().single()
        vault.addLogin(id, "title", "user", "password", "", listOf(code.id))
        val login = vault.observeAllLogins().first().single()
        vault.deleteLogin(login)
        val group = vault.observeGroups().first().single()
        assertEquals(0, group.loginCount)
        assertEquals(1, group.totalLoginCount)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { vault.deleteGroup(empty) } }
        vault.deleteGroup(group)
        assertTrue(vault.observeAllUrls().first().isEmpty())
        val trash = vault.observeDeletedGroups().first().single()
        assertEquals(1, trash.totalLoginCount)
        val other = vault.addGroup("other", null)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { vault.addLogin(other, "other", "user", "secret", "", listOf(code.id)) }
        }
        assertTrue(vault.observeAllLogins().first().isEmpty())
        vault.restoreGroup(trash)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { vault.permanentlyDeleteGroup(trash) } }
        vault.restoreLogin(login)
        assertEquals(listOf(code.id), vault.observeAllLogins().first().single().linkedOtpAccountIds)
    }

    @Test
    fun syncDeletionKeepsPasswordAndLinkRecoverableAndStalePurgeIsRejected() = runBlocking {
        val code = account()
        otp.add(code)
        val group = vault.addGroup("group", null)
        val loginId = vault.addLogin(group, "title", "user", "password", "", listOf(code.id))
        val snapshot = vault.exportSyncSnapshot()
        val deletion = DeletedVaultTombstone(VaultTombstoneType.LOGIN, loginId, System.currentTimeMillis() / 1000)
        vault.importSyncSnapshot(snapshot.copy(logins = emptyList(), deletedTombstones = listOf(deletion)))
        val trashed = vault.observeDeletedLogins().first().single()
        assertEquals("password", trashed.password)
        assertEquals(listOf(code.id), trashed.linkedOtpAccountIds)
        vault.restoreLogin(trashed)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { vault.permanentlyDeleteLogin(trashed) } }
        assertThrows(IllegalArgumentException::class.java) { runBlocking { otp.permanentlyDelete(code) } }
        assertEquals(listOf(code.id), vault.observeAllLogins().first().single().linkedOtpAccountIds)
        otp.delete(code)
        otp.permanentlyDelete(code)
        assertTrue(vault.observeAllLogins().first().single().linkedOtpAccountIds.isEmpty())
    }

    @Test
    fun webDavSecretsSurviveReopenAndBlankConfigEdit() = runBlocking {
        val dao = database.webDavSyncDao()
        val sync = WebDavSyncRepository(dao, otp, vault, cipher, database)
        sync.saveConfig("", "https://example.test/2fa/", "user", "dav-password", "密码  ", false)
        val name = requireNotNull(database.openHelper.databaseName)
        database.close()
        database = Room.databaseBuilder(RuntimeEnvironment.getApplication(), TwoFaDatabase::class.java, name).build()
        val reopened = database.webDavSyncDao()
        val client = WebDavSyncRepository(reopened,
            TotpAccountRepository(database.totpAccountDao(), cipher, reopened, database),
            VaultRepository(database.vaultDao(), cipher, reopened, database), cipher, database)
        client.saveConfig("", "https://example.test/2fa/", "user", "", "", false)
        val secrets = client.revealConfigSecrets()
        assertEquals("dav-password", secrets.webDavPassword)
        assertEquals("密码  ", secrets.syncPassword)
    }

    @Test
    fun staleFormsCannotRestoreDeletedCodesOrCreateDanglingLinks() = runBlocking {
        val code = account()
        otp.add(code)
        val group = vault.addGroup("group", null)
        val loginId = vault.addLogin(group, "title", "user", "password", "", emptyList())
        otp.delete(code)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { otp.update(code) } }
        assertThrows(IllegalArgumentException::class.java) { runBlocking { vault.linkOtp(loginId, code.id) } }
        otp.restore(code)
        vault.linkOtp(loginId, code.id)
        val login = vault.observeAllLogins().first().single()
        otp.delete(code)
        vault.updateLogin(login, "edited", "user", "password", "", listOf(code.id))
        otp.restore(code)
        assertEquals(listOf(code.id), vault.observeAllLogins().first().single().linkedOtpAccountIds)
        otp.delete(code)
        otp.permanentlyDelete(code)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { vault.updateLogin(login, "stale", "user", "password", "", listOf(code.id)) }
        }
        val current = vault.observeAllLogins().first().single()
        assertEquals("edited", current.title)
        assertTrue(current.linkedOtpAccountIds.isEmpty())
    }

    @Test
    fun backupPreviewAndImportNeverTruncateOtpLinks() = runBlocking {
        val file = generateSequence(java.io.File(System.getProperty("user.dir") ?: ".")) { it.parentFile }
            .map { it.resolve("test-vectors/backup-format-cases.json") }.first { it.isFile }
        val vectors = org.json.JSONObject(file.readText())
        val cases = vectors.getJSONArray("vault_link_restore_cases")
        val input = vectors.getJSONArray("full_sync_plaintext_cases").getJSONObject(0).getJSONObject("input")
        val payload = input.getJSONObject("payload")
        val login = payload.getJSONObject("vault").getJSONArray("logins").getJSONObject(0)
        val sync = WebDavSyncRepository(database.webDavSyncDao(), otp, vault, cipher, database)
        for (index in 0 until cases.length()) {
            val vector = cases.getJSONObject(index)
            val links = vector.getJSONArray("linked_otp_account_ids")
            login.put("linked_otp_account_ids", links)
            if (vector.getBoolean("fits_single_link_store")) {
                val parsed = WebDavSyncBackupCodec.decodePlaintextJson(input.toString())
                assertEquals(links.length(), parsed.vault.logins.single().linkedOtpAccountIds.size)
            } else {
                assertThrows(IllegalArgumentException::class.java) { runBlocking { sync.previewLocalDetectedBackup(input.toString()) } }
                assertThrows(IllegalArgumentException::class.java) { runBlocking { sync.importLocalDetectedBackup(input.toString()) } }
            }
        }
        assertTrue(otp.exportSyncAccounts().isEmpty())
        assertTrue(vault.observeGroups().first().isEmpty())
        assertTrue(database.webDavSyncDao().getPendingOutbox().isEmpty())
    }

    @Test
    fun staleHotpClicksIncrementLatestCounterWithoutOverwritingEdits() = runBlocking {
        val stale = account().copy(type = OtpType.HOTP)
        otp.add(stale)
        otp.update(stale.copy(accountName = "edited-name", favorite = true))
        (0 until 20).map { async(Dispatchers.IO) { otp.incrementHotpCounter(stale) } }.awaitAll()
        val current = database.totpAccountDao().getAll().single()
        assertEquals(20L, current.counter)
        assertEquals("edited-name", current.accountName)
        assertTrue(current.favorite)
    }

    @Test
    fun failedHotpOutboxWriteRollsBackCounter() = runBlocking {
        val account = account().copy(type = OtpType.HOTP)
        otp.add(account)
        rejectOutboxWrites()
        assertThrows(Exception::class.java) { runBlocking { otp.incrementHotpCounter(account) } }
        assertEquals(0L, database.totpAccountDao().getAll().single().counter)
    }

    @Test
    fun deletedHotpCannotBeAdvancedOrResurrectedByStaleClicks() = runBlocking {
        val account = account().copy(type = OtpType.HOTP)
        otp.add(account)
        otp.delete(account)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { otp.incrementHotpCounter(account) } }
        assertTrue(database.totpAccountDao().getAll().isEmpty())
        assertEquals(0L, database.totpAccountDao().getAllIncludingDeleted().single().counter)
    }

    @Test
    fun failedDownloadDoesNotCountAsAnUploadAttempt() = runBlocking {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { exchange ->
            exchange.sendResponseHeaders(503, -1)
            exchange.close()
        }
        server.start()
        try {
            val dao = database.webDavSyncDao()
            val sync = WebDavSyncRepository(dao, otp, vault, cipher, database)
            sync.saveConfig("", "http://127.0.0.1:" + server.address.port + "/backup/", "user", "password", "同步测试", false)
            otp.add(account())
            val pending = dao.getPendingOutbox()
            assertTrue(pending.isNotEmpty())
            assertThrows(java.io.IOException::class.java) { runBlocking { sync.preparePullPreview() } }
            assertEquals(pending, dao.getPendingOutbox())
            assertTrue(dao.getState()?.lastError?.contains("503") == true)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun overlappingUploadsCannotPublishOldSnapshotAfterNewOne() = runBlocking {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val executor = Executors.newCachedThreadPool()
        server.executor = executor
        val firstEntered = CountDownLatch(1)
        val secondEntered = CountDownLatch(1)
        val releaseFirst = CountDownLatch(1)
        val backupCount = AtomicInteger()
        val latestBackup = AtomicReference<String>()
        server.createContext("/") { exchange ->
            if (exchange.requestMethod == "GET") {
                exchange.responseHeaders.add("ETag", "\"v${backupCount.get()}\"")
                val body = latestBackup.get()?.toByteArray()
                if (body == null) exchange.sendResponseHeaders(404, -1)
                else {
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                }
                exchange.close()
                return@createContext
            }
            if (exchange.requestMethod == "PUT" && exchange.requestURI.path.endsWith("backup.enc.json")) {
                val body = exchange.requestBody.bufferedReader().use { it.readText() }
                if (backupCount.incrementAndGet() == 1) {
                    firstEntered.countDown()
                    releaseFirst.await(15, TimeUnit.SECONDS)
                } else {
                    secondEntered.countDown()
                }
                latestBackup.set(body)
            }
            exchange.sendResponseHeaders(if (exchange.requestMethod == "PROPFIND") 207 else 204, -1)
            exchange.close()
        }
        server.start()
        try {
            val sync = WebDavSyncRepository(database.webDavSyncDao(), otp, vault, cipher, database)
            sync.saveConfig("", "http://127.0.0.1:${server.address.port}/backup/", "user", "password", "sync-password", false)
            val account = account()
            otp.add(account)
            val first = async(Dispatchers.IO) { sync.pushNow("test") }
            assertTrue(firstEntered.await(15, TimeUnit.SECONDS))
            otp.update(account.copy(accountName = "latest"))
            val secondStarted = CompletableDeferred<Unit>()
            val second = async(Dispatchers.IO) {
                secondStarted.complete(Unit)
                sync.pushNow("test")
            }
            secondStarted.await()
            assertFalse(secondEntered.await(300, TimeUnit.MILLISECONDS))
            releaseFirst.countDown()
            first.await()
            second.await()
            assertEquals(2, backupCount.get())
            assertEquals("latest", WebDavSyncBackupCodec.decrypt(latestBackup.get(), "sync-password").accounts.single().accountName)
            assertTrue(database.webDavSyncDao().getPendingOutbox().isEmpty())
        } finally {
            releaseFirst.countDown()
            server.stop(0)
            executor.shutdownNow()
        }
    }

    @Test
    fun twoDevicesMustMergeBeforePublishingOverANewerSnapshot() = runBlocking {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val remote = AtomicReference<String>()
        val version = AtomicInteger()
        val conditions = mutableListOf<String?>()
        server.createContext("/") { exchange ->
            val backup = exchange.requestURI.path.endsWith("backup.enc.json")
            val tag = "\"v${version.get()}\""
            when {
                !backup -> exchange.sendResponseHeaders(if (exchange.requestMethod == "PROPFIND") 207 else 204, -1)
                exchange.requestMethod == "GET" && remote.get() == null -> exchange.sendResponseHeaders(404, -1)
                exchange.requestMethod == "GET" -> {
                    val bytes = remote.get().toByteArray()
                    exchange.responseHeaders.add("ETag", tag)
                    exchange.sendResponseHeaders(200, bytes.size.toLong())
                    exchange.responseBody.use { it.write(bytes) }
                }
                else -> {
                    val condition = exchange.requestHeaders.getFirst(if (remote.get() == null) "If-None-Match" else "If-Match")
                    conditions.add(condition)
                    if (condition != if (remote.get() == null) "*" else tag) {
                        exchange.sendResponseHeaders(412, -1)
                    } else {
                        remote.set(exchange.requestBody.bufferedReader().use { it.readText() })
                        exchange.responseHeaders.add("ETag", "\"v${version.incrementAndGet()}\"")
                        exchange.sendResponseHeaders(204, -1)
                    }
                }
            }
            exchange.close()
        }
        server.start()
        val dbB = Room.inMemoryDatabaseBuilder(RuntimeEnvironment.getApplication(), TwoFaDatabase::class.java).build()
        try {
            val otpB = TotpAccountRepository(dbB.totpAccountDao(), cipher, dbB.webDavSyncDao(), dbB)
            val vaultB = VaultRepository(dbB.vaultDao(), cipher, dbB.webDavSyncDao(), dbB)
            val first = WebDavSyncRepository(database.webDavSyncDao(), otp, vault, cipher, database)
            val second = WebDavSyncRepository(dbB.webDavSyncDao(), otpB, vaultB, cipher, dbB)
            for (client in listOf(first, second)) {
                client.saveConfig("", "http://127.0.0.1:${server.address.port}/backup/", "user", "login", "sync-password", false)
            }
            otp.add(account())
            first.pushNow("test")
            second.applyPullPreview(second.preparePullPreview(), emptyMap())
            otp.add(account().copy(issuer = "A", secret = byteArrayOf(2, 3, 4)))
            otpB.add(account().copy(issuer = "B", secret = byteArrayOf(3, 4, 5)))
            first.syncPendingIfPossible("test")
            val before = remote.get()
            assertThrows(WebDavVersionException::class.java) { runBlocking { second.syncPendingIfPossible("test") } }
            assertEquals(before, remote.get())
            assertEquals(1, dbB.webDavSyncDao().countPendingOutbox())
            second.applyPullPreview(second.preparePullPreview(), emptyMap())
            second.syncPendingIfPossible("test")
            val merged = WebDavSyncBackupCodec.decrypt(remote.get(), "sync-password")
            assertEquals(setOf("issuer", "A", "B"), merged.accounts.map { it.issuer }.toSet())
            assertEquals(listOf("*", "\"v1\"", "\"v2\""), conditions)
        } finally {
            server.stop(0)
            dbB.close()
        }
    }

    @Test
    fun legacyMacBackupRestoresVaultAndLinks() = runBlocking {
        val file = generateSequence(java.io.File(System.getProperty("user.dir") ?: ".")) { it.parentFile }
            .map { it.resolve("test-vectors/backup-format-cases.json") }.first { it.isFile }
        val cases = org.json.JSONObject(file.readText()).getJSONArray("full_sync_plaintext_cases")
        val input = (0 until cases.length()).map { cases.getJSONObject(it).getJSONObject("input") }
            .single { it.getString("format") == "com.liaofl.2fa.backup.plaintext" }
        val sync = WebDavSyncRepository(database.webDavSyncDao(), otp, vault, cipher, database)
        val expected = LocalBackupImportPreview(1, 1, 1)
        assertEquals(expected, sync.previewLocalDetectedBackup(input.toString()))
        val encrypted = requireNotNull(com.liaofl.twofa.core.rust.RustOtpCore.encodeEncryptedBackupOrNull(
            input.getJSONObject("payload"), "test-password",
        ))
        assertEquals(expected, sync.previewLocalDetectedBackup(encrypted, "test-password"))
        val damaged = org.json.JSONObject(input.getJSONObject("payload").toString()).put("vault", org.json.JSONObject.NULL)
        val damagedEncrypted = requireNotNull(com.liaofl.twofa.core.rust.RustOtpCore.encodeEncryptedBackupOrNull(
            damaged, "test-password",
        ))
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { sync.previewLocalDetectedBackup(damagedEncrypted, "test-password") }
        }
        assertTrue(otp.exportSyncAccounts().isEmpty())
        sync.importLocalDetectedBackup(input.toString())
        val snapshot = vault.exportSyncSnapshot()
        assertEquals("macOS note", snapshot.logins.single().notes)
        assertEquals("https://example.com", snapshot.urls.single().url)
        assertEquals(listOf(otp.exportSyncAccounts().single().id), snapshot.logins.single().linkedOtpAccountIds)
    }

    @Test
    fun recoveryArchivesUnreadableRecordsBeforeReplacingThem() = runBlocking {
        val account = account()
        otp.add(account)
        val original = database.totpAccountDao().getAll().single()
        val sync = WebDavSyncRepository(database.webDavSyncDao(), otp, vault, cipher, database)
        val backup = sync.exportLocalPlaintextBackup("test")
        database.totpAccountDao().upsert(original.copy(encryptedSecret = byteArrayOf(9, 9, 9)))
        assertThrows(Exception::class.java) { runBlocking { otp.observeAccounts().first() } }
        sync.importLocalDetectedBackup(backup, recoverUnreadableLocalData = true)
        assertEquals(account.accountName, otp.observeAccounts().first().single().accountName)
        val directory = java.io.File(requireNotNull(database.openHelper.writableDatabase.path)).parentFile!!
        val archives = directory.listFiles { file -> file.name.startsWith("twofa-unreadable-") }.orEmpty()
        assertTrue(archives.any { file -> file.readText().contains("CQkJ") })
        assertEquals(1, database.webDavSyncDao().getPendingOutbox().size)
    }

    @Test
    fun recoveryFailureRollsBackReplacementAndKeepsUnreadableCiphertext() = runBlocking {
        otp.add(account())
        val sync = WebDavSyncRepository(database.webDavSyncDao(), otp, vault, cipher, database)
        val backup = sync.exportLocalPlaintextBackup("test")
        val damaged = database.totpAccountDao().getAll().single().copy(encryptedSecret = byteArrayOf(9, 9, 9))
        database.totpAccountDao().upsert(damaged)
        val pendingBefore = database.webDavSyncDao().getPendingOutbox().size
        rejectOutboxWrites()
        assertThrows(Exception::class.java) {
            runBlocking { sync.importLocalDetectedBackup(backup, recoverUnreadableLocalData = true) }
        }
        org.junit.Assert.assertArrayEquals(damaged.encryptedSecret, database.totpAccountDao().getAll().single().encryptedSecret)
        assertEquals(pendingBefore, database.webDavSyncDao().getPendingOutbox().size)
    }

    private fun rejectOutboxWrites() {
        database.openHelper.writableDatabase.execSQL(
            "CREATE TRIGGER reject_outbox BEFORE INSERT ON sync_outbox BEGIN SELECT RAISE(ABORT, 'test failure'); END",
        )
    }

    private fun account() = TotpAccount("issuer", "user", byteArrayOf(1, 2, 3))
}
