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
        (0 until 20).map { index -> async(Dispatchers.IO) { vault.linkOtp(owners[index % 2], account.id) } }.awaitAll()
        assertEquals(1, vault.observeAllLogins().first().count { account.id in it.linkedOtpAccountIds })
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
