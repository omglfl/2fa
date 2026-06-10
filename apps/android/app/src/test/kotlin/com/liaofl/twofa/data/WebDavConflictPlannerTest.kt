package com.liaofl.twofa.data

import com.liaofl.twofa.core.totp.Base32
import com.liaofl.twofa.core.totp.TotpAccount
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WebDavConflictPlannerTest {
    @Test
    fun detectsConflictsOnlyWhenBothSidesChangedAfterLastSync() {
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

        val localChanged = snapshot(accounts = listOf(otpAccount(issuer = "Local", updatedAt = 20)))
        val conflicts = WebDavConflictPlanner.buildConflicts(
            localSnapshot = localChanged,
            remoteSnapshot = remote,
            lastSyncedAtEpochSeconds = 10,
        )

        assertEquals(1, conflicts.size)
        assertEquals("OTP:otp-1", conflicts[0].key)
        assertEquals(WebDavConflictChoice.REMOTE, conflicts[0].defaultChoice)
    }

    @Test
    fun defaultsToNewerLocalVaultGroup() {
        val local = snapshot(groups = listOf(vaultGroup(name = "Local", updatedAt = 40)))
        val remote = snapshot(groups = listOf(vaultGroup(name = "Remote", updatedAt = 30)))

        val conflicts = WebDavConflictPlanner.buildConflicts(
            localSnapshot = local,
            remoteSnapshot = remote,
            lastSyncedAtEpochSeconds = 10,
        )

        assertEquals(1, conflicts.size)
        assertEquals("VAULT_GROUP:group-1", conflicts[0].key)
        assertEquals(WebDavConflictType.VAULT_GROUP, conflicts[0].type)
        assertEquals(WebDavConflictChoice.LOCAL, conflicts[0].defaultChoice)
    }

    @Test
    fun loginConflictSummaryDoesNotExposePasswords() {
        val local = snapshot(logins = listOf(vaultLogin(password = "local-secret", updatedAt = 20)))
        val remote = snapshot(logins = listOf(vaultLogin(password = "remote-secret", updatedAt = 30)))

        val conflicts = WebDavConflictPlanner.buildConflicts(
            localSnapshot = local,
            remoteSnapshot = remote,
            lastSyncedAtEpochSeconds = 10,
        )

        assertEquals(1, conflicts.size)
        assertEquals("VAULT_LOGIN:login-1", conflicts[0].key)
        assertEquals(WebDavConflictType.VAULT_LOGIN, conflicts[0].type)
        assertEquals(WebDavConflictChoice.REMOTE, conflicts[0].defaultChoice)
        assertTrue(conflicts[0].localSummary.contains("密码：不同"))
        assertFalse(conflicts[0].localSummary.contains("local-secret"))
        assertFalse(conflicts[0].remoteSummary.contains("remote-secret"))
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
}
