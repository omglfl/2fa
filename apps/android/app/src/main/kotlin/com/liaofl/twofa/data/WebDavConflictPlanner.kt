package com.liaofl.twofa.data

import com.liaofl.twofa.core.totp.TotpAccount
import java.time.Instant

internal object WebDavConflictPlanner {
    fun buildConflicts(
        localSnapshot: WebDavSyncSnapshot,
        remoteSnapshot: WebDavSyncSnapshot,
        lastSyncedAtEpochSeconds: Long?,
    ): List<WebDavConflictItem> = buildList {
        remoteSnapshot.accounts.forEach { remoteAccount ->
            val localAccount = localSnapshot.accounts.firstOrNull { account -> account.id == remoteAccount.id }
                ?: localSnapshot.accounts.firstOrNull { account -> account.secret.contentEquals(remoteAccount.secret) }
            if (
                localAccount != null &&
                !localAccount.contentEquals(remoteAccount) &&
                isUpdateConflict(
                    localUpdatedAtEpochSeconds = localAccount.updatedAtEpochSeconds,
                    remoteUpdatedAtEpochSeconds = remoteAccount.updatedAtEpochSeconds,
                    lastSyncedAtEpochSeconds = lastSyncedAtEpochSeconds,
                )
            ) {
                add(
                    WebDavConflictItem(
                        key = "OTP:${remoteAccount.id}",
                        type = WebDavConflictType.OTP,
                        localId = localAccount.id,
                        remoteId = remoteAccount.id,
                        title = "2FA：${remoteAccount.issuer} / ${remoteAccount.accountName}",
                        localSummary = localAccount.toConflictSummary(),
                        remoteSummary = remoteAccount.toConflictSummary(),
                        localUpdatedAtEpochSeconds = localAccount.updatedAtEpochSeconds,
                        remoteUpdatedAtEpochSeconds = remoteAccount.updatedAtEpochSeconds,
                        defaultChoice = defaultConflictChoice(
                            localUpdatedAtEpochSeconds = localAccount.updatedAtEpochSeconds,
                            remoteUpdatedAtEpochSeconds = remoteAccount.updatedAtEpochSeconds,
                        ),
                    ),
                )
            }
        }

        val localGroupsById = localSnapshot.vault.groups.associateBy { group -> group.id }
        remoteSnapshot.vault.groups.forEach { remoteGroup ->
            val localGroup = localGroupsById[remoteGroup.id]
            if (
                localGroup != null &&
                !localGroup.contentEquals(remoteGroup) &&
                isUpdateConflict(
                    localUpdatedAtEpochSeconds = localGroup.updatedAtEpochSeconds,
                    remoteUpdatedAtEpochSeconds = remoteGroup.updatedAtEpochSeconds,
                    lastSyncedAtEpochSeconds = lastSyncedAtEpochSeconds,
                )
            ) {
                add(
                    WebDavConflictItem(
                        key = "VAULT_GROUP:${remoteGroup.id}",
                        type = WebDavConflictType.VAULT_GROUP,
                        localId = localGroup.id,
                        remoteId = remoteGroup.id,
                        title = "密码库分组：${remoteGroup.name}",
                        localSummary = localGroup.toConflictSummary(),
                        remoteSummary = remoteGroup.toConflictSummary(),
                        localUpdatedAtEpochSeconds = localGroup.updatedAtEpochSeconds,
                        remoteUpdatedAtEpochSeconds = remoteGroup.updatedAtEpochSeconds,
                        defaultChoice = defaultConflictChoice(
                            localUpdatedAtEpochSeconds = localGroup.updatedAtEpochSeconds,
                            remoteUpdatedAtEpochSeconds = remoteGroup.updatedAtEpochSeconds,
                        ),
                    ),
                )
            }
        }

        val localLoginsById = localSnapshot.vault.logins.associateBy { login -> login.id }
        remoteSnapshot.vault.logins.forEach { remoteLogin ->
            val localLogin = localLoginsById[remoteLogin.id]
            if (
                localLogin != null &&
                !localLogin.contentEquals(remoteLogin) &&
                isUpdateConflict(
                    localUpdatedAtEpochSeconds = localLogin.updatedAtEpochSeconds,
                    remoteUpdatedAtEpochSeconds = remoteLogin.updatedAtEpochSeconds,
                    lastSyncedAtEpochSeconds = lastSyncedAtEpochSeconds,
                )
            ) {
                add(
                    WebDavConflictItem(
                        key = "VAULT_LOGIN:${remoteLogin.id}",
                        type = WebDavConflictType.VAULT_LOGIN,
                        localId = localLogin.id,
                        remoteId = remoteLogin.id,
                        title = "账号密码：${remoteLogin.title}",
                        localSummary = localLogin.toConflictSummary(compareTo = remoteLogin),
                        remoteSummary = remoteLogin.toConflictSummary(compareTo = localLogin),
                        localUpdatedAtEpochSeconds = localLogin.updatedAtEpochSeconds,
                        remoteUpdatedAtEpochSeconds = remoteLogin.updatedAtEpochSeconds,
                        defaultChoice = defaultConflictChoice(
                            localUpdatedAtEpochSeconds = localLogin.updatedAtEpochSeconds,
                            remoteUpdatedAtEpochSeconds = remoteLogin.updatedAtEpochSeconds,
                        ),
                    ),
                )
            }
        }
    }

    private fun isUpdateConflict(
        localUpdatedAtEpochSeconds: Long,
        remoteUpdatedAtEpochSeconds: Long,
        lastSyncedAtEpochSeconds: Long?,
    ): Boolean =
        if (lastSyncedAtEpochSeconds == null) {
            true
        } else {
            localUpdatedAtEpochSeconds > lastSyncedAtEpochSeconds &&
                remoteUpdatedAtEpochSeconds > lastSyncedAtEpochSeconds
        }

    private fun defaultConflictChoice(
        localUpdatedAtEpochSeconds: Long?,
        remoteUpdatedAtEpochSeconds: Long?,
    ): WebDavConflictChoice =
        if ((remoteUpdatedAtEpochSeconds ?: Long.MIN_VALUE) >= (localUpdatedAtEpochSeconds ?: Long.MIN_VALUE)) {
            WebDavConflictChoice.REMOTE
        } else {
            WebDavConflictChoice.LOCAL
        }

    private fun TotpAccount.contentEquals(other: TotpAccount): Boolean =
        issuer == other.issuer &&
            accountName == other.accountName &&
            secret.contentEquals(other.secret) &&
            type == other.type &&
            algorithm == other.algorithm &&
            digits == other.digits &&
            periodSeconds == other.periodSeconds &&
            counter == other.counter &&
            favorite == other.favorite &&
            sortIndex == other.sortIndex

    private fun VaultGroup.contentEquals(other: VaultGroup): Boolean =
        name == other.name &&
            sortIndex == other.sortIndex

    private fun VaultLogin.contentEquals(other: VaultLogin): Boolean =
        groupId == other.groupId &&
            title == other.title &&
            username == other.username &&
            password == other.password &&
            notes == other.notes &&
            sortIndex == other.sortIndex &&
            deletedAtEpochSeconds == other.deletedAtEpochSeconds &&
            linkedOtpAccountIds == other.linkedOtpAccountIds

    private fun TotpAccount.toConflictSummary(): String =
        buildString {
            appendLine("名称：$issuer")
            appendLine("账号：$accountName")
            appendLine("类型：$type")
            appendLine("算法/位数：$algorithm / $digits")
            appendLine(if (type.name == "HOTP") "计数器：$counter" else "周期：${periodSeconds}s")
            append("更新时间：${formatEpochSeconds(updatedAtEpochSeconds)}")
        }

    private fun VaultGroup.toConflictSummary(): String =
        buildString {
            appendLine("名称：$name")
            appendLine("排序：$sortIndex")
            append("更新时间：${formatEpochSeconds(updatedAtEpochSeconds)}")
        }

    private fun VaultLogin.toConflictSummary(compareTo: VaultLogin): String =
        buildString {
            appendLine("标题：$title")
            appendLine("用户名：$username")
            appendLine("密码：${if (password == compareTo.password) "相同" else "不同"}")
            appendLine("备注：${notes.ifBlank { "无" }}")
            appendLine("关联 2FA：${linkedOtpAccountIds.joinToString().ifBlank { "无" }}")
            append("更新时间：${formatEpochSeconds(updatedAtEpochSeconds)}")
        }

    private fun formatEpochSeconds(epochSeconds: Long): String =
        Instant.ofEpochSecond(epochSeconds).toString()
}
