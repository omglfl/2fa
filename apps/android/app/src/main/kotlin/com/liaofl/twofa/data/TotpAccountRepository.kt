package com.liaofl.twofa.data

import com.liaofl.twofa.core.totp.TotpAccount
import com.liaofl.twofa.core.totp.TotpAlgorithm
import java.security.MessageDigest
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

class TotpAccountRepository(
    private val dao: TotpAccountDao,
    private val secretCipher: SecretCipher,
) {
    fun observeAccounts(): Flow<List<TotpAccount>> =
        dao.observeAll().map { entities ->
            entities.map { entity -> entity.toDomain() }
        }.flowOn(Dispatchers.IO)

    suspend fun add(account: TotpAccount) = withContext(Dispatchers.IO) {
        val encrypted = secretCipher.encrypt(account.secret)
        dao.upsert(
            account.toEntity(
                encryptedSecret = encrypted.ciphertext,
                secretIv = encrypted.iv,
                sortIndex = dao.count(),
            ),
        )
    }

    suspend fun update(account: TotpAccount) = withContext(Dispatchers.IO) {
        val encrypted = secretCipher.encrypt(account.secret)
        dao.upsert(
            account.toEntity(
                encryptedSecret = encrypted.ciphertext,
                secretIv = encrypted.iv,
                sortIndex = account.sortIndex,
            ),
        )
    }

    suspend fun delete(account: TotpAccount) = withContext(Dispatchers.IO) {
        dao.deleteById(account.id)
    }

    suspend fun exportEncryptedBackup(password: String, appVersion: String): String = withContext(Dispatchers.IO) {
        EncryptedBackupCodec.encrypt(
            accounts = dao.getAll().map { entity -> entity.toDomain() },
            password = password,
            appVersion = appVersion,
        )
    }

    suspend fun importEncryptedBackup(json: String, password: String): Int = withContext(Dispatchers.IO) {
        val existingAccounts = dao.getAll().map { entity -> entity.toDomain() }
        val existingKeys = existingAccounts.map { account -> account.deduplicationKey() }.toMutableSet()
        val existingIds = existingAccounts.map { account -> account.id }.toMutableSet()
        val importedAccounts = EncryptedBackupCodec.decrypt(json = json, password = password)
        var importedCount = 0

        importedAccounts.forEach { imported ->
            val key = imported.deduplicationKey()
            if (existingKeys.add(key)) {
                val account = if (existingIds.add(imported.id)) {
                    imported
                } else {
                    imported.copy(id = UUID.randomUUID().toString())
                }
                add(account)
                importedCount += 1
            }
        }

        importedCount
    }

    private fun TotpAccountEntity.toDomain(): TotpAccount =
        TotpAccount(
            id = id,
            issuer = issuer,
            accountName = accountName,
            secret = secretCipher.decrypt(
                EncryptedSecret(
                    ciphertext = encryptedSecret,
                    iv = secretIv,
                ),
            ),
            algorithm = TotpAlgorithm.valueOf(algorithm),
            digits = digits,
            periodSeconds = periodSeconds,
            favorite = favorite,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
        )

    private fun TotpAccount.toEntity(
        encryptedSecret: ByteArray,
        secretIv: ByteArray,
        sortIndex: Int,
    ): TotpAccountEntity =
        TotpAccountEntity(
            id = id,
            issuer = issuer,
            accountName = accountName,
            encryptedSecret = encryptedSecret,
            secretIv = secretIv,
            algorithm = algorithm.name,
            digits = digits,
            periodSeconds = periodSeconds,
            favorite = favorite,
            sortIndex = sortIndex,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
        )

    private fun TotpAccount.deduplicationKey(): String =
        listOf(
            issuer.trim().lowercase(),
            accountName.trim().lowercase(),
            secret.sha256Hex(),
        ).joinToString(separator = "\u001f")

    private fun ByteArray.sha256Hex(): String =
        MessageDigest.getInstance("SHA-256")
            .digest(this)
            .joinToString(separator = "") { byte -> "%02x".format(byte) }
}
