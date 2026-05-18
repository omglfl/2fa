package com.liaofl.twofa.data

import com.liaofl.twofa.core.totp.TotpAccount
import com.liaofl.twofa.core.totp.TotpAlgorithm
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
}
