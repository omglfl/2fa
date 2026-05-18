package com.liaofl.twofa.core.totp

import java.util.UUID

data class TotpAccount(
    val issuer: String,
    val accountName: String,
    val secret: ByteArray,
    val algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    val digits: Int = 6,
    val periodSeconds: Int = 30,
    val id: String = UUID.randomUUID().toString(),
    val favorite: Boolean = false,
    val sortIndex: Int = 0,
    val createdAtEpochSeconds: Long = currentEpochSeconds(),
    val updatedAtEpochSeconds: Long = createdAtEpochSeconds,
) {
    init {
        require(issuer.trim().isNotEmpty()) { "Issuer must not be empty." }
        require(accountName.trim().isNotEmpty()) { "Account name must not be empty." }
        require(secret.isNotEmpty()) { "Secret must not be empty." }
        require(digits in 6..8) { "Digits must be between 6 and 8." }
        require(periodSeconds >= 10) { "Period must be at least 10 seconds." }
    }

    fun currentCode(unixTimeSeconds: Long): String =
        TotpGenerator.generate(
            secret = secret,
            unixTimeSeconds = unixTimeSeconds,
            periodSeconds = periodSeconds,
            digits = digits,
            algorithm = algorithm,
        )

    fun secondsRemaining(unixTimeSeconds: Long): Int {
        val elapsed = (unixTimeSeconds % periodSeconds).toInt()
        return periodSeconds - elapsed
    }
}

private fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000
