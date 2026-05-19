package com.liaofl.twofa.core.totp

import java.util.UUID

data class TotpAccount(
    val issuer: String,
    val accountName: String,
    val secret: ByteArray,
    val type: OtpType = OtpType.TOTP,
    val algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    val digits: Int = 6,
    val periodSeconds: Int = 30,
    val counter: Long = 0,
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
        if (type == OtpType.STEAM) {
            require(digits == 5) { "Steam digits must be 5." }
        } else {
            require(digits in 6..8) { "Digits must be between 6 and 8." }
        }
        require(periodSeconds >= 10) { "Period must be at least 10 seconds." }
        require(counter >= 0) { "Counter must not be negative." }
    }

    fun currentCode(unixTimeSeconds: Long): String =
        when (type) {
            OtpType.TOTP -> TotpGenerator.generate(
                secret = secret,
                unixTimeSeconds = unixTimeSeconds,
                periodSeconds = periodSeconds,
                digits = digits,
                algorithm = algorithm,
            )

            OtpType.HOTP -> HotpGenerator.generate(
                secret = secret,
                counter = counter,
                digits = digits,
                algorithm = algorithm,
            )

            OtpType.STEAM -> SteamOtpGenerator.generate(
                secret = secret,
                unixTimeSeconds = unixTimeSeconds,
            )
        }

    fun secondsRemaining(unixTimeSeconds: Long): Int {
        val elapsed = (unixTimeSeconds % periodSeconds).toInt()
        return periodSeconds - elapsed
    }
}

private fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000
