package com.liaofl.twofa.core.totp

object TotpGenerator {
    fun generate(
        secret: ByteArray,
        unixTimeSeconds: Long,
        periodSeconds: Int = 30,
        digits: Int = 6,
        algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    ): String {
        require(secret.isNotEmpty()) { "Secret must not be empty." }
        require(periodSeconds >= 10) { "Period must be at least 10 seconds." }
        require(digits in 6..8) { "Digits must be between 6 and 8." }
        require(unixTimeSeconds >= 0) { "Unix time must not be negative." }

        val counter = unixTimeSeconds / periodSeconds
        return HotpGenerator.generate(
            secret = secret,
            counter = counter,
            digits = digits,
            algorithm = algorithm,
        )
    }
}
