package com.liaofl.twofa.core.totp

object SteamOtpGenerator {
    private const val PERIOD_SECONDS = 30
    private const val CODE_LENGTH = 5
    private const val STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"

    fun generate(secret: ByteArray, unixTimeSeconds: Long): String {
        require(secret.isNotEmpty()) { "Secret must not be empty." }

        var value = HotpGenerator.generateTruncatedInteger(
            secret = secret,
            counter = unixTimeSeconds / PERIOD_SECONDS,
            algorithm = TotpAlgorithm.SHA1,
        )
        val code = StringBuilder(CODE_LENGTH)
        repeat(CODE_LENGTH) {
            code.append(STEAM_ALPHABET[value % STEAM_ALPHABET.length])
            value /= STEAM_ALPHABET.length
        }
        return code.toString()
    }

    fun isValidCode(value: String): Boolean =
        value.length == CODE_LENGTH && value.all { char -> char in STEAM_ALPHABET }
}
