package com.liaofl.twofa.core.totp

object OtpAuthImportParser {
    fun parse(value: String): List<TotpAccount> {
        val trimmed = value.trim()
        require(trimmed.isNotEmpty()) { "OTP import value must not be empty." }

        return when {
            trimmed.startsWith(OTP_AUTH_MIGRATION_PREFIX, ignoreCase = true) ->
                GoogleAuthenticatorMigrationParser.parse(trimmed)

            trimmed.startsWith(OTP_AUTH_PREFIX, ignoreCase = true) ->
                listOf(OtpAuthUriParser.parse(trimmed))

            else -> throw IllegalArgumentException("Unsupported OTP import value.")
        }
    }

    fun isSupported(value: String): Boolean {
        val trimmed = value.trim()
        return trimmed.startsWith(OTP_AUTH_PREFIX, ignoreCase = true) ||
            trimmed.startsWith(OTP_AUTH_MIGRATION_PREFIX, ignoreCase = true)
    }
}

const val OTP_AUTH_PREFIX = "otpauth://"
const val OTP_AUTH_MIGRATION_PREFIX = "otpauth-migration://"
