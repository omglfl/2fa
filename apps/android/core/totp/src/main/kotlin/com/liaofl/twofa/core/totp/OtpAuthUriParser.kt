package com.liaofl.twofa.core.totp

import java.net.URI
import java.net.URLDecoder

object OtpAuthUriParser {
    fun parse(value: String): TotpAccount {
        val uri = try {
            URI(value.trim())
        } catch (error: IllegalArgumentException) {
            throw OtpAuthUriParseException(OtpAuthUriError.INVALID_URI, error)
        }

        if (uri.scheme?.equals("otpauth", ignoreCase = true) != true) {
            throw OtpAuthUriParseException(OtpAuthUriError.INVALID_SCHEME)
        }

        val type = parseType(uri.host)

        val label = decode(uri.rawPath.orEmpty().removePrefix("/")).trim()
        if (label.isEmpty()) {
            throw OtpAuthUriParseException(OtpAuthUriError.MISSING_ACCOUNT)
        }

        val query = parseQuery(uri.rawQuery)
        val secretText = query["secret"]?.trim()
        if (secretText.isNullOrEmpty()) {
            throw OtpAuthUriParseException(OtpAuthUriError.MISSING_SECRET)
        }

        val secret = try {
            Base32.decode(secretText)
        } catch (error: IllegalArgumentException) {
            throw OtpAuthUriParseException(OtpAuthUriError.INVALID_SECRET, error)
        }

        val (labelIssuer, labelAccount) = splitLabel(label)
        val issuer = query["issuer"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: labelIssuer
            ?: labelAccount.trim().takeIf { it.isNotEmpty() }
        val accountName = labelAccount.trim()

        if (issuer.isNullOrEmpty()) {
            throw OtpAuthUriParseException(OtpAuthUriError.MISSING_ISSUER)
        }
        if (accountName.isEmpty()) {
            throw OtpAuthUriParseException(OtpAuthUriError.MISSING_ACCOUNT)
        }

        return TotpAccount(
            issuer = issuer,
            accountName = accountName,
            secret = secret,
            type = type,
            algorithm = parseAlgorithm(query["algorithm"]),
            digits = parseDigits(type = type, value = query["digits"]),
            periodSeconds = parsePeriod(query["period"]),
            counter = if (type == OtpType.HOTP) parseCounter(query["counter"]) else 0,
        )
    }

    private fun parseType(value: String?): OtpType =
        when {
            value.equals("totp", ignoreCase = true) -> OtpType.TOTP
            value.equals("hotp", ignoreCase = true) -> OtpType.HOTP
            value.equals("steam", ignoreCase = true) -> OtpType.STEAM
            else -> throw OtpAuthUriParseException(OtpAuthUriError.UNSUPPORTED_TYPE)
        }

    private fun splitLabel(label: String): Pair<String?, String> {
        val separatorIndex = label.indexOf(':')
        if (separatorIndex < 0) {
            return null to label
        }

        return label.substring(0, separatorIndex).trim() to label.substring(separatorIndex + 1).trim()
    }

    private fun parseAlgorithm(value: String?): TotpAlgorithm {
        if (value.isNullOrBlank()) {
            return TotpAlgorithm.SHA1
        }

        return TotpAlgorithm.entries.firstOrNull { it.name.equals(value.trim(), ignoreCase = true) }
            ?: throw OtpAuthUriParseException(OtpAuthUriError.UNSUPPORTED_ALGORITHM)
    }

    private fun parseDigits(type: OtpType, value: String?): Int {
        if (type == OtpType.STEAM) {
            if (value.isNullOrBlank()) {
                return 5
            }
            val digits = value.toIntOrNull() ?: throw OtpAuthUriParseException(OtpAuthUriError.INVALID_DIGITS)
            if (digits != 5) {
                throw OtpAuthUriParseException(OtpAuthUriError.INVALID_DIGITS)
            }
            return digits
        }

        if (value.isNullOrBlank()) {
            return 6
        }

        val digits = value.toIntOrNull() ?: throw OtpAuthUriParseException(OtpAuthUriError.INVALID_DIGITS)
        if (digits !in 6..8) {
            throw OtpAuthUriParseException(OtpAuthUriError.INVALID_DIGITS)
        }
        return digits
    }

    private fun parsePeriod(value: String?): Int {
        if (value.isNullOrBlank()) {
            return 30
        }

        val period = value.toIntOrNull() ?: throw OtpAuthUriParseException(OtpAuthUriError.INVALID_PERIOD)
        if (period < 10) {
            throw OtpAuthUriParseException(OtpAuthUriError.INVALID_PERIOD)
        }
        return period
    }

    private fun parseCounter(value: String?): Long {
        if (value.isNullOrBlank()) {
            throw OtpAuthUriParseException(OtpAuthUriError.MISSING_COUNTER)
        }

        val counter = value.toLongOrNull() ?: throw OtpAuthUriParseException(OtpAuthUriError.INVALID_COUNTER)
        if (counter < 0) {
            throw OtpAuthUriParseException(OtpAuthUriError.INVALID_COUNTER)
        }
        return counter
    }

    private fun parseQuery(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) {
            return emptyMap()
        }

        return rawQuery
            .split("&")
            .filter { it.isNotBlank() }
            .mapNotNull { parameter ->
                val separatorIndex = parameter.indexOf('=')
                if (separatorIndex < 0) {
                    null
                } else {
                    val key = decode(parameter.substring(0, separatorIndex)).trim().lowercase()
                    val value = decode(parameter.substring(separatorIndex + 1))
                    key to value
                }
            }
            .toMap()
    }

    private fun decode(value: String): String =
        URLDecoder.decode(value, Charsets.UTF_8.name())
}

class OtpAuthUriParseException(
    val error: OtpAuthUriError,
    cause: Throwable? = null,
) : IllegalArgumentException(error.code, cause)

enum class OtpAuthUriError(val code: String) {
    INVALID_URI("invalid_uri"),
    INVALID_SCHEME("invalid_scheme"),
    UNSUPPORTED_TYPE("unsupported_type"),
    MISSING_SECRET("missing_secret"),
    INVALID_SECRET("invalid_secret"),
    MISSING_ISSUER("missing_issuer"),
    MISSING_ACCOUNT("missing_account"),
    UNSUPPORTED_ALGORITHM("unsupported_algorithm"),
    INVALID_DIGITS("invalid_digits"),
    INVALID_PERIOD("invalid_period"),
    MISSING_COUNTER("missing_counter"),
    INVALID_COUNTER("invalid_counter"),
}
