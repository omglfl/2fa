package com.liaofl.twofa.core.totp

import java.net.URI
import java.net.URLDecoder
import java.util.Base64

object GoogleAuthenticatorMigrationParser {
    fun parse(value: String): List<TotpAccount> {
        val uri = try {
            URI(value.trim())
        } catch (error: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid Google Authenticator migration URI.", error)
        }
        require(uri.scheme.equals("otpauth-migration", ignoreCase = true)) {
            "Invalid Google Authenticator migration scheme."
        }
        require(uri.host.equals("offline", ignoreCase = true)) {
            "Unsupported Google Authenticator migration host."
        }

        val data = parseQuery(uri.rawQuery)["data"]?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("Google Authenticator migration URI is missing data.")
        val payload = MigrationPayloadReader(decodeMigrationData(data)).read()
        require(payload.isNotEmpty()) { "Google Authenticator migration payload has no accounts." }
        return payload
    }

    private fun decodeMigrationData(value: String): ByteArray {
        val decoded = URLDecoder.decode(value, Charsets.UTF_8.name())
            .replace(" ", "+")
            .trim()
        val padded = decoded + "=".repeat((4 - decoded.length % 4) % 4)
        return try {
            Base64.getDecoder().decode(padded)
        } catch (standardError: IllegalArgumentException) {
            Base64.getUrlDecoder().decode(padded)
        }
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
                    parameter.substring(0, separatorIndex).lowercase() to parameter.substring(separatorIndex + 1)
                }
            }
            .toMap()
    }
}

private class MigrationPayloadReader(payload: ByteArray) {
    private val reader = ProtoReader(payload)

    fun read(): List<TotpAccount> =
        buildList {
            while (reader.hasRemaining()) {
                val tag = reader.readTag()
                if (tag.fieldNumber == 1 && tag.wireType == WIRE_LENGTH_DELIMITED) {
                    add(readOtpParameters(reader.readLengthDelimited()))
                } else {
                    reader.skip(tag.wireType)
                }
            }
        }

    private fun readOtpParameters(bytes: ByteArray): TotpAccount {
        val paramReader = ProtoReader(bytes)
        var secret = ByteArray(0)
        var name = ""
        var issuer = ""
        var algorithmNumber = 1L
        var digitsNumber = 1L
        var typeNumber = 2L
        var counter = 0L

        while (paramReader.hasRemaining()) {
            val tag = paramReader.readTag()
            when (tag.fieldNumber) {
                1 -> secret = paramReader.readLengthDelimited()
                2 -> name = paramReader.readString()
                3 -> issuer = paramReader.readString()
                4 -> algorithmNumber = paramReader.readVarint()
                5 -> digitsNumber = paramReader.readVarint()
                6 -> typeNumber = paramReader.readVarint()
                7 -> counter = paramReader.readVarint()
                else -> paramReader.skip(tag.wireType)
            }
        }

        val (labelIssuer, labelAccount) = splitLabel(name.trim())
        val canonicalIssuer = issuer.trim().takeIf { it.isNotEmpty() }
            ?: labelIssuer
            ?: "Unknown"
        val accountName = labelAccount.takeIf { it.isNotEmpty() }
            ?: throw IllegalArgumentException("Google Authenticator migration account is missing name.")
        val type = when (typeNumber) {
            0L, 2L -> OtpType.TOTP
            1L -> OtpType.HOTP
            else -> throw IllegalArgumentException("Unsupported Google Authenticator OTP type.")
        }

        return TotpAccount(
            issuer = canonicalIssuer,
            accountName = accountName,
            secret = secret,
            type = type,
            algorithm = parseAlgorithm(algorithmNumber),
            digits = parseDigits(digitsNumber),
            periodSeconds = 30,
            counter = if (type == OtpType.HOTP) counter else 0,
        )
    }

    private fun splitLabel(label: String): Pair<String?, String> {
        val separatorIndex = label.indexOf(':')
        if (separatorIndex < 0) {
            return null to label
        }
        return label.substring(0, separatorIndex).trim().takeIf { it.isNotEmpty() } to
            label.substring(separatorIndex + 1).trim()
    }

    private fun parseAlgorithm(value: Long): TotpAlgorithm =
        when (value) {
            0L, 1L -> TotpAlgorithm.SHA1
            2L -> TotpAlgorithm.SHA256
            3L -> TotpAlgorithm.SHA512
            else -> throw IllegalArgumentException("Unsupported Google Authenticator algorithm.")
        }

    private fun parseDigits(value: Long): Int =
        when (value) {
            0L, 1L -> 6
            2L -> 8
            else -> throw IllegalArgumentException("Unsupported Google Authenticator digit count.")
        }
}

private class ProtoReader(private val bytes: ByteArray) {
    private var offset = 0

    fun hasRemaining(): Boolean = offset < bytes.size

    fun readTag(): ProtoTag {
        val key = readVarint()
        return ProtoTag(
            fieldNumber = (key ushr 3).toInt(),
            wireType = (key and 0x07).toInt(),
        )
    }

    fun readVarint(): Long {
        var result = 0L
        var shift = 0
        while (shift < Long.SIZE_BITS) {
            require(offset < bytes.size) { "Unexpected end of protobuf varint." }
            val byte = bytes[offset++].toInt() and 0xff
            result = result or ((byte and 0x7f).toLong() shl shift)
            if ((byte and 0x80) == 0) {
                return result
            }
            shift += 7
        }
        throw IllegalArgumentException("Protobuf varint is too long.")
    }

    fun readLengthDelimited(): ByteArray {
        val length = readVarint().toInt()
        require(length >= 0 && offset + length <= bytes.size) { "Invalid protobuf length." }
        return bytes.copyOfRange(offset, offset + length).also {
            offset += length
        }
    }

    fun readString(): String =
        readLengthDelimited().toString(Charsets.UTF_8)

    fun skip(wireType: Int) {
        when (wireType) {
            WIRE_VARINT -> readVarint()
            WIRE_64_BIT -> offset += Long.SIZE_BYTES
            WIRE_LENGTH_DELIMITED -> offset += readVarint().toInt()
            WIRE_32_BIT -> offset += Int.SIZE_BYTES
            else -> throw IllegalArgumentException("Unsupported protobuf wire type: $wireType")
        }
        require(offset <= bytes.size) { "Unexpected end of protobuf field." }
    }
}

private data class ProtoTag(
    val fieldNumber: Int,
    val wireType: Int,
)

private const val WIRE_VARINT = 0
private const val WIRE_64_BIT = 1
private const val WIRE_LENGTH_DELIMITED = 2
private const val WIRE_32_BIT = 5
