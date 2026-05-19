package com.liaofl.twofa.core.totp

import java.io.ByteArrayOutputStream

object Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun encode(bytes: ByteArray): String {
        require(bytes.isNotEmpty()) { "Base32 bytes must not be empty." }

        val output = StringBuilder()
        var buffer = 0
        var bitsLeft = 0

        for (byte in bytes) {
            buffer = (buffer shl 8) or (byte.toInt() and 0xff)
            bitsLeft += 8

            while (bitsLeft >= 5) {
                output.append(ALPHABET[(buffer shr (bitsLeft - 5)) and 0x1f])
                bitsLeft -= 5
            }
        }

        if (bitsLeft > 0) {
            output.append(ALPHABET[(buffer shl (5 - bitsLeft)) and 0x1f])
        }

        while (output.length % 8 != 0) {
            output.append('=')
        }

        return output.toString()
    }

    fun decode(value: String): ByteArray {
        val normalized = value
            .trim()
            .replace(" ", "")
            .replace("-", "")
            .trimEnd('=')
            .uppercase()

        require(normalized.isNotEmpty()) { "Base32 value must not be empty." }

        var buffer = 0
        var bitsLeft = 0
        val output = ByteArrayOutputStream()

        for (char in normalized) {
            val index = ALPHABET.indexOf(char)
            require(index >= 0) { "Invalid Base32 character: $char" }

            buffer = (buffer shl 5) or index
            bitsLeft += 5

            if (bitsLeft >= 8) {
                output.write((buffer shr (bitsLeft - 8)) and 0xff)
                bitsLeft -= 8
            }
        }

        return output.toByteArray()
    }
}
