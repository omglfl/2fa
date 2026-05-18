package com.liaofl.twofa.core.totp

import java.io.ByteArrayOutputStream

object Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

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
