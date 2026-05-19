package com.liaofl.twofa.core.totp

import java.io.ByteArrayOutputStream
import java.net.URLEncoder
import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class OtpAuthImportParserTest {
    @Test
    fun parsesGoogleAuthenticatorMigrationUri() {
        val uri = googleMigrationUri(
            otpParameter(
                secret = Base32.decode("JBSWY3DPEHPK3PXP"),
                name = "Example:alice@example.com",
                issuer = "Example",
                type = 2,
                algorithm = 1,
                digits = 1,
            ),
            otpParameter(
                secret = Base32.decode("JBSWY3DPEHPK3PXP"),
                name = "Example:bob@example.com",
                issuer = "Example",
                type = 1,
                counter = 7,
            ),
        )

        val accounts = OtpAuthImportParser.parse(uri)

        assertEquals(2, accounts.size)
        assertEquals(OtpType.TOTP, accounts[0].type)
        assertEquals("Example", accounts[0].issuer)
        assertEquals("alice@example.com", accounts[0].accountName)
        assertArrayEquals(Base32.decode("JBSWY3DPEHPK3PXP"), accounts[0].secret)
        assertEquals(6, accounts[0].digits)

        assertEquals(OtpType.HOTP, accounts[1].type)
        assertEquals("bob@example.com", accounts[1].accountName)
        assertEquals(7L, accounts[1].counter)
    }

    private fun googleMigrationUri(vararg parameters: ByteArray): String {
        val payload = ByteArrayOutputStream()
        parameters.forEach { parameter -> payload.write(fieldBytes(1, parameter)) }
        val data = Base64.getEncoder().withoutPadding().encodeToString(payload.toByteArray())
        return "otpauth-migration://offline?data=${encode(data)}"
    }

    private fun otpParameter(
        secret: ByteArray,
        name: String,
        issuer: String,
        type: Long,
        algorithm: Long = 1,
        digits: Long = 1,
        counter: Long = 0,
    ): ByteArray =
        ByteArrayOutputStream().apply {
            write(fieldBytes(1, secret))
            write(fieldString(2, name))
            write(fieldString(3, issuer))
            write(fieldVarint(4, algorithm))
            write(fieldVarint(5, digits))
            write(fieldVarint(6, type))
            if (counter > 0) {
                write(fieldVarint(7, counter))
            }
        }.toByteArray()

    private fun fieldString(number: Int, value: String): ByteArray =
        fieldBytes(number, value.toByteArray(Charsets.UTF_8))

    private fun fieldBytes(number: Int, value: ByteArray): ByteArray =
        ByteArrayOutputStream().apply {
            write(varint(((number shl 3) or 2).toLong()))
            write(varint(value.size.toLong()))
            write(value)
        }.toByteArray()

    private fun fieldVarint(number: Int, value: Long): ByteArray =
        ByteArrayOutputStream().apply {
            write(varint((number shl 3).toLong()))
            write(varint(value))
        }.toByteArray()

    private fun varint(value: Long): ByteArray {
        var remaining = value
        val output = ByteArrayOutputStream()
        while (true) {
            if ((remaining and 0x7f.inv().toLong()) == 0L) {
                output.write(remaining.toInt())
                return output.toByteArray()
            }
            output.write(((remaining and 0x7f) or 0x80).toInt())
            remaining = remaining ushr 7
        }
    }

    private fun encode(value: String): String =
        URLEncoder.encode(value, Charsets.UTF_8.name())
}
