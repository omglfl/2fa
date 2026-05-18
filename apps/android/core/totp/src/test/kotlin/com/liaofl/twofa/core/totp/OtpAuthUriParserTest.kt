package com.liaofl.twofa.core.totp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class OtpAuthUriParserTest {
    @Test
    fun parsesStandardIssuerAndAccount() {
        val account = OtpAuthUriParser.parse(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        )

        assertEquals("Example", account.issuer)
        assertEquals("alice@example.com", account.accountName)
        assertEquals(TotpAlgorithm.SHA1, account.algorithm)
        assertEquals(6, account.digits)
        assertEquals(30, account.periodSeconds)
    }

    @Test
    fun parsesEncodedLabelAndExplicitParameters() {
        val account = OtpAuthUriParser.parse(
            "otpauth://totp/Example%20Inc%3Aalice%2Bwork%40example.com" +
                "?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Inc&algorithm=SHA256&digits=8&period=60",
        )

        assertEquals("Example Inc", account.issuer)
        assertEquals("alice+work@example.com", account.accountName)
        assertEquals(TotpAlgorithm.SHA256, account.algorithm)
        assertEquals(8, account.digits)
        assertEquals(60, account.periodSeconds)
    }

    @Test
    fun rejectsMissingSecret() {
        val error = assertThrows(OtpAuthUriParseException::class.java) {
            OtpAuthUriParser.parse("otpauth://totp/Example:alice@example.com?issuer=Example")
        }

        assertEquals(OtpAuthUriError.MISSING_SECRET, error.error)
    }

    @Test
    fun rejectsUnsupportedAlgorithm() {
        val error = assertThrows(OtpAuthUriParseException::class.java) {
            OtpAuthUriParser.parse(
                "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=MD5",
            )
        }

        assertEquals(OtpAuthUriError.UNSUPPORTED_ALGORITHM, error.error)
    }

    @Test
    fun rejectsUnsupportedType() {
        val error = assertThrows(OtpAuthUriParseException::class.java) {
            OtpAuthUriParser.parse(
                "otpauth://hotp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&counter=1",
            )
        }

        assertEquals(OtpAuthUriError.UNSUPPORTED_TYPE, error.error)
    }
}
