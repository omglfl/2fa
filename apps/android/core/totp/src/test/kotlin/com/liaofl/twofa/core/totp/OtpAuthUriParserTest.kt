package com.liaofl.twofa.core.totp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertArrayEquals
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
        assertEquals(OtpType.TOTP, account.type)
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
        assertEquals(OtpType.TOTP, account.type)
        assertEquals(TotpAlgorithm.SHA256, account.algorithm)
        assertEquals(8, account.digits)
        assertEquals(60, account.periodSeconds)
    }

    @Test
    fun parsesSingleLabelWithoutIssuer() {
        val account = OtpAuthUriParser.parse(
            "otpauth://totp/google?secret=bk2hdxlprafoo64iutba2vkafp7hoz23",
        )

        assertEquals("google", account.issuer)
        assertEquals("google", account.accountName)
        assertEquals(OtpType.TOTP, account.type)
        assertEquals(TotpAlgorithm.SHA1, account.algorithm)
        assertEquals(6, account.digits)
        assertEquals(30, account.periodSeconds)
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
    fun parsesHotpCounter() {
        val account = OtpAuthUriParser.parse(
            "otpauth://hotp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&counter=1",
        )

        assertEquals(OtpType.HOTP, account.type)
        assertEquals(1L, account.counter)
    }

    @Test
    fun parsesHotpSha512Uri() {
        val account = OtpAuthUriParser.parse(
            "otpauth://hotp/Example:alice@example.com" +
                "?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA512&digits=8&counter=42",
        )

        assertEquals("Example", account.issuer)
        assertEquals("alice@example.com", account.accountName)
        assertEquals(OtpType.HOTP, account.type)
        assertEquals(TotpAlgorithm.SHA512, account.algorithm)
        assertEquals(8, account.digits)
        assertEquals(42L, account.counter)
    }

    @Test
    fun parsesSteamUri() {
        val account = OtpAuthUriParser.parse(
            "otpauth://steam/Steam:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Steam",
        )

        assertEquals("Steam", account.issuer)
        assertEquals("alice@example.com", account.accountName)
        assertEquals(OtpType.STEAM, account.type)
        assertEquals(5, account.digits)
        assertEquals(30, account.periodSeconds)
        assertEquals(TotpAlgorithm.SHA1, account.algorithm)
        assertEquals("2KM2P", account.currentCode(1_700_000_000))
    }

    @Test
    fun rejectsUnsupportedType() {
        val error = assertThrows(OtpAuthUriParseException::class.java) {
            OtpAuthUriParser.parse("otpauth://push/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        }

        assertEquals(OtpAuthUriError.UNSUPPORTED_TYPE, error.error)
    }

    @Test
    fun rejectsHotpMissingCounter() {
        val error = assertThrows(OtpAuthUriParseException::class.java) {
            OtpAuthUriParser.parse("otpauth://hotp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        }

        assertEquals(OtpAuthUriError.MISSING_COUNTER, error.error)
    }

    @Test
    fun rejectsInvalidDigits() {
        val error = assertThrows(OtpAuthUriParseException::class.java) {
            OtpAuthUriParser.parse(
                "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=9",
            )
        }

        assertEquals(OtpAuthUriError.INVALID_DIGITS, error.error)
    }

    @Test
    fun rejectsInvalidPeriod() {
        val error = assertThrows(OtpAuthUriParseException::class.java) {
            OtpAuthUriParser.parse(
                "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&period=5",
            )
        }

        assertEquals(OtpAuthUriError.INVALID_PERIOD, error.error)
    }

    @Test
    fun formatsTotpUriForQrRoundTrip() {
        val source = TotpAccount(
            issuer = "Example Inc",
            accountName = "alice+work@example.com",
            secret = Base32.decode("JBSWY3DPEHPK3PXP"),
            type = OtpType.TOTP,
            algorithm = TotpAlgorithm.SHA256,
            digits = 8,
            periodSeconds = 60,
        )

        val parsed = OtpAuthUriParser.parse(OtpAuthUriFormatter.format(source))

        assertEquals(source.issuer, parsed.issuer)
        assertEquals(source.accountName, parsed.accountName)
        assertArrayEquals(source.secret, parsed.secret)
        assertEquals(source.type, parsed.type)
        assertEquals(source.algorithm, parsed.algorithm)
        assertEquals(source.digits, parsed.digits)
        assertEquals(source.periodSeconds, parsed.periodSeconds)
    }

    @Test
    fun formatsHotpUriForQrRoundTrip() {
        val source = TotpAccount(
            issuer = "Example",
            accountName = "alice@example.com",
            secret = Base32.decode("JBSWY3DPEHPK3PXP"),
            type = OtpType.HOTP,
            counter = 42,
        )

        val parsed = OtpAuthUriParser.parse(OtpAuthUriFormatter.format(source))

        assertEquals(source.issuer, parsed.issuer)
        assertEquals(source.accountName, parsed.accountName)
        assertArrayEquals(source.secret, parsed.secret)
        assertEquals(source.type, parsed.type)
        assertEquals(source.counter, parsed.counter)
    }

    @Test
    fun formatsSteamUriForQrRoundTrip() {
        val source = TotpAccount(
            issuer = "Steam",
            accountName = "alice@example.com",
            secret = Base32.decode("JBSWY3DPEHPK3PXP"),
            type = OtpType.STEAM,
            digits = 5,
        )

        val parsed = OtpAuthUriParser.parse(OtpAuthUriFormatter.format(source))

        assertEquals(source.issuer, parsed.issuer)
        assertEquals(source.accountName, parsed.accountName)
        assertArrayEquals(source.secret, parsed.secret)
        assertEquals(source.type, parsed.type)
        assertEquals(5, parsed.digits)
    }
}
