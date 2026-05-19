package com.liaofl.twofa.core.totp

import org.junit.Assert.assertEquals
import org.junit.Test

class TotpGeneratorTest {
    @Test
    fun hotpMatchesRfc4226AppendixD() {
        val secret = "12345678901234567890".toByteArray(Charsets.US_ASCII)
        val expected = listOf(
            "755224",
            "287082",
            "359152",
            "969429",
            "338314",
            "254676",
            "287922",
            "162583",
            "399871",
            "520489",
        )

        expected.forEachIndexed { counter, code ->
            assertEquals(
                code,
                HotpGenerator.generate(
                    secret = secret,
                    counter = counter.toLong(),
                    digits = 6,
                    algorithm = TotpAlgorithm.SHA1,
                ),
            )
        }
    }

    @Test
    fun matchesRfc6238AppendixB() {
        val sha1Secret = "12345678901234567890".toByteArray(Charsets.US_ASCII)
        val sha256Secret = "12345678901234567890123456789012".toByteArray(Charsets.US_ASCII)
        val sha512Secret = "1234567890123456789012345678901234567890123456789012345678901234"
            .toByteArray(Charsets.US_ASCII)

        val cases = listOf(
            VectorCase(59, "94287082", "46119246", "90693936"),
            VectorCase(1111111109, "07081804", "68084774", "25091201"),
            VectorCase(1111111111, "14050471", "67062674", "99943326"),
            VectorCase(1234567890, "89005924", "91819424", "93441116"),
            VectorCase(2000000000, "69279037", "90698825", "38618901"),
            VectorCase(20000000000, "65353130", "77737706", "47863826"),
        )

        cases.forEach { case ->
            assertEquals(case.sha1, generate(sha1Secret, case.time, TotpAlgorithm.SHA1))
            assertEquals(case.sha256, generate(sha256Secret, case.time, TotpAlgorithm.SHA256))
            assertEquals(case.sha512, generate(sha512Secret, case.time, TotpAlgorithm.SHA512))
        }
    }

    private fun generate(secret: ByteArray, time: Long, algorithm: TotpAlgorithm): String =
        TotpGenerator.generate(
            secret = secret,
            unixTimeSeconds = time,
            periodSeconds = 30,
            digits = 8,
            algorithm = algorithm,
        )

    private data class VectorCase(
        val time: Long,
        val sha1: String,
        val sha256: String,
        val sha512: String,
    )
}
