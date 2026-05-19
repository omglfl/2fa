package com.liaofl.twofa.core.totp

import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.pow

object HotpGenerator {
    fun generate(
        secret: ByteArray,
        counter: Long,
        digits: Int = 6,
        algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    ): String {
        require(secret.isNotEmpty()) { "Secret must not be empty." }
        require(counter >= 0) { "Counter must not be negative." }
        require(digits in 6..8) { "Digits must be between 6 and 8." }

        val binary = generateTruncatedInteger(
            secret = secret,
            counter = counter,
            algorithm = algorithm,
        )
        val modulus = 10.0.pow(digits).toInt()
        return (binary % modulus).toString().padStart(digits, '0')
    }

    fun generateTruncatedInteger(
        secret: ByteArray,
        counter: Long,
        algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    ): Int {
        require(secret.isNotEmpty()) { "Secret must not be empty." }
        require(counter >= 0) { "Counter must not be negative." }

        val counterBytes = ByteBuffer.allocate(Long.SIZE_BYTES).putLong(counter).array()
        val mac = Mac.getInstance(algorithm.macName)
        mac.init(SecretKeySpec(secret, algorithm.macName))

        val digest = mac.doFinal(counterBytes)
        val offset = digest.last().toInt() and 0x0f
        val binary = ((digest[offset].toInt() and 0x7f) shl 24) or
            ((digest[offset + 1].toInt() and 0xff) shl 16) or
            ((digest[offset + 2].toInt() and 0xff) shl 8) or
            (digest[offset + 3].toInt() and 0xff)

        return binary
    }
}
