package com.liaofl.twofa.data

import javax.crypto.AEADBadTagException
import javax.crypto.KeyGenerator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class SecretCipherTest {
    @Test
    fun missingKeyIsARecoverableErrorAndDoesNotCreateAnAndroidKey() {
        val cipher = SecretCipher { null }
        val error = assertThrows(IllegalStateException::class.java) {
            cipher.decrypt(EncryptedSecret(ByteArray(32), ByteArray(12)))
        }
        assertEquals("本地加密密钥不存在，请从备份恢复。", error.message)
    }

    @Test
    fun damagedCiphertextFailsWithoutChangingOriginalBytes() {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val cipher = SecretCipher { key }
        val original = "secret".toByteArray()
        val encrypted = cipher.encrypt(original)
        assertArrayEquals(original, cipher.decrypt(encrypted))
        encrypted.ciphertext[0] = (encrypted.ciphertext[0].toInt() xor 1).toByte()
        val damaged = encrypted.ciphertext.clone()
        assertThrows(AEADBadTagException::class.java) { cipher.decrypt(encrypted) }
        assertArrayEquals(damaged, encrypted.ciphertext)
    }
}
