package com.liaofl.twofa.core.totp

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class Base32Test {
    @Test
    fun encodesRfc4648Example() {
        assertEquals("JBSWY3DPEE======", Base32.encode("Hello!".toByteArray()))
    }

    @Test
    fun decodesRfc4648Example() {
        assertArrayEquals("Hello!".toByteArray(), Base32.decode("JBSWY3DPEE======"))
    }

    @Test
    fun acceptsCommonOtpFormatting() {
        assertArrayEquals("Hello!".toByteArray(), Base32.decode("jbsw y3dp-ee"))
    }

    @Test
    fun acceptsWhitespaceAndPaddingFormatting() {
        assertArrayEquals("Hello!".toByteArray(), Base32.decode("JBSW\nY3DP EE======"))
    }
}
