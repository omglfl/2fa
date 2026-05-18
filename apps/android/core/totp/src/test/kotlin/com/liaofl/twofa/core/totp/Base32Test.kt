package com.liaofl.twofa.core.totp

import org.junit.Assert.assertArrayEquals
import org.junit.Test

class Base32Test {
    @Test
    fun decodesRfc4648Example() {
        assertArrayEquals("Hello!".toByteArray(), Base32.decode("JBSWY3DPEE======"))
    }

    @Test
    fun acceptsCommonOtpFormatting() {
        assertArrayEquals("Hello!".toByteArray(), Base32.decode("jbsw y3dp-ee"))
    }
}
