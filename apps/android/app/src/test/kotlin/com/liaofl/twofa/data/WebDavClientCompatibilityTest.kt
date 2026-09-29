package com.liaofl.twofa.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class WebDavClientCompatibilityTest {
    @Test
    fun normalizeWebDavRootUrlMatchesSharedRules() {
        assertEquals(
            "http://10.0.0.2:9098/home/2fa/",
            normalizeWebDavRootUrl("http://10.0.0.2:9098/home/?token=ignored#frag"),
        )
        assertEquals(
            "https://example.com/home/2fa/",
            normalizeWebDavRootUrl("https://example.com/home/2fa?x=1"),
        )
        assertEquals(
            "https://user:pass@example.com/2fa/",
            normalizeWebDavRootUrl("https://user:pass@example.com"),
        )
        assertEquals(
            "https://example.com/home/2fa/backup.enc.json",
            appendWebDavPath("https://example.com/home/2fa/", "/backup.enc.json"),
        )

        assertThrows(IllegalArgumentException::class.java) {
            normalizeWebDavRootUrl("ftp://example.com/home")
        }
    }

    @Test
    fun webDavCollectionXmlRejectsDoctypeAndExternalEntities() {
        val malicious = """
            <?xml version="1.0"?>
            <!DOCTYPE multistatus [<!ENTITY local SYSTEM "file:///etc/passwd">]>
            <multistatus xmlns="DAV:">
              <response><href>&local;</href><resourcetype><collection/></resourcetype></response>
            </multistatus>
        """.trimIndent()

        assertThrows(Exception::class.java) {
            parseCollectionEntries("https://example.com/2fa/", malicious)
        }
    }
}
