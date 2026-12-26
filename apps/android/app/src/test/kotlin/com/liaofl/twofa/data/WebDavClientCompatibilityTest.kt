package com.liaofl.twofa.data

import com.sun.net.httpserver.HttpServer
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class WebDavClientCompatibilityTest {
    @Test
    fun conditionalSnapshotWritesMatchSharedCases() {
        val cases = generateSequence(File(System.getProperty("user.dir") ?: ".")) { it.parentFile }
            .map { it.resolve("test-vectors/webdav-write-cases.json") }.first { it.isFile }
            .let { JSONObject(it.readText()).getJSONArray("cases") }
        val client = WebDavClient("user", "fixture")
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.start()
        try {
            for (index in 0 until cases.length()) {
                val item = cases.getJSONObject(index)
                val name = item.getString("name")
                val requests = CopyOnWriteArrayList<String>()
                server.createContext("/$name/") { exchange ->
                    exchange.requestBody.use { it.readBytes() }
                    val put = exchange.requestMethod == "PUT"
                    val readback = !put && requests.isNotEmpty()
                    val headers = exchange.requestHeaders
                    requests.add(if (put) "PUT ${headers.getFirst("If-None-Match")} ${headers.getFirst("If-Match")}" else "GET")
                    val key = if (put) "put_etag" else if (readback) "readback_etag" else "etag"
                    if (item.has(key)) exchange.responseHeaders.add("ETag", item.getString(key))
                    val code = if (put) item.optInt("put", 500) else if (readback) 200 else item.getInt("get")
                    val body = if (readback) item.optString("readback").toByteArray() else byteArrayOf()
                    exchange.sendResponseHeaders(code, if (body.isEmpty()) -1 else body.size.toLong())
                    if (body.isNotEmpty()) exchange.responseBody.use { it.write(body) }
                    exchange.close()
                }
                val url = "http://127.0.0.1:${server.address.port}/$name/backup.enc.json"
                val confirmed = item.optString("confirmed").ifEmpty { null }
                if (item.has("accepted")) {
                    assertEquals(name, item.getString("accepted"), client.putSnapshot(url, "encrypted", confirmed))
                } else {
                    assertThrows(name, WebDavVersionException::class.java) { client.putSnapshot(url, "encrypted", confirmed) }
                }
                val expected = mutableListOf("GET")
                val condition = item.optString("condition")
                if (condition.isNotEmpty()) expected.add(if (condition == "*") "PUT * null" else "PUT null $condition")
                if (item.has("readback")) expected.add("GET")
                assertEquals(name, expected, requests.toList())
            }
        } finally {
            server.stop(0)
        }
    }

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
