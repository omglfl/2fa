package com.liaofl.twofa.data

import com.liaofl.twofa.core.rust.RustOtpCore
import java.io.IOException
import java.io.StringReader
import java.net.URI
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Duration
import javax.xml.parsers.DocumentBuilderFactory
import javax.net.ssl.SSLContext
import okhttp3.Credentials
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.X509TrustManager
import org.w3c.dom.Element
import org.xml.sax.InputSource

private val STRONG_ETAG = Regex("\"[!#-~]*\"")

internal class WebDavVersionException(
    message: String = "远端快照已变化，请先从 WebDAV 恢复并合并，再上传。本地待同步数据已保留。",
) : IOException(message)

class WebDavClient(
    private val username: String,
    private val password: String,
    private val allowUntrustedHttps: Boolean = false,
) {
    private val client = OkHttpClient.Builder().apply {
        connectTimeout(Duration.ofSeconds(12))
        readTimeout(Duration.ofSeconds(30))
        writeTimeout(Duration.ofSeconds(30))
        if (allowUntrustedHttps) {
            val trustManager = TrustAllCertificates
            val sslContext = SSLContext.getInstance("TLS").apply {
                init(null, arrayOf(trustManager), SecureRandom())
            }
            sslSocketFactory(sslContext.socketFactory, trustManager)
            hostnameVerifier { _, _ -> true }
        }
    }.build()

    fun testCollection(rootUrl: String): WebDavResponse {
        ensureCollection(rootUrl)
        return request(
            url = rootUrl,
            method = "PROPFIND",
            contentType = "application/xml; charset=utf-8",
            acceptedCodes = setOf(200, 207),
            extraHeaders = mapOf("Depth" to "0"),
        )
    }

    fun ensureCollection(collectionUrl: String) {
        val existing = request(
            url = collectionUrl,
            method = "PROPFIND",
            contentType = "application/xml; charset=utf-8",
            acceptedCodes = setOf(200, 207, 404),
            extraHeaders = mapOf("Depth" to "0"),
        )
        if (existing.code != 404) {
            return
        }

        request(
            url = collectionUrl,
            method = "MKCOL",
            acceptedCodes = setOf(200, 201, 204, 405),
        )
    }

    fun putText(url: String, text: String, contentType: String): WebDavResponse =
        request(
            url = url,
            method = "PUT",
            body = text,
            contentType = contentType,
            acceptedCodes = setOf(200, 201, 204),
        )

    // 预检防止覆盖未合并的快照，条件 PUT 防止预检和写入之间的并发修改。
    fun putSnapshot(url: String, text: String, expectedEtag: String?): String {
        val current = request(url, "GET", acceptedCodes = setOf(200, 404), extraHeaders = mapOf("Cache-Control" to "no-cache"))
        val condition = if (current.code == 404) {
            mapOf("If-None-Match" to "*")
        } else {
            val etag = current.etag
            if (etag == null || !STRONG_ETAG.matches(etag)) {
                throw WebDavVersionException("远端快照缺少强 ETag，已停止覆盖。请检查 WebDAV 服务的版本支持。")
            }
            if (etag != expectedEtag) throw WebDavVersionException()
            mapOf("If-Match" to etag)
        }
        val written = request(
            url, "PUT", text, "application/json; charset=utf-8",
            acceptedCodes = setOf(200, 201, 204, 409, 412), extraHeaders = condition,
        )
        if (written.code == 409 || written.code == 412) throw WebDavVersionException()
        written.etag?.takeIf(STRONG_ETAG::matches)?.let { return it }
        // 部分服务器只在 GET 中返回 ETag。仅当回读的密文完全相同时才记录版本。
        val verified = getText(url)
        if (verified.text != text) throw WebDavVersionException()
        return verified.etag?.takeIf(STRONG_ETAG::matches)
            ?: throw WebDavVersionException("无法确认上传后的强 ETag，请检查 WebDAV 服务的版本支持。")
    }

    fun getText(url: String): WebDavTextResponse {
        val response = request(
            url = url,
            method = "GET",
            acceptedCodes = setOf(200),
        )
        return WebDavTextResponse(
            text = response.body,
            etag = response.etag,
        )
    }

    fun listCollections(rootUrl: String): List<WebDavCollectionEntry> {
        val normalizedRoot = rootUrl.trimEnd('/') + "/"
        val response = request(
            url = normalizedRoot,
            method = "PROPFIND",
            contentType = "application/xml; charset=utf-8",
            acceptedCodes = setOf(200, 207),
            extraHeaders = mapOf("Depth" to "1"),
        )
        return parseCollectionEntries(
            rootUrl = normalizedRoot,
            body = response.body,
        )
    }

    private fun request(
        url: String,
        method: String,
        body: String? = null,
        contentType: String = "application/octet-stream",
        acceptedCodes: Set<Int>,
        extraHeaders: Map<String, String> = emptyMap(),
    ): WebDavResponse {
        val mediaType = contentType.toMediaType()
        val requestBody = body?.toRequestBody(mediaType)
        val request = Request.Builder()
            .url(url)
            .method(method, requestBody)
            .header("Authorization", Credentials.basic(username, password, Charsets.UTF_8))
            .header("Accept", "*/*")
            .apply {
                extraHeaders.forEach { (name, value) -> header(name, value) }
            }
            .build()

        try {
            client.newCall(request).execute().use { response ->
                val responseBody = response.body?.string().orEmpty()
                if (response.code !in acceptedCodes) {
                    throw IOException("WebDAV ${method} ${redactUrl(url)} 失败：HTTP ${response.code} ${response.message}".trim())
                }
                return WebDavResponse(
                    code = response.code,
                    body = responseBody,
                    etag = response.header("ETag"),
                )
            }
        } catch (error: SSLHandshakeException) {
            val trustMode = if (allowUntrustedHttps) {
                "当前已开启允许不受信任 HTTPS 证书。"
            } else {
                "当前未开启允许不受信任 HTTPS 证书。"
            }
            val hint = if (allowUntrustedHttps) {
                "如果仍然失败，请检查服务器是否要求客户端证书，或 TLS 版本/加密套件是否被 Android 支持。"
            } else {
                "请使用系统信任 CA 签发且匹配主机名的证书，或在 WebDAV 配置中显式开启允许不受信任 HTTPS 证书。"
            }
            throw IOException(
                "WebDAV HTTPS 握手失败：${redactUrl(url)}。$trustMode$hint",
                error,
            )
        }
    }

    private object TrustAllCertificates : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}

internal fun parseCollectionEntries(rootUrl: String, body: String): List<WebDavCollectionEntry> {
    if (body.isBlank()) {
        return emptyList()
    }
    val rootUri = URI(rootUrl)
    val document = DocumentBuilderFactory.newInstance().apply {
        isNamespaceAware = true
        setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        setFeature("http://xml.org/sax/features/external-general-entities", false)
        setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
        isXIncludeAware = false
        isExpandEntityReferences = false
    }.newDocumentBuilder().parse(InputSource(StringReader(body)))
    val responses = document.getElementsByTagNameNS("*", "response")
    return buildList {
        for (index in 0 until responses.length) {
            val response = responses.item(index) as? Element ?: continue
            val href = response.firstTextByLocalName("href") ?: continue
            val entryUrl = rootUri.resolve(href).toString().trimEnd('/') + "/"
            if (entryUrl == rootUrl) {
                continue
            }
            if (!response.hasCollectionResourceType()) {
                continue
            }
            val name = URI(entryUrl).path.trimEnd('/').substringAfterLast("/")
            if (name.isNotBlank()) {
                add(WebDavCollectionEntry(name = name, url = entryUrl))
            }
        }
    }
}

private fun Element.firstTextByLocalName(localName: String): String? {
    val items = getElementsByTagNameNS("*", localName)
    if (items.length > 0) {
        return items.item(0).textContent
    }
    val fallbackItems = getElementsByTagName(localName)
    return if (fallbackItems.length > 0) fallbackItems.item(0).textContent else null
}

private fun Element.hasCollectionResourceType(): Boolean =
    getElementsByTagNameNS("*", "collection").length > 0 ||
        getElementsByTagName("collection").length > 0

fun normalizeWebDavRootUrl(rawUrl: String): String {
    RustOtpCore.normalizeWebDavRootUrlOrNull(rawUrl)?.let { url -> return url }

    val trimmed = rawUrl.trim()
    require(trimmed.isNotEmpty()) { "WebDAV 地址不能为空。" }

    val uri = try {
        URI(trimmed)
    } catch (error: IllegalArgumentException) {
        throw IllegalArgumentException("WebDAV 地址格式不正确。", error)
    }
    val scheme = uri.scheme?.lowercase()
    require(scheme == "http" || scheme == "https") { "WebDAV 地址必须以 http:// 或 https:// 开头。" }
    require(!uri.host.isNullOrBlank()) { "WebDAV 地址缺少主机名。" }

    val rawPath = uri.rawPath?.takeIf { path -> path.isNotBlank() } ?: "/"
    val trimmedPath = rawPath.trimEnd('/')
    val lastSegment = trimmedPath.substringAfterLast("/", missingDelimiterValue = trimmedPath)
    val rootPath = if (lastSegment == "2fa") {
        "${trimmedPath.ifBlank { "/" }.trimEnd('/')}/"
    } else {
        "${trimmedPath.ifBlank { "" }.trimEnd('/')}/2fa/"
    }

    return URI(scheme, uri.userInfo, uri.host, uri.port, rootPath, null, null).toString()
}

fun appendWebDavPath(rootUrl: String, child: String): String =
    RustOtpCore.appendWebDavPathOrNull(rootUrl, child)
        ?: (rootUrl.trimEnd('/') + "/" + child.trimStart('/'))

private fun redactUrl(url: String): String =
    try {
        val uri = URI(url)
        URI(uri.scheme, null, uri.host, uri.port, uri.path, null, null).toString()
    } catch (_: Exception) {
        url
    }

data class WebDavResponse(
    val code: Int,
    val body: String,
    val etag: String?,
)

data class WebDavTextResponse(
    val text: String,
    val etag: String?,
)

data class WebDavCollectionEntry(
    val name: String,
    val url: String,
)
