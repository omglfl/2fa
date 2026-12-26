import Foundation

struct WebDAVClient {
    let username: String
    let password: String
    let allowUntrustedHTTPS: Bool

    func test(rootURL: URL) async throws {
        try await ensureDirectory(rootURL)
        var request = authorizedRequest(url: rootURL, method: "PROPFIND")
        request.setValue("0", forHTTPHeaderField: "Depth")
        request.httpBody = Data("""
        <?xml version="1.0" encoding="utf-8" ?>
        <d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>
        """.utf8)
        _ = try await send(request, accepted: [200, 207])
    }

    func upload(rootURL: URL, backup: Data, manifest: Data, expectedETag: String?) async throws -> String {
        try await ensureDirectory(rootURL)
        let url = rootURL.appendingPathComponent("backup.enc.json")
        let (_, current) = try await send(authorizedRequest(url: url, method: "GET"), accepted: [200, 404])
        var request = authorizedRequest(url: url, method: "PUT")
        // 读取时只接受已确认的版本，条件写入再防止读取后其他设备抢先更新。
        if current.statusCode == 404 {
            request.setValue("*", forHTTPHeaderField: "If-None-Match")
        } else {
            guard let tag = current.strongETag else { throw WebDAVError.missingStrongETag }
            guard tag == expectedETag else { throw WebDAVError.remoteChanged }
            request.setValue(tag, forHTTPHeaderField: "If-Match")
        }
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = backup
        let (_, written) = try await send(request, accepted: [200, 201, 204, 409, 412])
        guard written.statusCode != 409, written.statusCode != 412 else { throw WebDAVError.remoteChanged }
        let version: String
        if let tag = written.strongETag {
            version = tag
        } else {
            // 只在回读内容仍是本次密文时采用 GET 返回的版本。
            let verified = try await downloadBackup(rootURL: rootURL)
            guard verified.data == backup else { throw WebDAVError.remoteChanged }
            guard let tag = verified.etag else { throw WebDAVError.missingStrongETag }
            version = tag
        }
        try await put(manifest, to: rootURL.appendingPathComponent("manifest.json"))
        return version
    }

    func downloadBackup(rootURL: URL) async throws -> (data: Data, etag: String?) {
        let request = authorizedRequest(
            url: rootURL.appendingPathComponent("backup.enc.json"), method: "GET"
        )
        let (data, response) = try await send(request, accepted: [200])
        return (data, response.strongETag)
    }

    func createDirectory(_ url: URL) async throws {
        try await ensureDirectory(url)
    }

    func uploadFiles(_ files: [String: Data], directoryURL: URL) async throws {
        try await ensureDirectory(directoryURL)
        for name in files.keys.sorted() {
            guard let data = files[name] else { continue }
            try await put(data, to: directoryURL.appendingPathComponent(name))
        }
    }

    func downloadFile(_ name: String, directoryURL: URL) async throws -> Data {
        let request = authorizedRequest(
            url: directoryURL.appendingPathComponent(name), method: "GET"
        )
        return try await send(request, accepted: [200]).0
    }

    func listBackupDirectories(rootURL: URL) async throws -> [WebDAVBackupDirectory] {
        var request = authorizedRequest(url: rootURL, method: "PROPFIND")
        request.setValue("1", forHTTPHeaderField: "Depth")
        request.httpBody = Data("""
        <?xml version="1.0" encoding="utf-8" ?>
        <d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>
        """.utf8)
        let data = try await send(request, accepted: [200, 207]).0
        let parser = WebDAVHrefParser(data: data)
        return try parser.parse().compactMap { href in
            let decoded = href.removingPercentEncoding ?? href
            let trimmed = decoded.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            guard let name = trimmed.split(separator: "/").last.map(String.init),
                  name.hasSuffix("_bak") else { return nil }
            return WebDAVBackupDirectory(name: name, url: rootURL.appendingPathComponent(name))
        }
        .reduce(into: [String: WebDAVBackupDirectory]()) { $0[$1.name] = $1 }
        .values.sorted { $0.name > $1.name }
    }

    private func ensureDirectory(_ url: URL) async throws {
        let request = authorizedRequest(url: url, method: "MKCOL")
        _ = try await send(request, accepted: [200, 201, 204, 405])
    }

    private func put(_ data: Data, to url: URL) async throws {
        var request = authorizedRequest(url: url, method: "PUT")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = data
        _ = try await send(request, accepted: [200, 201, 204])
    }

    private func authorizedRequest(url: URL, method: String) -> URLRequest {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        request.httpMethod = method
        request.timeoutInterval = 30
        let token = Data("\(username):\(password)".utf8).base64EncodedString()
        request.setValue("Basic \(token)", forHTTPHeaderField: "Authorization")
        return request
    }

    private func send(_ request: URLRequest, accepted: Set<Int>) async throws -> (Data, HTTPURLResponse) {
        // 前台操作在资料库锁定时会被取消，后续文件和备选地址不能继续发送。
        try Task.checkCancellation()
        let delegate = WebDAVSessionDelegate(allowUntrustedHTTPS: allowUntrustedHTTPS)
        // 请求已显式提供 Basic 凭据，不再由系统网络栈查找或保存其他登录项。
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCredentialStorage = nil
        let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw WebDAVError.invalidResponse }
        guard accepted.contains(http.statusCode) else {
            throw WebDAVError.httpStatus(http.statusCode)
        }
        return (data, http)
    }
}

private extension HTTPURLResponse {
    // 排除弱版本、通配符和多值响应，禁止将它们原样用于 If-Match。
    var strongETag: String? {
        guard let tag = value(forHTTPHeaderField: "ETag"),
              tag.utf8.count >= 2, tag.first == "\"", tag.last == "\"",
              tag.utf8.dropFirst().dropLast().allSatisfy({ $0 == 33 || (35...126).contains($0) })
        else { return nil }
        return tag
    }
}

struct WebDAVBackupDirectory: Identifiable, Hashable {
    let name: String
    let url: URL
    var id: String { url.absoluteString }
}

private final class WebDAVHrefParser: NSObject, XMLParserDelegate {
    private let data: Data
    private var capturesHref = false
    private var current = ""
    private var hrefs: [String] = []

    init(data: Data) {
        self.data = data
    }

    func parse() throws -> [String] {
        let parser = XMLParser(data: data)
        parser.delegate = self
        guard parser.parse() else { throw parser.parserError ?? WebDAVError.invalidResponse }
        return hrefs
    }

    func parser(
        _ parser: XMLParser,
        didStartElement elementName: String,
        namespaceURI: String?,
        qualifiedName qName: String?,
        attributes attributeDict: [String: String] = [:]
    ) {
        if elementName.lowercased().hasSuffix("href") {
            capturesHref = true
            current = ""
        }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        if capturesHref { current += string }
    }

    func parser(
        _ parser: XMLParser,
        didEndElement elementName: String,
        namespaceURI: String?,
        qualifiedName qName: String?
    ) {
        if capturesHref, elementName.lowercased().hasSuffix("href") {
            capturesHref = false
            hrefs.append(current.trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }
}

private final class WebDAVSessionDelegate: NSObject, URLSessionDelegate {
    let allowUntrustedHTTPS: Bool

    init(allowUntrustedHTTPS: Bool) {
        self.allowUntrustedHTTPS = allowUntrustedHTTPS
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        // WebDAV 仅支持显式 Basic 凭据。拒绝客户端证书挑战，避免系统为每个连接查询钥匙串私钥。
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodClientCertificate {
            completionHandler(.rejectProtectionSpace, nil)
            return
        }
        guard allowUntrustedHTTPS,
              challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}

enum WebDAVError: LocalizedError {
    case remoteChanged
    case missingStrongETag
    case emptySnapshot
    case stalePreview
    case staleDirectory
    case invalidResponse
    case httpStatus(Int)
    case missingURL
    case missingInternalURL
    case missingCredentials
    case authorizationRequired
    case allEndpointsFailed(String)

    var errorDescription: String? {
        switch self {
        case .remoteChanged: "远端快照已变化，请先下载并合并，再上传。本地待同步数据已保留。"
        case .missingStrongETag: "远端快照缺少强 ETag，无法确认版本。请检查 WebDAV 服务的版本支持。"
        case .emptySnapshot: "本机没有可上传的数据，请先从远端恢复。"
        case .stalePreview: "本地数据或同步配置已变化，请重新下载并预览。"
        case .staleDirectory: "内网连接设置已变化，请刷新目录后再选择备份。"
        case .invalidResponse: "WebDAV 返回了无效响应"
        case .httpStatus(401): "登录失败，请检查用户名和 WebDAV 登录密码（HTTP 401）"
        case .httpStatus(403): "没有访问权限，请检查 WebDAV 目录权限（HTTP 403）"
        case .httpStatus(404): "未找到目录或备份文件，请检查地址及备份是否存在（HTTP 404）"
        case .httpStatus(507): "服务器空间不足，请清理空间后重试（HTTP 507）"
        case let .httpStatus(code): "WebDAV 请求失败，HTTP \(code)"
        case .missingURL: "请至少填写一个 WebDAV 地址"
        case .missingInternalURL: "请先在连接设置中填写内网地址"
        case .missingCredentials: "请填写并保存用户名、登录密码和同步加密密码"
        case .authorizationRequired: "请在连接设置中重新授权"
        case let .allEndpointsFailed(message): "所有 WebDAV 地址均失败：\(message)"
        }
    }
}
