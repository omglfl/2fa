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

    func upload(rootURL: URL, backup: Data, manifest: Data) async throws {
        try await ensureDirectory(rootURL)
        try await put(backup, to: rootURL.appendingPathComponent("backup.enc.json"))
        try await put(manifest, to: rootURL.appendingPathComponent("manifest.json"))
    }

    func downloadBackup(rootURL: URL) async throws -> Data {
        let request = authorizedRequest(
            url: rootURL.appendingPathComponent("backup.enc.json"), method: "GET"
        )
        return try await send(request, accepted: [200]).0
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
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = 30
        let token = Data("\(username):\(password)".utf8).base64EncodedString()
        request.setValue("Basic \(token)", forHTTPHeaderField: "Authorization")
        return request
    }

    private func send(_ request: URLRequest, accepted: Set<Int>) async throws -> (Data, HTTPURLResponse) {
        let delegate = WebDAVSessionDelegate(allowUntrustedHTTPS: allowUntrustedHTTPS)
        let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw WebDAVError.invalidResponse }
        guard accepted.contains(http.statusCode) else {
            throw WebDAVError.httpStatus(http.statusCode)
        }
        return (data, http)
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
    case invalidResponse
    case httpStatus(Int)
    case missingURL
    case missingInternalURL
    case missingCredentials
    case allEndpointsFailed(String)

    var errorDescription: String? {
        switch self {
        case .invalidResponse: "WebDAV 返回了无效响应"
        case let .httpStatus(code): "WebDAV 请求失败，HTTP \(code)"
        case .missingURL: "请至少填写一个 WebDAV 地址"
        case .missingInternalURL: "内网明文备份必须配置 internal_url"
        case .missingCredentials: "请填写并保存用户名、登录密码和同步加密密码"
        case let .allEndpointsFailed(message): "所有 WebDAV 地址均失败：\(message)"
        }
    }
}
