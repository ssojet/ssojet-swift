// @preconcurrency: URL is not Sendable in older swift-corelibs-foundation (Linux).
@preconcurrency import Foundation

#if canImport(FoundationNetworking)
  @preconcurrency import FoundationNetworking
#endif

/// One HTTP request to SSOJet.
public struct HTTPRequest: Sendable, Equatable {
  public var method: String
  public var url: URL
  public var headers: [String: String]
  public var body: Data?
  public var timeout: TimeInterval
}

/// One HTTP response from SSOJet.
public struct HTTPResponse: Sendable, Equatable {
  public var status: Int
  public var body: Data

  public init(status: Int, body: Data) {
    self.status = status
    self.body = body
  }
}

/// Sends requests to SSOJet. ``URLSessionTransport`` is the default; supply
/// your own to add certificate pinning or a proxy. It must not follow
/// redirects, store cookies or cache responses.
public protocol HTTPTransport: Sendable {
  func send(_ request: HTTPRequest) async throws -> HTTPResponse
}

/// The default transport: an ephemeral `URLSession` with no cookies, no cache
/// and no redirects followed.
public final class URLSessionTransport: HTTPTransport, @unchecked Sendable {
  // @unchecked: URLSession is thread-safe; the delegate has no state.
  private let session: URLSession

  public init() {
    let config = URLSessionConfiguration.ephemeral
    config.httpCookieStorage = nil
    config.httpShouldSetCookies = false
    config.urlCache = nil
    config.requestCachePolicy = .reloadIgnoringLocalCacheData
    session = URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
  }

  deinit { session.finishTasksAndInvalidate() }

  public func send(_ request: HTTPRequest) async throws -> HTTPResponse {
    var r = URLRequest(url: request.url, timeoutInterval: request.timeout)
    r.httpMethod = request.method
    r.httpBody = request.body
    for (k, v) in request.headers { r.setValue(v, forHTTPHeaderField: k) }
    let session = self.session
    return try await withCheckedThrowingContinuation { continuation in
      session.dataTask(with: r) { data, response, error in
        if let error {
          continuation.resume(throwing: error)
        } else if let http = response as? HTTPURLResponse {
          continuation.resume(returning: HTTPResponse(status: http.statusCode, body: data ?? Data()))
        } else {
          continuation.resume(throwing: URLError(.badServerResponse))
        }
      }.resume()
    }
  }
}

private final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
    completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    // A redirect from SSOJet's token endpoint is never expected; following
    // one could send a code or refresh token to another host.
    completionHandler(nil)
  }
}

/// JSON requests over a transport, https only.
struct HTTPClient: Sendable {
  let transport: any HTTPTransport
  let timeout: TimeInterval

  /// Bodies larger than this are treated as unreadable.
  static let maxBodyBytes = 1 << 20

  func getJSON(_ url: String) async throws -> (status: Int, body: [String: JSONValue]?) {
    try await send(
      "GET", url, headers: ["Accept": "application/json", "Cache-Control": "no-cache"], body: nil)
  }

  func postForm(_ url: String, _ form: [(String, String)]) async throws -> (
    status: Int, body: [String: JSONValue]?
  ) {
    try await send(
      "POST", url,
      headers: [
        "Accept": "application/json",
        // Token responses must never be stored by an HTTP cache.
        "Cache-Control": "no-store",
        "Content-Type": "application/x-www-form-urlencoded",
      ],
      body: Data(FormEncoding.encode(form).utf8))
  }

  private func send(_ method: String, _ url: String, headers: [String: String], body: Data?)
    async throws -> (status: Int, body: [String: JSONValue]?)
  {
    // Defence in depth: discovery already refuses non-https endpoints.
    guard let target = StrictURL(url), target.isHTTPS, let parsed = URL(string: url) else {
      throw SSOJetError(.invalidConfig, "Refusing to send a request to a non-https URL")
    }
    let response: HTTPResponse
    do {
      response = try await transport.send(
        HTTPRequest(method: method, url: parsed, headers: headers, body: body, timeout: timeout))
    } catch {
      throw SSOJetError(
        .networkError, "Request to \(target.host) failed", underlyingError: error)
    }
    let json =
      response.body.count <= Self.maxBodyBytes ? JSONValue.parseObject(response.body) : nil
    return (response.status, json)
  }
}
