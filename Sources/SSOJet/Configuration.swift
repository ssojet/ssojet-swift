// @preconcurrency: URL is not Sendable in older swift-corelibs-foundation (Linux).
@preconcurrency import Foundation

/// How the SDK talks to SSOJet. Only `domain`, `clientID` and `redirectURI` are required.
public struct SSOJetConfiguration: Sendable {
  /// Your SSOJet domain, e.g. `acme.auth.ssojet.com`. A leading `https://` is tolerated.
  public var domain: String
  /// The client ID of a **Native** (public) application in the SSOJet dashboard. There is no secret.
  public var clientID: String
  /// Where SSOJet sends the user back, exactly as registered as a callback URL
  /// in SSOJet, e.g. `com.example.myapp://callback`. Compared exactly with the
  /// URL the browser returns to. An `https://` redirect (a universal link)
  /// needs iOS 17.4 / macOS 14.4 or later.
  public var redirectURI: URL
  /// Space-separated scopes. Must include `openid`.
  public var scope: String
  /// The exact `iss` your tokens carry. Leave nil unless the project uses the
  /// `/v1/` endpoints (`https://<domain>/v1/`) or a custom token issuer.
  public var issuer: String?
  /// Extra parameters for every authorization request (e.g. `["ui_locales": "de"]`).
  public var authorizationParameters: [String: String]
  /// Where SSOJet returns after a federated sign-out, when it supports one. Defaults to `redirectURI`.
  public var postLogoutRedirectURI: URL?
  /// Allowed clock skew when checking token times. Default 60 seconds, at most 300.
  public var clockTolerance: TimeInterval
  /// Refresh the access token this long before it expires. Default 60 seconds.
  public var refreshLeeway: TimeInterval
  /// Timeout for each request to SSOJet. Default 15 seconds.
  public var requestTimeout: TimeInterval

  public static let defaultScope = "openid profile email offline_access"

  public init(
    domain: String,
    clientID: String,
    redirectURI: URL,
    scope: String = SSOJetConfiguration.defaultScope,
    issuer: String? = nil,
    authorizationParameters: [String: String] = [:],
    postLogoutRedirectURI: URL? = nil,
    clockTolerance: TimeInterval = 60,
    refreshLeeway: TimeInterval = 60,
    requestTimeout: TimeInterval = 15
  ) {
    self.domain = domain
    self.clientID = clientID
    self.redirectURI = redirectURI
    self.scope = scope
    self.issuer = issuer
    self.authorizationParameters = authorizationParameters
    self.postLogoutRedirectURI = postLogoutRedirectURI
    self.clockTolerance = clockTolerance
    self.refreshLeeway = refreshLeeway
    self.requestTimeout = requestTimeout
  }
}

/// Parameters the SDK sets itself. Overriding them would defeat PKCE, state or nonce.
let reservedParameters: Set<String> = [
  "client_id", "redirect_uri", "response_type", "response_mode", "scope", "state", "nonce",
  "code_challenge", "code_challenge_method", "client_secret",
]

/// Schemes that are never a valid native redirect target.
private let forbiddenSchemes: Set<String> = [
  "http", "javascript", "data", "file", "vbscript", "about", "blob",
]

/// A checked configuration with everything derived.
struct ResolvedConfiguration: Sendable {
  let domain: String
  let clientID: String
  let redirectURI: String
  let redirect: StrictURL
  let postLogoutRedirectURI: String
  let scope: String
  /// The `iss` ID tokens must carry.
  let issuer: String
  /// The issuer the discovery document must declare.
  let discoveryIssuer: String
  let discoveryURL: String
  let authorizationParameters: [String: String]
  let clockTolerance: TimeInterval
  let refreshLeeway: TimeInterval
  let requestTimeout: TimeInterval

  init(_ input: SSOJetConfiguration) throws {
    var domain = input.domain.trimmingCharacters(in: .whitespacesAndNewlines)
    if domain.lowercased().hasPrefix("https://") { domain = String(domain.dropFirst(8)) }
    while domain.hasSuffix("/") { domain.removeLast() }
    domain = domain.lowercased()
    guard Self.isValidDomain(domain) else {
      throw fail("domain must be a host name such as acme.auth.ssojet.com (https only)")
    }
    let clientID = input.clientID.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !clientID.isEmpty else { throw fail("Missing required option: clientID") }

    let redirectURI = input.redirectURI.absoluteString
    let redirect = try Self.validateRedirect(redirectURI, field: "redirectURI")
    let postLogout = input.postLogoutRedirectURI?.absoluteString ?? redirectURI
    _ = try Self.validateRedirect(postLogout, field: "postLogoutRedirectURI")

    let scopes = input.scope.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" })
    guard scopes.contains("openid") else { throw fail("scope must include \"openid\"") }

    for key in input.authorizationParameters.keys where reservedParameters.contains(key) {
      throw fail("authorizationParameters may not set \"\(key)\"")
    }
    for (value, field) in [
      (input.clockTolerance, "clockTolerance"), (input.refreshLeeway, "refreshLeeway"),
      (input.requestTimeout, "requestTimeout"),
    ] where !value.isFinite || value < 0 {
      throw fail("\(field) must be a non-negative number")
    }
    guard input.clockTolerance <= 300 else { throw fail("clockTolerance may be at most 300 seconds") }
    guard input.requestTimeout > 0 else { throw fail("requestTimeout must be positive") }

    let (issuer, discoveryIssuer) = try Self.resolveIssuer(domain: domain, configured: input.issuer)

    self.domain = domain
    self.clientID = clientID
    self.redirectURI = redirectURI
    self.redirect = redirect
    self.postLogoutRedirectURI = postLogout
    self.scope = scopes.joined(separator: " ")
    self.issuer = issuer
    self.discoveryIssuer = discoveryIssuer
    self.discoveryURL = "\(discoveryIssuer).well-known/openid-configuration"
    self.authorizationParameters = input.authorizationParameters
    self.clockTolerance = input.clockTolerance
    self.refreshLeeway = input.refreshLeeway
    self.requestTimeout = input.requestTimeout
  }

  private static func isValidDomain(_ domain: String) -> Bool {
    let parts = domain.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
    guard let host = parts.first, !host.isEmpty,
      host.utf8.allSatisfy({
        (0x61...0x7A).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2D || $0 == 0x2E
      })
    else { return false }
    if parts.count == 2 {
      let port = parts[1]
      return (1...5).contains(port.count) && port.utf8.allSatisfy { (0x30...0x39).contains($0) }
    }
    return true
  }

  /// A native redirect URI: a private-use scheme or an https app link.
  static func validateRedirect(_ value: String, field: String) throws -> StrictURL {
    guard let p = StrictURL(value) else { throw fail("\(field) is not a valid absolute URI") }
    if forbiddenSchemes.contains(p.scheme) { throw fail("\(field) may not use the \(p.scheme): scheme") }
    if p.scheme == "https" && p.host.isEmpty { throw fail("\(field) must have a host") }
    if p.query != nil || p.fragment != nil { throw fail("\(field) may not contain a query or fragment") }
    if !p.hasAuthority && p.path.isEmpty { throw fail("\(field) has no host or path") }
    return p
  }

  /// Same rules as the other SSOJet SDKs. Default: issuer and discovery are
  /// both `https://<domain>/`. An issuer on the domain with a path (`/v1/`)
  /// has its discovery under that path. Any other value is a custom token
  /// issuer: discovery stays on the domain and only `iss` is checked against it.
  private static func resolveIssuer(domain: String, configured: String?) throws -> (String, String) {
    let root = "https://\(domain)/"
    guard let configured else { return (root, root) }
    let value = configured.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !value.isEmpty else { throw fail("issuer must not be empty when set") }
    if let p = StrictURL(value), p.hasAuthority,
      (p.port.isEmpty ? p.host : "\(p.host):\(p.port)") == domain
    {
      guard p.scheme == "https" else { throw fail("issuer on the SSOJet domain must use https") }
      guard p.query == nil, p.fragment == nil else {
        throw fail("issuer must not contain a query or fragment")
      }
      var path = p.path
      while path.hasSuffix("/") { path.removeLast() }
      let withSlash = "https://\(domain)\(path)/"
      return (withSlash, withSlash)
    }
    return (value, root)
  }
}

private func fail(_ message: String) -> SSOJetError {
  SSOJetError(.invalidConfig, message)
}
