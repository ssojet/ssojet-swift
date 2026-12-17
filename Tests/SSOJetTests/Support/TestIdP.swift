import Crypto
import Foundation
import _CryptoExtras

@testable import SSOJet

/// RSA keys are slow to generate; make them once.
enum TestKeys {
  static let primary = try! _RSA.Signing.PrivateKey(keySize: .bits2048)
  static let other = try! _RSA.Signing.PrivateKey(keySize: .bits2048)
}

/// An in-process OpenID provider: discovery, JWKS, token, revocation. It
/// checks PKCE and issues rotating refresh tokens, like SSOJet.
final class TestIdP: @unchecked Sendable {
  static let domain = "acme.auth.ssojet.com"
  static let issuer = "https://acme.auth.ssojet.com/"
  static let clientID = "client_123"
  static let redirect = "com.example.app://callback"

  let clock: TestClock
  private let lock = NSLock()

  /// Keys published in the JWKS, with their `kid`.
  var published: [(key: _RSA.Signing.PrivateKey, kid: String?)] = [(TestKeys.primary, "k1")]
  /// Key and kid used to sign ID tokens.
  var signingKey = TestKeys.primary
  var signingKid: String? = "k1"
  var headerOverride: [String: JSONValue?] = [:]
  /// Applied to every ID token's claims; nil removes a claim.
  var claimsOverride: [String: JSONValue?] = [:]
  var subject = "user_1"
  var discoveryOverride: [String: JSONValue?] = [:]
  var discoveryStatus = 200
  var jwksStatus = 200
  var expiresIn: JSONValue = .number(3600)
  var includeIDTokenOnRefresh = true
  var rotateRefreshTokens = true
  /// When set, the token endpoint answers this instead.
  var tokenOverride: (@Sendable (_ form: [String: String]) -> HTTPResponse?)?
  /// Sleep before answering a token request (to test single-flight).
  var tokenDelayNanos: UInt64 = 0

  private var codes: [String: (challenge: String, nonce: String, redirect: String)] = [:]
  private var refreshTokens: Set<String> = []
  private var counter = 0
  private(set) var revoked: [String] = []

  init(clock: TestClock) { self.clock = clock }

  func locked<T>(_ body: () -> T) -> T {
    lock.lock()
    defer { lock.unlock() }
    return body()
  }

  // MARK: Browser side

  /// What SSOJet does in the browser: remembers the request and redirects back.
  func authorize(_ url: URL, extra: String = "") -> WebAuthenticationResult {
    let q = queryItems(url)
    let code: String = locked {
      counter += 1
      let code = "code_\(counter)"
      codes[code] = (q["code_challenge"] ?? "", q["nonce"] ?? "", q["redirect_uri"] ?? "")
      return code
    }
    let state = FormEncoding.escape(q["state"] ?? "")
    let callback = "\(q["redirect_uri"] ?? "")?code=\(code)&state=\(state)\(extra)"
    return .callback(URL(string: callback)!)
  }

  // MARK: Tokens

  func jwk(_ key: _RSA.Signing.PrivateKey, kid: String?) -> JSONValue {
    let (n, e) = TestDER.primitives(key.publicKey)
    var o: [String: JSONValue] = [
      "kty": "RSA", "use": "sig", "alg": "RS256",
      "n": .string(Base64URL.encode(n)), "e": .string(Base64URL.encode(e)),
    ]
    if let kid { o["kid"] = .string(kid) }
    return .object(o)
  }

  func sign(
    header: [String: JSONValue], payload: [String: JSONValue],
    key: _RSA.Signing.PrivateKey = TestKeys.primary
  ) -> String {
    let h = Base64URL.encode(json(.object(header)))
    let p = Base64URL.encode(json(.object(payload)))
    let sig = try! key.signature(for: Data("\(h).\(p)".utf8), padding: .insecurePKCS1v1_5)
    return "\(h).\(p).\(Base64URL.encode(sig.rawRepresentation))"
  }

  func idToken(nonce: String?) -> String {
    let now = clock.now.timeIntervalSince1970
    var claims: [String: JSONValue] = [
      "iss": .string(Self.issuer), "aud": .string(Self.clientID), "sub": .string(subject),
      "exp": .number(now + 600), "iat": .number(now), "email": "jane@example.com",
      "name": "Jane Doe", "sid": "s1",
    ]
    if let nonce { claims["nonce"] = .string(nonce) }
    var header: [String: JSONValue] = ["alg": "RS256", "typ": "JWT"]
    if let signingKid { header["kid"] = .string(signingKid) }
    locked {
      for (k, v) in claimsOverride { claims[k] = v }
      for (k, v) in headerOverride { header[k] = v }
    }
    return sign(header: header, payload: claims, key: signingKey)
  }

  private func issue(nonce: String?, includeID: Bool) -> HTTPResponse {
    let rt: String = locked {
      counter += 1
      let rt = "rt_\(counter)"
      refreshTokens.insert(rt)
      return rt
    }
    var body: [String: JSONValue] = [
      "access_token": .string("at_\(rt.dropFirst(3))"), "token_type": "Bearer",
      "expires_in": expiresIn, "refresh_token": .string(rt),
    ]
    if includeID { body["id_token"] = .string(idToken(nonce: nonce)) }
    return response(200, .object(body))
  }

  /// Use as a MockTransport handler.
  func handle(_ request: HTTPRequest) async throws -> HTTPResponse {
    switch (request.method, request.url.absoluteString) {
    case ("GET", "\(Self.issuer).well-known/openid-configuration"):
      var d: [String: JSONValue] = [
        "issuer": .string(Self.issuer),
        "authorization_endpoint": .string("\(Self.issuer)oauth2/authorize"),
        "token_endpoint": .string("\(Self.issuer)oauth2/token"),
        "jwks_uri": .string("\(Self.issuer).well-known/jwks.json"),
        "revocation_endpoint": .string("\(Self.issuer)oauth2/revoke"),
        "code_challenge_methods_supported": ["S256"],
      ]
      locked { for (k, v) in discoveryOverride { d[k] = v } }
      return response(discoveryStatus, .object(d))
    case ("GET", "\(Self.issuer).well-known/jwks.json"):
      let keys = locked { published.map { jwk($0.key, kid: $0.kid) } }
      return response(jwksStatus, ["keys": .array(keys)])
    case ("POST", "\(Self.issuer)oauth2/token"):
      if tokenDelayNanos > 0 { try await Task.sleep(nanoseconds: tokenDelayNanos) }
      let form = formBody(request)
      if let override = locked({ tokenOverride }), let r = override(form) { return r }
      return token(form)
    case ("POST", "\(Self.issuer)oauth2/revoke"):
      let form = formBody(request)
      locked { revoked.append(form["token"] ?? "") }
      return HTTPResponse(status: 200, body: Data())
    default:
      return response(404, ["error": "not_found"])
    }
  }

  private func token(_ form: [String: String]) -> HTTPResponse {
    let invalidGrant = response(400, ["error": "invalid_grant"])
    guard form["client_id"] == Self.clientID, form["client_secret"] == nil else {
      return response(401, ["error": "invalid_client"])
    }
    switch form["grant_type"] {
    case "authorization_code":
      let entry: (challenge: String, nonce: String, redirect: String)? = locked {
        guard let code = form["code"] else { return nil }
        return codes.removeValue(forKey: code)  // single use
      }
      guard let entry, let verifier = form["code_verifier"],
        Base64URL.encode(SHA256.hash(data: Data(verifier.utf8))) == entry.challenge,
        form["redirect_uri"] == entry.redirect
      else { return invalidGrant }
      return issue(nonce: entry.nonce, includeID: true)
    case "refresh_token":
      let ok: Bool = locked {
        guard let rt = form["refresh_token"], refreshTokens.contains(rt) else { return false }
        if rotateRefreshTokens { refreshTokens.remove(rt) }
        return true
      }
      guard ok else { return invalidGrant }
      return issue(nonce: nil, includeID: includeIDTokenOnRefresh)
    default:
      return response(400, ["error": "unsupported_grant_type"])
    }
  }
}

/// A client wired to a TestIdP, with everything inspectable.
struct Harness {
  let clock = TestClock()
  let idp: TestIdP
  let transport: MockTransport
  let store = MemoryTokenStore()
  let browser: FakeAuthenticator
  let client: SSOJetClient

  init(
    configure: (inout SSOJetConfiguration) -> Void = { _ in },
    crypto: any CryptoProvider = SwiftCryptoShim()
  ) throws {
    let idp = TestIdP(clock: clock)
    self.idp = idp
    transport = MockTransport { try await idp.handle($0) }
    browser = FakeAuthenticator { url, _, _ in idp.authorize(url) }
    var config = SSOJetConfiguration(
      domain: TestIdP.domain, clientID: TestIdP.clientID,
      redirectURI: URL(string: TestIdP.redirect)!)
    configure(&config)
    let clock = self.clock
    client = try SSOJetClient(
      configuration: config,
      dependencies: Dependencies(
        transport: transport, store: store, authenticator: browser, crypto: crypto,
        now: { clock.now }))
  }

  func signIn() async throws -> SSOJetUser {
    guard case .signedIn(let user) = try await client.signIn() else {
      throw TestFailure("not signed in")
    }
    return user
  }
}

/// Reads modulus and exponent out of a SubjectPublicKeyInfo, independently of
/// the swift-crypto version (whose primitives API changed between majors).
enum TestDER {
  /// Returns (tag, content, rest).
  static func read(_ b: ArraySlice<UInt8>) -> (UInt8, ArraySlice<UInt8>, ArraySlice<UInt8>) {
    var i = b.startIndex
    let tag = b[i]
    i += 1
    var len = Int(b[i])
    i += 1
    if len & 0x80 != 0 {
      let n = len & 0x7F
      len = 0
      for _ in 0..<n {
        len = len << 8 | Int(b[i])
        i += 1
      }
    }
    return (tag, b[i..<(i + len)], b[(i + len)...])
  }

  /// The inner PKCS #1 RSAPublicKey of an SPKI.
  static func pkcs1(fromSPKI spki: Data) -> [UInt8] {
    let (_, spkiContent, _) = read(ArraySlice(spki))
    let (_, _, afterAlgorithm) = read(spkiContent)
    let (_, bitString, _) = read(afterAlgorithm)
    return Array(bitString.dropFirst())  // unused-bits byte
  }

  static func primitives(_ key: _RSA.Signing.PublicKey) -> (n: [UInt8], e: [UInt8]) {
    let (_, seq, _) = read(ArraySlice(pkcs1(fromSPKI: key.derRepresentation)))
    let (_, n, rest) = read(seq)
    let (_, e, _) = read(rest)
    return (Array(n), Array(e))
  }
}
