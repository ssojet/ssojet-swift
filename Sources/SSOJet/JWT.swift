import Foundation

/// A compact JWS split and decoded. Nothing here is verified.
struct DecodedJWT: Sendable {
  let header: [String: JSONValue]
  let payload: [String: JSONValue]
  let signingInput: [UInt8]
  let signature: [UInt8]

  static let maxLength = 16 * 1024

  /// Splits a compact JWS and decodes header and payload. Does NOT verify
  /// anything: use it alone only to read back a token this app verified.
  init(_ token: String) throws {
    guard !token.isEmpty, token.utf8.count <= Self.maxLength else {
      throw invalid("ID token is missing or too large")
    }
    let parts = token.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3 else {
      throw invalid("ID token is not a compact JWS (it may be encrypted)")
    }
    guard parts.allSatisfy({ !$0.isEmpty }) else { throw invalid("ID token has an empty segment") }
    guard let signature = Base64URL.decode(String(parts[2])) else {
      throw invalid("ID token signature is not valid base64url")
    }
    header = try Self.segment(parts[0], "header")
    payload = try Self.segment(parts[1], "payload")
    signingInput = Array("\(parts[0]).\(parts[1])".utf8)
    self.signature = signature
  }

  private static func segment(_ s: Substring, _ what: String) throws -> [String: JSONValue] {
    guard let bytes = Base64URL.decode(String(s)) else {
      throw invalid("ID token \(what) is not valid base64url")
    }
    guard let object = JSONValue.parseObject(Data(bytes)) else {
      throw invalid("ID token \(what) is not a JSON object")
    }
    return object
  }
}

/// What an ID token must satisfy besides its signature.
struct IDTokenCheck: Sendable {
  var issuer: String
  var clientID: String
  var clockTolerance: TimeInterval
  /// Required on a token from the code exchange; nil on refresh.
  var nonce: String?
  /// On refresh, the `sub` of the signed-in user (OIDC Core §12.2).
  var expectedSubject: String?
  var now: Date
}

/// Verifies an ID token as OIDC Core §3.1.3.7 requires: RS256 signature by a
/// key from SSOJet's JWKS, then `iss`, `aud`/`azp`, `exp`, `iat`, `nbf`,
/// `nonce` and `sub`. Claims are read only after the signature checks out.
func verifyIDToken(
  _ token: String, jwks: JWKSCache, jwksURI: String, crypto: any CryptoProvider,
  check: IDTokenCheck
) async throws -> [String: JSONValue] {
  let jwt = try DecodedJWT(token)
  let header = jwt.header

  // Only RS256, the one algorithm SSOJet signs with. This also refuses
  // `none` and every HMAC algorithm (which a public key would "verify").
  guard header["alg"] == .string("RS256") else {
    throw invalid("ID token algorithm is not accepted (only RS256)")
  }
  guard header["crit"] == nil else { throw invalid("ID token has critical header parameters") }
  let kid: String?
  switch header["kid"] {
  case nil: kid = nil
  case .string(let s)?: kid = s
  default: throw invalid("ID token kid is invalid")
  }

  guard let key = try await jwks.key(for: kid, jwksURI: jwksURI) else {
    throw invalid("ID token is signed by an unknown key")
  }
  guard jwt.signature.count == key.modulus.count,
    crypto.verifyRS256(signature: jwt.signature, message: jwt.signingInput, key: key)
  else { throw invalid("ID token signature is invalid") }

  let p = jwt.payload
  let tol = check.clockTolerance
  let now = check.now.timeIntervalSince1970
  guard p["iss"] == .string(check.issuer) else { throw invalid("ID token issuer does not match") }

  let audiences: [String]
  switch p["aud"] {
  case .string(let s)?: audiences = [s]
  case .array(let a)?: audiences = a.compactMap(\.stringValue)
  default: audiences = []
  }
  guard audiences.contains(check.clientID) else {
    throw invalid("ID token audience does not include this client")
  }
  if let azp = p["azp"], azp != .string(check.clientID) {
    throw invalid("ID token authorized party is another client")
  }
  if audiences.count > 1 && p["azp"] == nil {
    throw invalid("ID token has several audiences and no authorized party")
  }

  guard let exp = p["exp"]?.numberValue else { throw invalid("ID token has no expiry") }
  guard now <= exp + tol else { throw invalid("ID token has expired") }
  guard let iat = p["iat"]?.numberValue else { throw invalid("ID token has no issue time") }
  guard iat <= now + tol else { throw invalid("ID token was issued in the future") }
  if let nbf = p["nbf"] {
    guard let n = nbf.numberValue, n <= now + tol else { throw invalid("ID token is not valid yet") }
  }

  if let nonce = check.nonce {
    guard let got = p["nonce"]?.stringValue, constantTimeEquals(got, nonce) else {
      throw invalid("ID token nonce does not match the sign-in request")
    }
  }
  guard let sub = p["sub"]?.stringValue, !sub.isEmpty else {
    throw invalid("ID token has no subject")
  }
  if let expected = check.expectedSubject, sub != expected {
    throw invalid("Refreshed ID token is for a different user")
  }
  return p
}

/// SSOJet's signing keys, cached for the life of the client.
actor JWKSCache {
  /// Minimum time between two downloads, so tokens naming unknown `kid`s
  /// cannot make the app hammer SSOJet.
  static let cooldown: TimeInterval = 30

  private let http: HTTPClient
  private let now: @Sendable () -> Date
  private var keys: [String: RSAPublicKey] = [:]
  private var anonymous: [RSAPublicKey] = []
  private var lastFetch: Date?
  private var inflight: Task<Void, any Error>?

  init(http: HTTPClient, now: @escaping @Sendable () -> Date) {
    self.http = http
    self.now = now
  }

  /// The key for `kid`, downloading the key set at most once per cooldown.
  func key(for kid: String?, jwksURI: String) async throws -> RSAPublicKey? {
    if let found = lookup(kid) { return found }
    // A download already under way (for a concurrent verification) counts as ours.
    if let inflight {
      try await inflight.value
      return lookup(kid)
    }
    if let lastFetch, now().timeIntervalSince(lastFetch) < Self.cooldown { return nil }
    try await refresh(jwksURI)
    return lookup(kid)
  }

  private func lookup(_ kid: String?) -> RSAPublicKey? {
    if let kid { return keys[kid] }
    // A token without `kid` is accepted only when exactly one key could have signed it.
    let all = Array(keys.values) + anonymous
    return all.count == 1 ? all[0] : nil
  }

  private func refresh(_ uri: String) async throws {
    let task = Task { try await self.download(uri) }
    inflight = task
    defer { inflight = nil }
    try await task.value
  }

  private func download(_ uri: String) async throws {
    lastFetch = now()
    let (status, body) = try await http.getJSON(uri)
    guard status == 200, let list = body?["keys"]?.arrayValue else {
      throw SSOJetError(.invalidIDToken, "SSOJet signing keys answered \(status)", status: status)
    }
    var keys: [String: RSAPublicKey] = [:]
    var anonymous: [RSAPublicKey] = []
    for case .object(let jwk) in list {
      guard jwk["kty"] == .string("RSA") else { continue }
      if let use = jwk["use"], use != .string("sig") { continue }
      if let alg = jwk["alg"], alg != .string("RS256") { continue }
      if let ops = jwk["key_ops"]?.arrayValue, !ops.contains(.string("verify")) { continue }
      guard let key = try? RSAPublicKey(jwk: jwk) else { continue }
      if case .string(let kid)? = jwk["kid"] {
        keys[kid] = key
      } else {
        anonymous.append(key)
      }
    }
    self.keys = keys
    self.anonymous = anonymous
  }
}

private func invalid(_ message: String) -> SSOJetError {
  SSOJetError(.invalidIDToken, message)
}
