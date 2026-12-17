import Crypto
import Foundation
import XCTest
import _CryptoExtras

@testable import SSOJet

final class IDTokenTests: XCTestCase {
  var clock: TestClock!
  var idp: TestIdP!
  var transport: MockTransport!
  var jwks: JWKSCache!

  let jwksURI = "https://acme.auth.ssojet.com/.well-known/jwks.json"

  override func setUp() {
    clock = TestClock()
    idp = TestIdP(clock: clock)
    let idp = self.idp!
    transport = MockTransport { try await idp.handle($0) }
    let clock = self.clock!
    jwks = JWKSCache(http: HTTPClient(transport: transport, timeout: 5), now: { clock.now })
  }

  private func check(nonce: String? = "n1", sub: String? = nil) -> IDTokenCheck {
    IDTokenCheck(
      issuer: TestIdP.issuer, clientID: TestIdP.clientID, clockTolerance: 60, nonce: nonce,
      expectedSubject: sub, now: clock.now)
  }

  private func verify(_ token: String, nonce: String? = "n1", sub: String? = nil) async throws
    -> [String: JSONValue]
  {
    try await verifyIDToken(
      token, jwks: jwks, jwksURI: jwksURI, crypto: SwiftCryptoShim(), check: check(nonce: nonce, sub: sub))
  }

  private func assertRejected(
    _ token: String, nonce: String? = "n1", sub: String? = nil, _ message: String,
    line: UInt = #line
  ) async {
    do {
      _ = try await verify(token, nonce: nonce, sub: sub)
      XCTFail("accepted", line: line)
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .invalidIDToken, line: line)
      XCTAssertTrue(e.message.contains(message), e.message, line: line)
    } catch {
      XCTFail("\(error)", line: line)
    }
  }

  private func token(_ claims: [String: JSONValue?] = [:], header: [String: JSONValue?] = [:])
    -> String
  {
    idp.claimsOverride = claims
    idp.headerOverride = header
    return idp.idToken(nonce: "n1")
  }

  func testValidToken() async throws {
    let claims = try await verify(token())
    XCTAssertEqual(claims["sub"], "user_1")
    XCTAssertEqual(claims["email"], "jane@example.com")
    // Second verification uses the cache.
    _ = try await verify(token())
    XCTAssertEqual(transport.requests.count, 1)
  }

  func testAudienceArrayWithAzp() async throws {
    _ = try await verify(
      token(["aud": [.string(TestIdP.clientID), "other"], "azp": .string(TestIdP.clientID)]))
    await assertRejected(token(["aud": [.string(TestIdP.clientID), "other"]]), "several audiences")
    await assertRejected(token(["azp": "other"]), "authorized party")
    await assertRejected(token(["aud": "other"]), "audience")
    await assertRejected(token(["aud": ["other"]]), "audience")
    await assertRejected(token(["aud": 5]), "audience")
    await assertRejected(token(["aud": nil]), "audience")
  }

  func testBadSignature() async {
    let t = token()
    var parts = t.split(separator: ".").map(String.init)
    var sig = Base64URL.decode(parts[2])!
    sig[10] ^= 1
    parts[2] = Base64URL.encode(sig)
    await assertRejected(parts.joined(separator: "."), "signature is invalid")
    // Payload swapped under a valid signature.
    let other = token(["sub": "attacker"]).split(separator: ".")
    await assertRejected("\(parts[0]).\(other[1]).\(t.split(separator: ".")[2])", "signature is invalid")
    // Truncated signature.
    await assertRejected(
      "\(parts[0]).\(parts[1]).\(Base64URL.encode(sig.prefix(100)))", "signature is invalid")
  }

  func testSignedByUnpublishedKey() async {
    idp.signingKey = TestKeys.other
    await assertRejected(token(), "signature is invalid")
  }

  func testClaimFailures() async {
    let now = clock.now.timeIntervalSince1970
    await assertRejected(token(["iss": "https://evil.example.com/"]), "issuer")
    await assertRejected(token(["iss": "https://acme.auth.ssojet.com"]), "issuer")
    await assertRejected(token(["iss": nil]), "issuer")
    await assertRejected(token(["exp": .number(now - 61)]), "expired")
    await assertRejected(token(["exp": nil]), "no expiry")
    await assertRejected(token(["exp": "9999999999"]), "no expiry")
    await assertRejected(token(["iat": nil]), "no issue time")
    await assertRejected(token(["iat": .number(now + 61)]), "future")
    await assertRejected(token(["nbf": .number(now + 61)]), "not valid yet")
    await assertRejected(token(["nbf": "0"]), "not valid yet")
    await assertRejected(token(["nonce": "other"]), "nonce")
    await assertRejected(token(["nonce": nil]), "nonce")
    await assertRejected(token(["sub": nil]), "subject")
    await assertRejected(token(["sub": ""]), "subject")
    await assertRejected(token(), sub: "user_2", "different user")
  }

  func testLeewayAccepted() async throws {
    let now = clock.now.timeIntervalSince1970
    _ = try await verify(
      token(["exp": .number(now - 59), "iat": .number(now + 59), "nbf": .number(now + 59)]))
    // No nonce check on refresh.
    _ = try await verify(token(["nonce": nil]), nonce: nil, sub: "user_1")
  }

  func testAlgorithms() async {
    for alg: JSONValue in ["none", "HS256", "RS512", "PS256", "ES256", .null, 1] {
      await assertRejected(token(header: ["alg": alg]), "algorithm")
    }
    await assertRejected(token(header: ["alg": nil]), "algorithm")
    await assertRejected(token(header: ["crit": ["exp"]]), "critical")
    await assertRejected(token(header: ["kid": 5]), "kid is invalid")
  }

  func testAlgNoneUnsigned() async {
    let h = Base64URL.encode(json(["alg": "none"]))
    let p = Base64URL.encode(json(["iss": .string(TestIdP.issuer), "sub": "x"]))
    await assertRejected("\(h).\(p).", "empty segment")
    await assertRejected("\(h).\(p).AA", "algorithm")
  }

  func testHS256WithPublicKeyAsSecret() async throws {
    // The classic confusion attack: HMAC keyed with the RSA public key.
    let (n, e) = TestDER.primitives(TestKeys.primary.publicKey)
    let secret = try RSAPublicKey(modulus: n, exponent: e).pkcs1DER
    let h = Base64URL.encode(json(["alg": "HS256", "kid": "k1"]))
    let p = Base64URL.encode(
      json(["iss": .string(TestIdP.issuer), "aud": .string(TestIdP.clientID), "sub": "x"]))
    let mac = HMAC<SHA256>.authenticationCode(for: Data("\(h).\(p)".utf8), using: SymmetricKey(data: secret))
    await assertRejected("\(h).\(p).\(Base64URL.encode(mac))", "algorithm")
  }

  func testMalformedTokens() async {
    await assertRejected("", "missing")
    await assertRejected(String(repeating: "a", count: 17000), "too large")
    await assertRejected("a.b", "compact JWS")
    await assertRejected("a.b.c.d.e", "compact JWS")
    await assertRejected("a..c", "empty segment")
    await assertRejected("!!.e30.AA", "header is not valid base64url")
    await assertRejected("e30.!!.AA", "payload is not valid base64url")
    await assertRejected("e30.e30.!!", "signature is not valid base64url")
    await assertRejected("\(Base64URL.encode(Array("[1]".utf8))).e30.AA", "header is not a JSON object")
    await assertRejected("e30.\(Base64URL.encode(Array("nope".utf8))).AA", "payload is not a JSON object")
  }

  func testUnknownKidRefetchesOnceThenCoolsDown() async throws {
    _ = try await verify(token())
    XCTAssertEqual(transport.requests.count, 1)
    // Key rotation: a new kid appears in the JWKS.
    idp.published = [(TestKeys.other, "k2")]
    idp.signingKey = TestKeys.other
    idp.signingKid = "k2"
    clock.advance(31)
    _ = try await verify(token())
    XCTAssertEqual(transport.requests.count, 2)
    // An unknown kid right after: no new download (cooldown), rejected.
    idp.signingKid = "k3"
    await assertRejected(token(), "unknown key")
    XCTAssertEqual(transport.requests.count, 2)
    // After the cooldown, one more download.
    clock.advance(31)
    await assertRejected(token(), "unknown key")
    XCTAssertEqual(transport.requests.count, 3)
  }

  func testConcurrentVerificationsShareOneDownload() async throws {
    let t = token()
    let (jwks, uri, check) = (jwks!, jwksURI, check())
    try await withThrowingTaskGroup(of: Void.self) { group in
      for _ in 0..<8 {
        group.addTask {
          _ = try await verifyIDToken(t, jwks: jwks, jwksURI: uri, crypto: SwiftCryptoShim(), check: check)
        }
      }
      try await group.waitForAll()
    }
    XCTAssertEqual(transport.requests.count, 1)
  }

  func testTokenWithoutKid() async throws {
    idp.published = [(TestKeys.primary, nil)]
    idp.signingKid = nil
    _ = try await verify(token())
    // Two keys, no kid: ambiguous, rejected.
    idp.published = [(TestKeys.primary, "k1"), (TestKeys.other, "k2")]
    let fresh = setUpFreshCache()
    do {
      _ = try await verifyIDToken(
        token(), jwks: fresh, jwksURI: jwksURI, crypto: SwiftCryptoShim(), check: check())
      XCTFail("accepted")
    } catch let e as SSOJetError {
      XCTAssertTrue(e.message.contains("unknown key"))
    }
  }

  private func setUpFreshCache() -> JWKSCache {
    let clock = self.clock!
    return JWKSCache(http: HTTPClient(transport: transport, timeout: 5), now: { clock.now })
  }

  func testJWKSFiltering() async throws {
    transport.setHandler { [idp = idp!] _ in
      let good = idp.jwk(TestKeys.primary, kid: "k1")
      guard case .object(var enc) = idp.jwk(TestKeys.primary, kid: "enc") else { fatalError() }
      enc["use"] = "enc"
      guard case .object(var hs) = idp.jwk(TestKeys.primary, kid: "hs") else { fatalError() }
      hs["alg"] = "HS256"
      guard case .object(var ops) = idp.jwk(TestKeys.primary, kid: "ops") else { fatalError() }
      ops["key_ops"] = ["encrypt"]
      let ec: JSONValue = ["kty": "EC", "kid": "ec"]
      let broken: JSONValue = ["kty": "RSA", "kid": "broken", "n": "AQAB", "e": "AQAB"]
      return response(200, ["keys": [good, .object(enc), .object(hs), .object(ops), ec, broken, "junk"]])
    }
    _ = try await verify(token())
    for kid in ["enc", "hs", "ops", "ec", "broken"] {
      clock.advance(31)
      await assertRejected(token(header: ["kid": .string(kid)]), "unknown key")
    }
  }

  func testJWKSFailures() async {
    idp.jwksStatus = 500
    await assertRejected(token(), "signing keys answered 500")
    clock.advance(31)
    transport.setHandler { _ in response(200, ["nokeys": true]) }
    await assertRejected(token(), "signing keys answered 200")
  }
}
