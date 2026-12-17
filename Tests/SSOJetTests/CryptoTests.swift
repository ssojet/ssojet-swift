import Crypto
import Foundation
import XCTest
import _CryptoExtras

@testable import SSOJet

final class CryptoTests: XCTestCase {
  /// RFC 7636 Appendix B.
  func testPKCEKnownAnswer() {
    let pkce = PKCE(verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", crypto: SwiftCryptoShim())
    XCTAssertEqual(pkce.codeChallenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    XCTAssertEqual(pkce.codeChallengeMethod, "S256")
  }

  func testFreshValues() throws {
    let crypto = SwiftCryptoShim()
    let a = try PKCE(crypto: crypto)
    let b = try PKCE(crypto: crypto)
    XCTAssertEqual(a.codeVerifier.count, 43)
    XCTAssertNotEqual(a.codeVerifier, b.codeVerifier)
    XCTAssertEqual(PKCE(verifier: a.codeVerifier, crypto: crypto).codeChallenge, a.codeChallenge)
    let t1 = try PKCE.randomToken(crypto: crypto)
    XCTAssertEqual(t1.count, 43)
    XCTAssertNotEqual(t1, try PKCE.randomToken(crypto: crypto))
  }

  func testDEREncodingsMatchSwiftCrypto() throws {
    let pub = TestKeys.primary.publicKey
    let (n, e) = TestDER.primitives(pub)
    let key = try RSAPublicKey(modulus: [0, 0] + n, exponent: e)
    XCTAssertEqual(key.bitLength, 2048)
    XCTAssertEqual(key.modulus.count, 256)
    XCTAssertEqual(Data(key.spkiDER), pub.derRepresentation)
    XCTAssertEqual(key.pkcs1DER, TestDER.pkcs1(fromSPKI: pub.derRepresentation))
  }

  func testDERHelpers() {
    XCTAssertEqual(DER.length(5), [5])
    XCTAssertEqual(DER.length(0x80), [0x81, 0x80])
    XCTAssertEqual(DER.length(0x1234), [0x82, 0x12, 0x34])
    XCTAssertEqual(DER.integer([]), [0x02, 0x01, 0x00])
    XCTAssertEqual(DER.integer([0, 0x7F]), [0x02, 0x01, 0x7F])
    XCTAssertEqual(DER.integer([0x80]), [0x02, 0x02, 0x00, 0x80])
  }

  func testKeyBounds() {
    let e: [UInt8] = [1, 0, 1]
    var small = [UInt8](repeating: 0xFF, count: 255)  // 2040 bits
    XCTAssertThrowsError(try RSAPublicKey(modulus: small, exponent: e))
    small = [UInt8](repeating: 0xFF, count: 1025)
    XCTAssertThrowsError(try RSAPublicKey(modulus: small, exponent: e))
    let n = [UInt8](repeating: 0xFF, count: 256)
    XCTAssertNoThrow(try RSAPublicKey(modulus: n, exponent: e))
    XCTAssertThrowsError(try RSAPublicKey(modulus: n, exponent: [1]))
    XCTAssertThrowsError(try RSAPublicKey(modulus: n, exponent: [2]))
    XCTAssertThrowsError(try RSAPublicKey(modulus: n, exponent: []))
    XCTAssertThrowsError(try RSAPublicKey(modulus: n, exponent: [UInt8](repeating: 1, count: 9)))
    XCTAssertThrowsError(try RSAPublicKey(modulus: [], exponent: e))
  }

  func testJWKImport() throws {
    let idp = TestIdP(clock: TestClock())
    guard case .object(let jwk) = idp.jwk(TestKeys.primary, kid: "k") else { return XCTFail() }
    XCTAssertNoThrow(try RSAPublicKey(jwk: jwk))
    var bad = jwk
    bad["kty"] = "EC"
    XCTAssertThrowsError(try RSAPublicKey(jwk: bad))
    bad = jwk
    bad["n"] = "!!"
    XCTAssertThrowsError(try RSAPublicKey(jwk: bad))
    bad = jwk
    bad["e"] = nil
    XCTAssertThrowsError(try RSAPublicKey(jwk: bad))
  }

  func testShimVerifies() throws {
    let (n, e) = TestDER.primitives(TestKeys.primary.publicKey)
    let key = try RSAPublicKey(modulus: n, exponent: e)
    let msg = Array("hello".utf8)
    let sig = try TestKeys.primary.signature(for: Data(msg), padding: .insecurePKCS1v1_5)
    let shim = SwiftCryptoShim()
    XCTAssertTrue(shim.verifyRS256(signature: Array(sig.rawRepresentation), message: msg, key: key))
    XCTAssertFalse(
      shim.verifyRS256(signature: Array(sig.rawRepresentation), message: msg + [0], key: key))
    // PSS is not RS256.
    let pss = try TestKeys.primary.signature(for: Data(msg), padding: .PSS)
    XCTAssertFalse(shim.verifyRS256(signature: Array(pss.rawRepresentation), message: msg, key: key))
  }
}
