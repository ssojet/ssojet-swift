import Foundation

/// The cryptographic primitives the protocol code needs.
///
/// On Apple platforms ``AppleCrypto`` implements them with the Security
/// framework and CryptoKit. The protocol exists so the same protocol code can
/// be tested on Linux, where the test target supplies a swift-crypto shim.
protocol CryptoProvider: Sendable {
  /// `count` bytes from the system CSPRNG.
  func randomBytes(count: Int) throws -> [UInt8]
  func sha256(_ data: [UInt8]) -> [UInt8]
  /// RSASSA-PKCS1-v1_5 with SHA-256 (JWS `RS256`).
  func verifyRS256(signature: [UInt8], message: [UInt8], key: RSAPublicKey) -> Bool
}

/// An RSA public key from a JWK, with the DER encodings platform APIs import.
struct RSAPublicKey: Sendable, Equatable {
  /// Big-endian modulus without leading zero bytes.
  let modulus: [UInt8]
  /// Big-endian public exponent without leading zero bytes.
  let exponent: [UInt8]

  static let minimumBits = 2048
  static let maximumBits = 8192

  struct Invalid: Error {
    let reason: String
  }

  init(modulus: [UInt8], exponent: [UInt8]) throws {
    let n = Array(modulus.drop(while: { $0 == 0 }))
    let e = Array(exponent.drop(while: { $0 == 0 }))
    self.modulus = n
    self.exponent = e
    guard (Self.minimumBits...Self.maximumBits).contains(bitLength) else {
      throw Invalid(reason: "RSA key size \(bitLength) is not accepted")
    }
    // e must be odd, greater than 1, and small (RFC 8017 §3.1; every real key uses 65537).
    guard (1...8).contains(e.count), let last = e.last, last & 1 == 1, e != [1] else {
      throw Invalid(reason: "RSA public exponent is not accepted")
    }
  }

  /// Imports a JWK, which must be `kty: RSA` with `n` and `e`.
  init(jwk: [String: JSONValue]) throws {
    guard jwk["kty"]?.stringValue == "RSA",
      let n = jwk["n"]?.stringValue.flatMap(Base64URL.decode),
      let e = jwk["e"]?.stringValue.flatMap(Base64URL.decode)
    else { throw Invalid(reason: "not an RSA JWK") }
    try self.init(modulus: n, exponent: e)
  }

  var bitLength: Int {
    guard let first = modulus.first else { return 0 }
    return (modulus.count - 1) * 8 + (8 - first.leadingZeroBitCount)
  }

  /// PKCS #1 `RSAPublicKey` (what `SecKeyCreateWithData` takes).
  var pkcs1DER: [UInt8] {
    DER.sequence(DER.integer(modulus) + DER.integer(exponent))
  }

  /// X.509 `SubjectPublicKeyInfo` with `rsaEncryption`.
  var spkiDER: [UInt8] {
    let algorithm = DER.sequence(
      [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01] + [0x05, 0x00])
    return DER.sequence(algorithm + DER.tlv(0x03, [0x00] + pkcs1DER))
  }
}

/// The few DER encodings needed to build an RSA public key.
enum DER {
  static func length(_ n: Int) -> [UInt8] {
    if n < 0x80 { return [UInt8(n)] }
    var bytes: [UInt8] = []
    var v = n
    while v > 0 {
      bytes.insert(UInt8(v & 0xFF), at: 0)
      v >>= 8
    }
    return [0x80 | UInt8(bytes.count)] + bytes
  }

  static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
    [tag] + length(content.count) + content
  }

  static func sequence(_ content: [UInt8]) -> [UInt8] { tlv(0x30, content) }

  /// A non-negative INTEGER from big-endian magnitude bytes.
  static func integer(_ magnitude: [UInt8]) -> [UInt8] {
    var m = Array(magnitude.drop(while: { $0 == 0 }))
    if m.isEmpty { m = [0] }
    if m[0] & 0x80 != 0 { m.insert(0, at: 0) }
    return tlv(0x02, m)
  }
}

/// PKCE (RFC 7636) and the other random values of a sign-in.
struct PKCE: Sendable, Equatable {
  let codeVerifier: String
  let codeChallenge: String
  let codeChallengeMethod = "S256"

  /// A fresh verifier of 32 random bytes (43 characters) and its S256 challenge.
  init(crypto: any CryptoProvider) throws {
    try self.init(verifier: Base64URL.encode(crypto.randomBytes(count: 32)), crypto: crypto)
  }

  init(verifier: String, crypto: any CryptoProvider) {
    codeVerifier = verifier
    codeChallenge = Base64URL.encode(crypto.sha256(Array(verifier.utf8)))
  }

  /// A 256-bit random value for `state` and `nonce`.
  static func randomToken(crypto: any CryptoProvider) throws -> String {
    Base64URL.encode(try crypto.randomBytes(count: 32))
  }
}

/// Compares two strings in time that depends only on their lengths.
func constantTimeEquals(_ a: String, _ b: String) -> Bool {
  let x = Array(a.utf8)
  let y = Array(b.utf8)
  guard x.count == y.count else { return false }
  var diff: UInt8 = 0
  for i in 0..<x.count { diff |= x[i] ^ y[i] }
  return diff == 0
}
