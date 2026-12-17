import Crypto
import Foundation
import _CryptoExtras

@testable import SSOJet

/// TEST-ONLY crypto for Linux, where CryptoKit and Security do not exist.
/// swift-crypto is a dependency of the test target only; the SSOJet library
/// uses `AppleCrypto` (Security + CryptoKit) on Apple platforms.
struct SwiftCryptoShim: CryptoProvider {
  func randomBytes(count: Int) throws -> [UInt8] {
    var rng = SystemRandomNumberGenerator()
    return (0..<count).map { _ in UInt8.random(in: 0...255, using: &rng) }
  }

  func sha256(_ data: [UInt8]) -> [UInt8] {
    Array(SHA256.hash(data: data))
  }

  func verifyRS256(signature: [UInt8], message: [UInt8], key: RSAPublicKey) -> Bool {
    guard let publicKey = try? _RSA.Signing.PublicKey(derRepresentation: key.spkiDER) else {
      return false
    }
    return publicKey.isValidSignature(
      _RSA.Signing.RSASignature(rawRepresentation: signature), for: message,
      padding: .insecurePKCS1v1_5)
  }
}

/// Fixed bytes instead of randomness, to make PKCE/state values predictable.
struct FixedRandomCrypto: CryptoProvider {
  var byte: UInt8 = 7
  var fail = false

  func randomBytes(count: Int) throws -> [UInt8] {
    if fail { throw TestFailure("no randomness") }
    return [UInt8](repeating: byte, count: count)
  }

  func sha256(_ data: [UInt8]) -> [UInt8] { SwiftCryptoShim().sha256(data) }

  func verifyRS256(signature: [UInt8], message: [UInt8], key: RSAPublicKey) -> Bool {
    SwiftCryptoShim().verifyRS256(signature: signature, message: message, key: key)
  }
}

struct TestFailure: Error, Equatable {
  let message: String
  init(_ message: String) { self.message = message }
}
