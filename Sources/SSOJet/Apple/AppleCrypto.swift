#if canImport(CryptoKit) && canImport(Security)
  import CryptoKit
  import Foundation
  import Security

  /// CryptoKit and Security framework primitives. No third-party crypto.
  struct AppleCrypto: CryptoProvider {
    func randomBytes(count: Int) throws -> [UInt8] {
      var bytes = [UInt8](repeating: 0, count: count)
      let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
      guard status == errSecSuccess else {
        throw SSOJetError(.loginFailed, "The system random number generator failed (\(status))")
      }
      return bytes
    }

    func sha256(_ data: [UInt8]) -> [UInt8] {
      Array(SHA256.hash(data: data))
    }

    func verifyRS256(signature: [UInt8], message: [UInt8], key: RSAPublicKey) -> Bool {
      let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
        kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        kSecAttrKeySizeInBits as String: key.bitLength,
      ]
      var error: Unmanaged<CFError>?
      guard
        let secKey = SecKeyCreateWithData(
          Data(key.pkcs1DER) as CFData, attributes as CFDictionary, &error)
      else { return false }
      let algorithm = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256
      guard SecKeyIsAlgorithmSupported(secKey, .verify, algorithm) else { return false }
      return SecKeyVerifySignature(
        secKey, algorithm, Data(message) as CFData, Data(signature) as CFData, &error)
    }
  }
#endif
