#if canImport(Security)
  import Foundation
  import Security

  /// Tokens in the Keychain as generic passwords, readable after the first
  /// unlock (so background refresh works), never synced to iCloud and never
  /// restored to another device (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
  public struct KeychainTokenStore: TokenStore {
    /// `kSecAttrService` of every item.
    public let service: String
    /// A Keychain access group to share tokens with an app extension, or nil.
    public let accessGroup: String?

    public init(service: String = "com.ssojet.sdk", accessGroup: String? = nil) {
      self.service = service
      self.accessGroup = accessGroup
    }

    /// A Keychain call that failed.
    public struct KeychainError: Error, Sendable, CustomStringConvertible {
      public let status: OSStatus
      public var description: String { "Keychain error \(status)" }
    }

    private func query(_ key: String) -> [String: Any] {
      var q: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: key,
        kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        // The iOS-style keychain on macOS too (needs a signed app).
        kSecUseDataProtectionKeychain as String: true,
      ]
      if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
      return q
    }

    public func read(_ key: String) throws -> Data? {
      var q = query(key)
      q[kSecReturnData as String] = true
      q[kSecMatchLimit as String] = kSecMatchLimitOne
      var result: CFTypeRef?
      let status = SecItemCopyMatching(q as CFDictionary, &result)
      switch status {
      case errSecSuccess: return result as? Data
      case errSecItemNotFound: return nil
      default: throw KeychainError(status: status)
      }
    }

    public func write(_ data: Data, for key: String) throws {
      let attributes: [String: Any] = [
        kSecValueData as String: data,
        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      ]
      let status = SecItemUpdate(query(key) as CFDictionary, attributes as CFDictionary)
      if status == errSecSuccess { return }
      guard status == errSecItemNotFound else { throw KeychainError(status: status) }
      let add = query(key).merging(attributes) { _, new in new }
      let added = SecItemAdd(add as CFDictionary, nil)
      guard added == errSecSuccess else { throw KeychainError(status: added) }
    }

    public func delete(_ key: String) throws {
      let status = SecItemDelete(query(key) as CFDictionary)
      guard status == errSecSuccess || status == errSecItemNotFound else {
        throw KeychainError(status: status)
      }
    }
  }
#endif
