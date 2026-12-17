import Foundation

/// Where the SDK keeps tokens between launches. ``KeychainTokenStore`` is the
/// default on Apple platforms.
///
/// Implement it only to change *where in the Keychain* tokens live (an app
/// group, a different accessibility class); never back it with `UserDefaults`,
/// files or anything else that is not encrypted at rest and device-bound.
/// Each value is opaque bytes that contain secrets.
public protocol TokenStore: Sendable {
  /// The value for `key`, or nil when there is none.
  func read(_ key: String) throws -> Data?
  /// Creates or replaces the value for `key`, atomically.
  func write(_ data: Data, for key: String) throws
  /// Deletes the value for `key`. Deleting a missing key is not an error.
  func delete(_ key: String) throws
}

/// What is kept on the device between launches: one Keychain item, so a
/// rotated refresh token and the tokens issued with it are written together.
struct StoredSession: Codable, Sendable, Equatable {
  var accessToken: String
  /// Absolute expiry of the access token.
  var expiresAt: Date
  var refreshToken: String?
  var idToken: String
}

/// A sign-in that has opened the browser but not come back yet.
struct PendingSignIn: Codable, Sendable, Equatable {
  var state: String
  var nonce: String
  var codeVerifier: String
  var redirectURI: String
  var createdAt: Date

  /// A pending sign-in older than this is discarded.
  static let timeToLive: TimeInterval = 10 * 60
}

/// Typed access to the two items the SDK stores for one client ID.
struct SessionStore: Sendable {
  let store: any TokenStore
  let sessionKey: String
  let pendingKey: String

  init(store: any TokenStore, clientID: String) {
    self.store = store
    let id = String(
      clientID.unicodeScalars.map {
        CharacterSet.alphanumerics.contains($0) && $0.isASCII || "._-".unicodeScalars.contains($0)
          ? Character($0) : "_"
      }
    ).prefix(100)
    sessionKey = "ssojet.\(id).session"
    pendingKey = "ssojet.\(id).pending"
  }

  private static func encoder() -> JSONEncoder {
    let e = JSONEncoder()
    e.dateEncodingStrategy = .secondsSince1970
    return e
  }

  private static func decoder() -> JSONDecoder {
    let d = JSONDecoder()
    d.dateDecodingStrategy = .secondsSince1970
    return d
  }

  /// Throws when the Keychain cannot be read (e.g. before first unlock);
  /// returns nil, after deleting it, when the item is unreadable garbage.
  func loadSession() throws -> StoredSession? {
    guard let data = try store.read(sessionKey) else { return nil }
    guard let s = try? Self.decoder().decode(StoredSession.self, from: data), !s.idToken.isEmpty,
      !s.accessToken.isEmpty || s.refreshToken?.isEmpty == false
    else {
      try? store.delete(sessionKey)
      return nil
    }
    return s
  }

  func saveSession(_ session: StoredSession) throws {
    try store.write(try Self.encoder().encode(session), for: sessionKey)
  }

  /// Removes the session and any pending sign-in; both deletes are attempted.
  func clear() throws {
    var failure: (any Error)?
    do { try store.delete(sessionKey) } catch { failure = error }
    do { try store.delete(pendingKey) } catch { failure = failure ?? error }
    if let failure { throw failure }
  }

  func savePending(_ pending: PendingSignIn) throws {
    try store.write(try Self.encoder().encode(pending), for: pendingKey)
  }

  /// The pending sign-in if it is younger than its time to live; otherwise
  /// nil, and the stale entry is deleted.
  func loadPending(now: Date) throws -> PendingSignIn? {
    guard let data = try store.read(pendingKey) else { return nil }
    if let p = try? Self.decoder().decode(PendingSignIn.self, from: data),
      now >= p.createdAt, now.timeIntervalSince(p.createdAt) < PendingSignIn.timeToLive
    {
      return p
    }
    try? store.delete(pendingKey)
    return nil
  }

  func clearPending() throws {
    try store.delete(pendingKey)
  }
}
