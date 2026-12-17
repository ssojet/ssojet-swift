import Foundation

/// Every error the SDK throws or reports in ``SSOJetState/error``.
///
/// Messages never contain a token, a code, a verifier or any other secret.
public struct SSOJetError: Error, Sendable, CustomStringConvertible, LocalizedError {
  /// Why something went wrong. The raw values match the other SSOJet SDKs.
  public enum Code: String, Sendable, CaseIterable {
    /// An option is unusable (an empty client ID, an `http:` domain, a bad redirect URI).
    case invalidConfig = "invalid_config"
    /// The Keychain could not be used. Tokens are never kept anywhere else.
    case storageUnavailable = "storage_unavailable"
    /// A request to SSOJet did not complete (offline, timeout, DNS).
    case networkError = "network_error"
    /// SSOJet's OpenID configuration was missing, malformed or for another issuer.
    case discoveryFailed = "discovery_failed"
    /// `signIn()` was called while another sign-in was still open.
    case loginInProgress = "login_in_progress"
    /// The user closed the browser before finishing. `signIn()` returns
    /// ``SignInResult/cancelled`` instead of throwing this; it is here for parity.
    case loginCancelled = "login_cancelled"
    /// SSOJet redirected back with an OAuth error (see ``SSOJetError/oauthError``), or the
    /// response could not be used.
    case loginFailed = "login_failed"
    /// The redirect's `state` is not the one this app sent. Possible CSRF; nothing was exchanged.
    case stateMismatch = "state_mismatch"
    /// The browser returned to a URL other than the configured redirect URI.
    case redirectMismatch = "redirect_mismatch"
    /// The token endpoint refused the authorization code.
    case tokenExchangeFailed = "token_exchange_failed"
    /// The ID token failed validation (signature, `iss`, `aud`, `exp`, `nonce`, algorithm).
    case invalidIDToken = "invalid_id_token"
    /// Refreshing the access token failed for a reason other than an ended session.
    case refreshFailed = "refresh_failed"
    /// The refresh token was refused (expired, revoked or already used). The user is signed out.
    case sessionExpired = "session_expired"
  }

  public let code: Code
  /// A human-readable explanation, in English. Safe to log.
  public let message: String
  /// The OAuth `error` value from SSOJet, when it sent one (e.g. `access_denied`, `invalid_grant`).
  public let oauthError: String?
  /// The HTTP status, when the error came from an HTTP response.
  public let status: Int?
  /// The lower-level error, if any (a Keychain status, a URL loading error).
  public let underlyingError: (any Error)?

  public init(
    _ code: Code,
    _ message: String,
    oauthError: String? = nil,
    status: Int? = nil,
    underlyingError: (any Error)? = nil
  ) {
    self.code = code
    self.message = message
    self.oauthError = oauthError
    self.status = status
    self.underlyingError = underlyingError
  }

  public var description: String { "SSOJetError(\(code.rawValue)): \(message)" }
  public var errorDescription: String? { message }
}

extension SSOJetError {
  /// `error` if it already is an `SSOJetError`, otherwise one with `code` wrapping it.
  static func wrap(_ error: any Error, _ code: Code, _ message: String) -> SSOJetError {
    (error as? SSOJetError) ?? SSOJetError(code, message, underlyingError: error)
  }
}
