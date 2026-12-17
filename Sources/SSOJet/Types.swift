import Foundation

/// The signed-in user, from the verified ID token.
public struct SSOJetUser: Sendable, Hashable, Identifiable {
  /// Stable user identifier (the ID token's `sub`).
  public let sub: String
  public let email: String?
  public let name: String?
  /// Every claim about the user from the ID token. Never a token.
  public let claims: [String: JSONValue]

  public var id: String { sub }

  /// Claims that describe the token rather than the user.
  static let nonUserClaims: Set<String> = [
    "nonce", "at_hash", "c_hash", "s_hash", "sid", "auth_time", "jti",
  ]

  init(claims all: [String: JSONValue]) {
    sub = all["sub"]?.stringValue ?? ""
    email = all["email"]?.stringValue
    name = all["name"]?.stringValue
    claims = all.filter { !Self.nonUserClaims.contains($0.key) }
  }
}

/// A snapshot of the client's state.
public struct SSOJetState: Sendable {
  /// False until the stored session has been read from the Keychain.
  public var isLoaded: Bool
  public var isSignedIn: Bool
  public var user: SSOJetUser?
  /// The last error from a background operation (restoring, an interrupted
  /// sign-in, a refresh that ended the session), or nil.
  public var error: SSOJetError?

  public static let loading = SSOJetState(
    isLoaded: false, isSignedIn: false, user: nil, error: nil)
  public static let signedOut = SSOJetState(
    isLoaded: true, isSignedIn: false, user: nil, error: nil)
}

/// Options for ``SSOJetClient/signIn(_:)``.
public struct SignInOptions: Sendable {
  /// Send the user straight to one customer's identity provider. Sent as `connection_id`.
  public var connectionID: String?
  /// Route by email domain to the right identity provider, or prefill the email. Sent as `login_hint`.
  public var loginHint: String?
  /// OIDC `prompt`, e.g. `login` to make SSOJet ask for credentials again.
  public var prompt: String?
  /// Extra authorization request parameters. Cannot override `state`, `nonce`, PKCE or the redirect.
  public var parameters: [String: String]
  /// Ask for a private browser session, which shares no cookies with Safari.
  /// The user must sign in every time, and the system shows no "wants to use
  /// ... to sign in" prompt. Default `false`.
  public var prefersEphemeralSession: Bool

  public init(
    connectionID: String? = nil,
    loginHint: String? = nil,
    prompt: String? = nil,
    parameters: [String: String] = [:],
    prefersEphemeralSession: Bool = false
  ) {
    self.connectionID = connectionID
    self.loginHint = loginHint
    self.prompt = prompt
    self.parameters = parameters
    self.prefersEphemeralSession = prefersEphemeralSession
  }
}

/// What ``SSOJetClient/signIn(_:)`` returns. Failures throw ``SSOJetError``.
public enum SignInResult: Sendable, Hashable {
  case signedIn(SSOJetUser)
  /// The user closed the browser.
  case cancelled
}

/// Options for ``SSOJetClient/signOut(_:)``.
public struct SignOutOptions: Sendable {
  /// Also end the user's SSOJet browser session when SSOJet advertises an
  /// `end_session_endpoint` (opens the system browser briefly). Default `true`.
  /// Local tokens are always deleted first, whatever happens next.
  public var federated: Bool

  public init(federated: Bool = true) {
    self.federated = federated
  }
}
