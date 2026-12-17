// @preconcurrency: URL is not Sendable in older swift-corelibs-foundation (Linux).
@preconcurrency import Foundation

/// Everything the client needs from the platform. On Apple platforms the
/// public initializers fill it in; tests inject fakes.
struct Dependencies: Sendable {
  var transport: any HTTPTransport
  var store: any TokenStore
  var authenticator: any WebAuthenticator
  var crypto: any CryptoProvider
  var now: @Sendable () -> Date = { Date() }
}

/// SSOJet sign-in for an iOS or macOS app: authorization code flow with PKCE
/// in `ASWebAuthenticationSession` (RFC 8252), ID token verified on the
/// device, tokens in the Keychain. Create one per app and keep it.
///
/// For SwiftUI, wrap it in ``SSOJetAuth``.
public actor SSOJetClient {
  /// The configuration this client was created with.
  public nonisolated let configuration: SSOJetConfiguration
  nonisolated let config: ResolvedConfiguration

  private let http: HTTPClient
  private let store: SessionStore
  private let authenticator: any WebAuthenticator
  private let crypto: any CryptoProvider
  private let now: @Sendable () -> Date
  private let jwks: JWKSCache

  /// The current state. Use ``stateUpdates()`` to follow it.
  public private(set) var state: SSOJetState = .loading
  private var continuations: [UUID: AsyncStream<SSOJetState>.Continuation] = [:]
  private var session: StoredSession?
  private var discoveryTask: Task<Discovery, any Error>?
  private var initializing: Task<Void, Never>?
  private var signingIn = false
  private var refreshing: Task<String?, any Error>?
  /// Bumped whenever the session is replaced or removed, so late results are dropped.
  private var generation = 0

  /// Used when the token response has no `expires_in`.
  static let defaultExpiresIn: TimeInterval = 300

  init(configuration: SSOJetConfiguration, dependencies: Dependencies) throws {
    self.configuration = configuration
    config = try ResolvedConfiguration(configuration)
    http = HTTPClient(transport: dependencies.transport, timeout: config.requestTimeout)
    store = SessionStore(store: dependencies.store, clientID: config.clientID)
    authenticator = dependencies.authenticator
    crypto = dependencies.crypto
    now = dependencies.now
    jwks = JWKSCache(http: http, now: dependencies.now)
  }

  // MARK: - State

  /// A stream of states, starting with the current one. Each call returns a
  /// new stream; it ends when the consuming task is cancelled.
  public func stateUpdates() -> AsyncStream<SSOJetState> {
    var continuation: AsyncStream<SSOJetState>.Continuation?
    let stream = AsyncStream(bufferingPolicy: .bufferingNewest(8)) { continuation = $0 }
    guard let continuation else { return stream }
    let id = UUID()
    continuations[id] = continuation
    continuation.onTermination = { [weak self] _ in
      guard let self else { return }
      Task { await self.removeContinuation(id) }
    }
    continuation.yield(state)
    return stream
  }

  private func removeContinuation(_ id: UUID) {
    continuations[id] = nil
  }

  private func setState(_ next: SSOJetState) {
    state = next
    for c in continuations.values { c.yield(next) }
  }

  private func setError(_ error: SSOJetError) {
    var next = state
    next.isLoaded = true
    next.error = error
    setState(next)
  }

  // MARK: - Startup

  /// Restores the stored session. Safe to call more than once; every other
  /// method calls it first. If the Keychain is locked (the app was launched
  /// in the background before the first unlock), the state carries a
  /// `storage_unavailable` error and the next call tries again; nothing is
  /// deleted.
  public func initialize() async {
    if let initializing { return await initializing.value }
    let task = Task { await self.restore() }
    initializing = task
    await task.value
  }

  private func restore() async {
    let stored: StoredSession?
    do {
      stored = try store.loadSession()
    } catch {
      initializing = nil
      setState(
        SSOJetState(
          isLoaded: true, isSignedIn: false, user: nil,
          error: SSOJetError(
            .storageUnavailable, "The stored session could not be read", underlyingError: error)))
      return
    }
    if let stored, let claims = readStoredClaims(stored.idToken) {
      session = stored
      setState(SSOJetState(isLoaded: true, isSignedIn: true, user: SSOJetUser(claims: claims)))
    } else {
      if stored != nil { try? store.clear() }
      setState(.signedOut)
    }
    // Drops a pending sign-in that has outlived its time to live.
    _ = try? store.loadPending(now: now())
  }

  /// Claims of an ID token this app verified before storing it. The signature
  /// is not checked again (that would need the network on every cold start),
  /// but a token for another issuer or client is never accepted, which
  /// matters if the app's configuration changed between releases.
  private func readStoredClaims(_ idToken: String) -> [String: JSONValue]? {
    guard let payload = try? DecodedJWT(idToken).payload else { return nil }
    let audOK: Bool
    switch payload["aud"] {
    case .string(let s)?: audOK = s == config.clientID
    case .array(let a)?: audOK = a.contains(.string(config.clientID))
    default: audOK = false
    }
    guard payload["iss"] == .string(config.issuer), audOK,
      let sub = payload["sub"]?.stringValue, !sub.isEmpty
    else { return nil }
    return payload
  }

  /// Finishes a sign-in from a redirect URL the app received itself, for
  /// example in SwiftUI's `onOpenURL` after the system ended the browser
  /// session (an interrupted sign-in). Returns nil when the URL is not the
  /// redirect URI or no sign-in is waiting for it, so it is safe to pass
  /// every URL the app opens.
  @discardableResult
  public func handleRedirectURL(_ url: URL) async throws -> SSOJetUser? {
    await initialize()
    // A deep link that is not our redirect URI must not consume (and so
    // cancel) a sign-in in progress; nor may one that arrives while
    // `signIn()` is still waiting for the browser.
    guard !signingIn, let parsed = StrictURL(url.absoluteString),
      parsed.matchesRedirect(config.redirect)
    else { return nil }
    let pending: PendingSignIn?
    do {
      pending = try store.loadPending(now: now())
    } catch {
      throw SSOJetError.wrap(error, .storageUnavailable, "The pending sign-in could not be read")
    }
    guard let pending else { return nil }
    do {
      return try await complete(url.absoluteString, pending)
    } catch let error as SSOJetError {
      setError(error)
      throw error
    }
  }

  // MARK: - Discovery

  private func discovery() async throws -> Discovery {
    if let discoveryTask { return try await discoveryTask.value }
    let http = self.http
    let config = self.config
    let task = Task {
      try await Discovery.fetch(http, url: config.discoveryURL, expectedIssuer: config.discoveryIssuer)
    }
    discoveryTask = task
    do {
      return try await task.value
    } catch {
      // A failure is not cached: the next call tries again.
      if discoveryTask == task { discoveryTask = nil }
      throw error
    }
  }

  // MARK: - Sign in

  /// Opens SSOJet in `ASWebAuthenticationSession` and signs the user in.
  /// Returns ``SignInResult/cancelled`` if the user closes the browser;
  /// throws ``SSOJetError`` on any failure.
  public func signIn(_ options: SignInOptions = SignInOptions()) async throws -> SignInResult {
    await initialize()
    guard !signingIn else { throw SSOJetError(.loginInProgress, "A sign-in is already open") }
    signingIn = true
    defer { signingIn = false }

    var extra = config.authorizationParameters
    for (k, v) in options.parameters {
      if reservedParameters.contains(k) {
        throw SSOJetError(.invalidConfig, "signIn parameters may not set \"\(k)\"")
      }
      extra[k] = v
    }
    if let v = options.connectionID { extra["connection_id"] = v }
    if let v = options.loginHint { extra["login_hint"] = v }
    if let v = options.prompt { extra["prompt"] = v }

    let discovery = try await self.discovery()
    let pkce: PKCE
    let pending: PendingSignIn
    do {
      pkce = try PKCE(crypto: crypto)
      pending = PendingSignIn(
        state: try PKCE.randomToken(crypto: crypto), nonce: try PKCE.randomToken(crypto: crypto),
        codeVerifier: pkce.codeVerifier, redirectURI: config.redirectURI, createdAt: now())
    } catch {
      throw SSOJetError(.loginFailed, "Could not generate random values", underlyingError: error)
    }

    var query = extra.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
    query += [
      ("response_type", "code"),
      ("client_id", config.clientID),
      ("redirect_uri", config.redirectURI),
      ("scope", config.scope),
      ("state", pending.state),
      ("nonce", pending.nonce),
      ("code_challenge", pkce.codeChallenge),
      ("code_challenge_method", pkce.codeChallengeMethod),
    ]
    guard let authURL = URL(string: FormEncoding.appending(query, to: discovery.authorizationEndpoint))
    else { throw SSOJetError(.discoveryFailed, "The authorization endpoint is not a valid URL") }

    // Persisted so the sign-in can finish through `handleRedirectURL` if the
    // system ends the browser session. Kept in the Keychain: the verifier is a secret.
    do {
      try store.savePending(pending)
    } catch {
      throw SSOJetError(
        .storageUnavailable, "Could not store the sign-in securely", underlyingError: error)
    }

    let result: WebAuthenticationResult
    do {
      result = try await authenticator.authenticate(
        url: authURL, callback: CallbackTarget(config.redirect),
        prefersEphemeralSession: options.prefersEphemeralSession)
    } catch {
      try? store.clearPending()
      throw SSOJetError.wrap(error, .loginFailed, "Could not open the browser for sign-in")
    }
    switch result {
    case .cancelled:
      try? store.clearPending()
      return .cancelled
    case .callback(let url):
      return .signedIn(try await complete(url.absoluteString, pending))
    }
  }

  /// Validates the redirect, exchanges the code, verifies the ID token and stores the session.
  private func complete(_ url: String, _ pending: PendingSignIn) async throws -> SSOJetUser {
    // The pending sign-in is single-use whatever happens next.
    try? store.clearPending()

    guard pending.redirectURI == config.redirectURI else {
      throw SSOJetError(.redirectMismatch, "The sign-in was started with another redirect URI")
    }
    guard let parsed = StrictURL(url), parsed.matchesRedirect(config.redirect) else {
      throw SSOJetError(.redirectMismatch, "The browser returned to an unexpected URL")
    }
    let params: [String: String]
    do {
      params = try FormEncoding.decode(parsed.query ?? "")
    } catch {
      throw SSOJetError(.loginFailed, "The redirect URL is malformed", underlyingError: error)
    }

    // State first, before reading anything else the redirect claims.
    guard let state = params["state"], constantTimeEquals(state, pending.state) else {
      throw SSOJetError(.stateMismatch, "The sign-in response does not belong to this request")
    }
    let discovery = try await self.discovery()
    // RFC 9207: when the server names itself, it must be the expected issuer.
    if let iss = params["iss"], iss != discovery.issuer {
      throw SSOJetError(.loginFailed, "The sign-in response came from another issuer")
    }
    if let oauthError = params["error"] {
      let description = String((params["error_description"] ?? "").prefix(300))
      throw SSOJetError(
        .loginFailed, description.isEmpty ? "SSOJet returned \(oauthError)" : description,
        oauthError: oauthError)
    }
    guard let code = params["code"], !code.isEmpty else {
      throw SSOJetError(.loginFailed, "The sign-in response has no code")
    }

    let (status, body) = try await http.postForm(
      discovery.tokenEndpoint,
      [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", config.redirectURI),
        ("client_id", config.clientID),
        ("code_verifier", pending.codeVerifier),
      ])
    guard status == 200, let body else {
      throw SSOJetError(
        .tokenExchangeFailed, "Token endpoint answered \(status)",
        oauthError: body?["error"]?.stringValue, status: status)
    }
    let tokens = try readTokenResponse(body, .tokenExchangeFailed)
    guard let idToken = tokens.idToken else {
      throw SSOJetError(.invalidIDToken, "The token response has no ID token")
    }
    let claims = try await verify(idToken, nonce: pending.nonce, expectedSubject: nil, discovery)

    let session = StoredSession(
      accessToken: tokens.accessToken, expiresAt: tokens.expiresAt,
      refreshToken: tokens.refreshToken, idToken: idToken)
    generation += 1
    refreshing = nil
    do {
      try store.saveSession(session)
    } catch {
      throw SSOJetError(
        .storageUnavailable, "Could not store the session securely", underlyingError: error)
    }
    self.session = session
    let user = SSOJetUser(claims: claims)
    setState(SSOJetState(isLoaded: true, isSignedIn: true, user: user))
    return user
  }

  private struct TokenResponse {
    var accessToken: String
    var expiresAt: Date
    var refreshToken: String?
    var idToken: String?
  }

  private func readTokenResponse(_ body: [String: JSONValue], _ code: SSOJetError.Code) throws
    -> TokenResponse
  {
    guard let access = body["access_token"]?.stringValue, !access.isEmpty else {
      throw SSOJetError(code, "The token response has no access token")
    }
    guard body["token_type"]?.stringValue?.lowercased() == "bearer" else {
      throw SSOJetError(code, "The token response is not a Bearer token")
    }
    var expiresIn = Self.defaultExpiresIn
    switch body["expires_in"] {
    case .number(let n)? where n > 0 && n.isFinite: expiresIn = n
    case .string(let s)? where !s.isEmpty && s.utf8.allSatisfy({ (0x30...0x39).contains($0) }):
      expiresIn = Double(s) ?? Self.defaultExpiresIn
    default: break
    }
    func nonEmpty(_ key: String) -> String? {
      guard let v = body[key]?.stringValue, !v.isEmpty else { return nil }
      return v
    }
    return TokenResponse(
      accessToken: access, expiresAt: now().addingTimeInterval(expiresIn),
      refreshToken: nonEmpty("refresh_token"), idToken: nonEmpty("id_token"))
  }

  private func verify(
    _ token: String, nonce: String?, expectedSubject: String?, _ discovery: Discovery
  ) async throws -> [String: JSONValue] {
    try await verifyIDToken(
      token, jwks: jwks, jwksURI: discovery.jwksURI, crypto: crypto,
      check: IDTokenCheck(
        issuer: config.issuer, clientID: config.clientID, clockTolerance: config.clockTolerance,
        nonce: nonce, expectedSubject: expectedSubject, now: now()))
  }

  // MARK: - Tokens

  /// A valid access token for calling your API, refreshed first if it
  /// expires within `refreshLeeway`. Returns nil when nobody is signed in or
  /// the session has ended (refresh token refused); throws `network_error`
  /// or `refresh_failed` on a transient failure, leaving the user signed in.
  ///
  /// Concurrent calls share one refresh: with rotation, a second refresh
  /// would present a refresh token the first one just used up.
  public func accessToken(forceRefresh: Bool = false) async throws -> String? {
    await initialize()
    guard let session else { return nil }
    let fresh = session.expiresAt.timeIntervalSince(now()) > config.refreshLeeway
    if fresh && !forceRefresh && !session.accessToken.isEmpty { return session.accessToken }
    guard let refreshToken = session.refreshToken, !refreshToken.isEmpty else {
      endSession("The access token expired and there is no refresh token")
      return nil
    }
    if let refreshing { return try await refreshing.value }
    let task = Task { try await self.refresh(session, refreshToken) }
    refreshing = task
    defer { if refreshing == task { refreshing = nil } }
    return try await task.value
  }

  private func refresh(_ session: StoredSession, _ refreshToken: String) async throws -> String? {
    let generation = self.generation
    let discovery = try await self.discovery()
    let (status, body) = try await http.postForm(
      discovery.tokenEndpoint,
      [
        ("grant_type", "refresh_token"),
        ("refresh_token", refreshToken),
        ("client_id", config.clientID),
      ])
    if generation != self.generation { return self.session?.accessToken }

    guard status == 200, let body else {
      let oauthError = body?["error"]?.stringValue
      // RFC 6749 §5.2: invalid_grant means the refresh token is no good
      // (expired, revoked, or already used). The session is over.
      if oauthError == "invalid_grant" {
        endSession("The session has ended; sign in again", oauthError: oauthError)
        return nil
      }
      throw SSOJetError(
        .refreshFailed, "Token refresh answered \(status)", oauthError: oauthError, status: status)
    }

    let tokens = try readTokenResponse(body, .refreshFailed)
    var user = state.user
    var idToken = session.idToken
    if let newIDToken = tokens.idToken {
      let previous = (try? DecodedJWT(session.idToken))?.payload["sub"]?.stringValue
      let claims = try await verify(
        newIDToken, nonce: nil, expectedSubject: previous ?? user?.sub ?? "", discovery)
      idToken = newIDToken
      user = SSOJetUser(claims: claims)
    }
    if generation != self.generation { return self.session?.accessToken }

    let next = StoredSession(
      accessToken: tokens.accessToken, expiresAt: tokens.expiresAt,
      // Rotation: SSOJet issues a new refresh token on every use and the old
      // one stops working. Keep the old one only if none was sent.
      refreshToken: tokens.refreshToken ?? session.refreshToken, idToken: idToken)
    self.session = next
    do {
      try store.saveSession(next)
    } catch {
      throw SSOJetError(
        .storageUnavailable, "Could not store the refreshed session", underlyingError: error)
    }
    if user != state.user || state.error != nil {
      setState(SSOJetState(isLoaded: true, isSignedIn: true, user: user))
    }
    return next.accessToken
  }

  private func endSession(_ message: String, oauthError: String? = nil) {
    generation += 1
    session = nil
    refreshing = nil
    try? store.clear()
    setState(
      SSOJetState(
        isLoaded: true, isSignedIn: false, user: nil,
        error: SSOJetError(.sessionExpired, message, oauthError: oauthError)))
  }

  // MARK: - Sign out

  /// Deletes every stored token, then (best effort) revokes the refresh
  /// token and ends the SSOJet browser session where SSOJet supports it. The
  /// user is signed out locally even if those calls fail.
  public func signOut(_ options: SignOutOptions = SignOutOptions()) async throws {
    await initialize()
    let session = self.session
    generation += 1
    self.session = nil
    refreshing = nil
    var clearError: (any Error)?
    do { try store.clear() } catch { clearError = error }
    setState(.signedOut)
    if let clearError {
      throw SSOJetError(
        .storageUnavailable, "Could not delete the stored session", underlyingError: clearError)
    }
    guard let session, let discovery = try? await self.discovery() else { return }

    if let endpoint = discovery.revocationEndpoint, let refreshToken = session.refreshToken {
      _ = try? await http.postForm(
        endpoint,
        [
          ("token", refreshToken),
          ("token_type_hint", "refresh_token"),
          ("client_id", config.clientID),
        ])
    }
    if options.federated, let endpoint = discovery.endSessionEndpoint,
      let target = StrictURL(config.postLogoutRedirectURI),
      let state = try? PKCE.randomToken(crypto: crypto)
    {
      let url = FormEncoding.appending(
        [
          ("client_id", config.clientID),
          ("id_token_hint", session.idToken),
          ("post_logout_redirect_uri", config.postLogoutRedirectURI),
          ("state", state),
        ], to: endpoint)
      if let url = URL(string: url) {
        _ = try? await authenticator.authenticate(
          url: url, callback: CallbackTarget(target), prefersEphemeralSession: false)
      }
    }
  }
}

extension SSOJetState {
  init(isLoaded: Bool, isSignedIn: Bool, user: SSOJetUser?) {
    self.init(isLoaded: isLoaded, isSignedIn: isSignedIn, user: user, error: nil)
  }
}
