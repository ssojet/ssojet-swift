import Foundation
import XCTest

@testable import SSOJet

final class ClientSessionTests: XCTestCase {
  private func storedSession(_ h: Harness) throws -> StoredSession {
    let d = JSONDecoder()
    d.dateDecodingStrategy = .secondsSince1970
    return try d.decode(StoredSession.self, from: XCTUnwrap(h.store.raw("ssojet.client_123.session")))
  }

  // MARK: Restore

  func testRestoresStoredSession() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    // A new client on the same Keychain: a cold start.
    let again = try SSOJetClient(
      configuration: h.client.configuration,
      dependencies: Dependencies(
        transport: h.transport, store: h.store, authenticator: h.browser, crypto: SwiftCryptoShim(),
        now: { [clock = h.clock] in clock.now }))
    let before = await again.state
    XCTAssertFalse(before.isLoaded)
    await again.initialize()
    await again.initialize()
    let state = await again.state
    XCTAssertTrue(state.isLoaded)
    XCTAssertTrue(state.isSignedIn)
    XCTAssertEqual(state.user?.sub, "user_1")
  }

  func testStoredTokenForAnotherClientIsDiscarded() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    let other = try SSOJetClient(
      configuration: SSOJetConfiguration(
        domain: "other.auth.ssojet.com", clientID: TestIdP.clientID,
        redirectURI: URL(string: TestIdP.redirect)!),
      dependencies: Dependencies(
        transport: h.transport, store: h.store, authenticator: h.browser, crypto: SwiftCryptoShim()))
    await other.initialize()
    let state = await other.state
    XCTAssertFalse(state.isSignedIn)
    XCTAssertTrue(h.store.keys.isEmpty, "foreign session deleted")
  }

  func testGarbageInKeychainIsDeleted() async throws {
    let h = try Harness()
    h.store.setRaw("ssojet.client_123.session", Data("not json".utf8))
    h.store.setRaw("ssojet.client_123.pending", Data("{}".utf8))
    await h.client.initialize()
    let state = await h.client.state
    XCTAssertEqual(state.isLoaded, true)
    XCTAssertFalse(state.isSignedIn)
    XCTAssertTrue(h.store.keys.isEmpty)
  }

  func testLockedKeychainKeepsSessionAndRetries() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    let again = try SSOJetClient(
      configuration: h.client.configuration,
      dependencies: Dependencies(
        transport: h.transport, store: h.store, authenticator: h.browser, crypto: SwiftCryptoShim(),
        now: { [clock = h.clock] in clock.now }))
    h.store.failReads = true
    await again.initialize()
    var state = await again.state
    XCTAssertTrue(state.isLoaded)
    XCTAssertFalse(state.isSignedIn)
    XCTAssertEqual(state.error?.code, .storageUnavailable)
    XCTAssertNotNil(h.store.raw("ssojet.client_123.session"), "nothing deleted")
    // Device unlocked: the next call reads it.
    h.store.failReads = false
    let token = try await again.accessToken()
    XCTAssertNotNil(token)
    state = await again.state
    XCTAssertTrue(state.isSignedIn)
    XCTAssertNil(state.error)
  }

  // MARK: Access tokens and refresh

  func testSignedOutHasNoToken() async throws {
    let h = try Harness()
    let token = try await h.client.accessToken()
    XCTAssertNil(token)
  }

  func testRefreshWhenExpiringAndRotation() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    let first = try await h.client.accessToken()
    let rt1 = try storedSession(h).refreshToken
    h.clock.advance(3600 - 59)  // inside the 60 s leeway
    let second = try await h.client.accessToken()
    XCTAssertNotEqual(first, second)
    let refresh = try XCTUnwrap(h.transport.requests(to: "/oauth2/token").last)
    let form = formBody(refresh)
    XCTAssertEqual(form["grant_type"], "refresh_token")
    XCTAssertEqual(form["refresh_token"], rt1)
    XCTAssertEqual(form["client_id"], TestIdP.clientID)
    XCTAssertNil(form["client_secret"])
    let rt2 = try storedSession(h).refreshToken
    XCTAssertNotEqual(rt1, rt2, "rotated refresh token stored")
    let user = await h.client.state.user
    XCTAssertEqual(user?.sub, "user_1")
  }

  func testForceRefreshAndRefreshWithoutNewIDTokenOrRefreshToken() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    let before = try storedSession(h)
    h.idp.includeIDTokenOnRefresh = false
    h.idp.rotateRefreshTokens = false
    h.idp.tokenOverride = { form in
      guard form["grant_type"] == "refresh_token" else { return nil }
      return response(200, ["access_token": "at_new", "token_type": "Bearer", "expires_in": 60])
    }
    let token = try await h.client.accessToken(forceRefresh: true)
    XCTAssertEqual(token, "at_new")
    let after = try storedSession(h)
    XCTAssertEqual(after.refreshToken, before.refreshToken, "old refresh token kept when none sent")
    XCTAssertEqual(after.idToken, before.idToken)
  }

  func testConcurrentCallsShareOneRefresh() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    h.clock.advance(4000)
    h.idp.tokenDelayNanos = 100_000_000
    let tokens = try await withThrowingTaskGroup(of: String?.self) { group in
      for _ in 0..<10 { group.addTask { try await h.client.accessToken() } }
      var out: [String?] = []
      for try await t in group { out.append(t) }
      return out
    }
    XCTAssertEqual(Set(tokens).count, 1)
    XCTAssertNotNil(tokens[0])
    let refreshes = h.transport.requests(to: "/oauth2/token").filter {
      formBody($0)["grant_type"] == "refresh_token"
    }
    XCTAssertEqual(refreshes.count, 1)
  }

  func testInvalidGrantEndsSession() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    h.idp.tokenOverride = { _ in response(400, ["error": "invalid_grant"]) }
    let token = try await h.client.accessToken(forceRefresh: true)
    XCTAssertNil(token)
    let state = await h.client.state
    XCTAssertFalse(state.isSignedIn)
    XCTAssertEqual(state.error?.code, .sessionExpired)
    XCTAssertEqual(state.error?.oauthError, "invalid_grant")
    XCTAssertTrue(h.store.keys.isEmpty)
  }

  func testTransientRefreshFailureKeepsUserSignedIn() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    h.idp.tokenOverride = { _ in response(503, ["error": "temporarily_unavailable"]) }
    do {
      _ = try await h.client.accessToken(forceRefresh: true)
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .refreshFailed)
      XCTAssertEqual(e.status, 503)
      XCTAssertEqual(e.oauthError, "temporarily_unavailable")
    }
    h.transport.setHandler { _ in throw URLError(.notConnectedToInternet) }
    do {
      _ = try await h.client.accessToken(forceRefresh: true)
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .networkError)
    }
    let state = await h.client.state
    XCTAssertTrue(state.isSignedIn)
    XCTAssertNotNil(h.store.raw("ssojet.client_123.session"))
  }

  func testRefreshedIDTokenForAnotherUserRejected() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    h.idp.subject = "user_2"
    do {
      _ = try await h.client.accessToken(forceRefresh: true)
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .invalidIDToken)
      XCTAssertTrue(e.message.contains("different user"))
    }
    let user = await h.client.state.user
    XCTAssertEqual(user?.sub, "user_1")
  }

  func testRefreshUpdatesUserClaims() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    h.idp.claimsOverride = ["name": "Jane Smith"]
    _ = try await h.client.accessToken(forceRefresh: true)
    let user = await h.client.state.user
    XCTAssertEqual(user?.name, "Jane Smith")
  }

  func testExpiredWithoutRefreshTokenEndsSession() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    // Rewrite the stored session without a refresh token and reload.
    var s = try storedSession(h)
    s.refreshToken = nil
    let e = JSONEncoder()
    e.dateEncodingStrategy = .secondsSince1970
    h.store.setRaw("ssojet.client_123.session", try e.encode(s))
    let again = try SSOJetClient(
      configuration: h.client.configuration,
      dependencies: Dependencies(
        transport: h.transport, store: h.store, authenticator: h.browser, crypto: SwiftCryptoShim(),
        now: { [clock = h.clock] in clock.now }))
    h.clock.advance(4000)
    let token = try await again.accessToken()
    XCTAssertNil(token)
    let state = await again.state
    XCTAssertEqual(state.error?.code, .sessionExpired)
  }

  func testRefreshStorageFailure() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    h.store.failWrites = true
    do {
      _ = try await h.client.accessToken(forceRefresh: true)
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .storageUnavailable)
    }
  }

  func testRefreshMalformedResponse() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    h.idp.tokenOverride = { _ in response(200, ["token_type": "Bearer"]) }
    do {
      _ = try await h.client.accessToken(forceRefresh: true)
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .refreshFailed)
    }
  }

  func testSignOutDuringRefreshDropsResult() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    h.idp.tokenDelayNanos = 200_000_000
    async let refreshed = h.client.accessToken(forceRefresh: true)
    try await Task.sleep(nanoseconds: 50_000_000)
    try await h.client.signOut(SignOutOptions(federated: false))
    let token = try await refreshed
    XCTAssertNil(token)
    XCTAssertNil(h.store.raw("ssojet.client_123.session"), "late refresh not written back")
    let signedIn = await h.client.state.isSignedIn
    XCTAssertFalse(signedIn)
  }

  // MARK: Sign out

  func testSignOutRevokesAndEndsSession() async throws {
    let h = try Harness()
    h.idp.discoveryOverride = ["end_session_endpoint": "https://acme.auth.ssojet.com/oauth2/logout"]
    _ = try await h.signIn()
    let rt = try storedSession(h).refreshToken
    let idToken = try storedSession(h).idToken
    try await h.client.signOut()
    XCTAssertTrue(h.store.keys.isEmpty)
    let state = await h.client.state
    XCTAssertFalse(state.isSignedIn)
    XCTAssertNil(state.user)
    XCTAssertEqual(h.idp.locked { h.idp.revoked }, [rt!])
    let logout = try XCTUnwrap(h.browser.invocations.last)
    XCTAssertEqual(logout.url.path, "/oauth2/logout")
    let q = queryItems(logout.url)
    XCTAssertEqual(q["id_token_hint"], idToken)
    XCTAssertEqual(q["post_logout_redirect_uri"], TestIdP.redirect)
    XCTAssertEqual(q["client_id"], TestIdP.clientID)
    XCTAssertNotNil(q["state"])
    let token = try await h.client.accessToken()
    XCTAssertNil(token)
  }

  func testSignOutLocalOnlyAndBestEffort() async throws {
    let h = try Harness()
    h.idp.discoveryOverride = ["end_session_endpoint": "https://acme.auth.ssojet.com/oauth2/logout"]
    _ = try await h.signIn()
    h.transport.setHandler { _ in throw URLError(.notConnectedToInternet) }
    try await h.client.signOut(SignOutOptions(federated: false))
    XCTAssertEqual(h.browser.invocations.count, 1, "no logout browser")
    XCTAssertTrue(h.store.keys.isEmpty)
    // Signing out again while signed out is fine.
    try await h.client.signOut()
  }

  func testSignOutWhenKeychainDeleteFails() async throws {
    let h = try Harness()
    _ = try await h.signIn()
    h.store.failDeletes = true
    do {
      try await h.client.signOut()
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .storageUnavailable)
    }
    let signedIn = await h.client.state.isSignedIn
    XCTAssertFalse(signedIn, "signed out in memory regardless")
  }

  // MARK: Interrupted sign-in

  func testInterruptedSignInFinishesThroughHandleRedirectURL() async throws {
    let h = try Harness()
    let callback = LockedBox<URL?>(nil)
    // The system ends the browser session after SSOJet redirected (the
    // process died); the app later receives the URL through onOpenURL.
    // The pending sign-in is restored as the dead process left it.
    let pendingBackup = LockedBox<Data?>(nil)
    h.browser.setHandler { [idp = h.idp, store = h.store] url, _, _ in
      if case .callback(let u) = idp.authorize(url) { callback.set(u) }
      pendingBackup.set(store.raw("ssojet.client_123.pending"))
      throw TestFailure("session lost")
    }
    _ = try? await h.client.signIn()
    h.store.setRaw("ssojet.client_123.pending", pendingBackup.value)

    // A fresh process.
    let relaunched = try SSOJetClient(
      configuration: h.client.configuration,
      dependencies: Dependencies(
        transport: h.transport, store: h.store, authenticator: h.browser, crypto: SwiftCryptoShim(),
        now: { [clock = h.clock] in clock.now }))
    // Unrelated deep links are ignored and do not consume the pending sign-in.
    let ignored = try await relaunched.handleRedirectURL(URL(string: "com.example.app://other?x=1")!)
    XCTAssertNil(ignored)
    XCTAssertNotNil(h.store.raw("ssojet.client_123.pending"))

    let user = try await relaunched.handleRedirectURL(XCTUnwrap(callback.value))
    XCTAssertEqual(user?.sub, "user_1")
    let signedIn = await relaunched.state.isSignedIn
    XCTAssertTrue(signedIn)
    // Single use: replaying the same URL does nothing.
    let replay = try await relaunched.handleRedirectURL(XCTUnwrap(callback.value))
    XCTAssertNil(replay)
  }

  func testHandleRedirectURLWithForgedStateOrStalePending() async throws {
    let h = try Harness()
    let pending = PendingSignIn(
      state: "s", nonce: "n", codeVerifier: "v", redirectURI: TestIdP.redirect,
      createdAt: h.clock.now)
    try SessionStore(store: h.store, clientID: TestIdP.clientID).savePending(pending)
    do {
      _ = try await h.client.handleRedirectURL(URL(string: "\(TestIdP.redirect)?code=c&state=x")!)
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .stateMismatch)
    }
    let error = await h.client.state.error
    XCTAssertEqual(error?.code, .stateMismatch)

    // Older than ten minutes: ignored and deleted.
    try SessionStore(store: h.store, clientID: TestIdP.clientID).savePending(pending)
    h.clock.advance(601)
    let result = try await h.client.handleRedirectURL(URL(string: "\(TestIdP.redirect)?code=c&state=s")!)
    XCTAssertNil(result)
    XCTAssertTrue(h.store.keys.isEmpty)

    // From the future (clock changed): ignored.
    try SessionStore(store: h.store, clientID: TestIdP.clientID).savePending(
      PendingSignIn(
        state: "s", nonce: "n", codeVerifier: "v", redirectURI: TestIdP.redirect,
        createdAt: h.clock.now.addingTimeInterval(60)))
    let future = try await h.client.handleRedirectURL(URL(string: "\(TestIdP.redirect)?code=c&state=s")!)
    XCTAssertNil(future)

    // Started with another redirect URI (app configuration changed).
    try SessionStore(store: h.store, clientID: TestIdP.clientID).savePending(
      PendingSignIn(
        state: "s", nonce: "n", codeVerifier: "v", redirectURI: "old://cb",
        createdAt: h.clock.now))
    do {
      _ = try await h.client.handleRedirectURL(URL(string: "\(TestIdP.redirect)?code=c&state=s")!)
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .redirectMismatch)
    }

    h.store.failReads = true
    do {
      _ = try await h.client.handleRedirectURL(URL(string: "\(TestIdP.redirect)?code=c&state=s")!)
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .storageUnavailable)
    }
  }

  func testHandleRedirectIgnoredWhileSignInIsOpen() async throws {
    let h = try Harness()
    h.browser.setHandler { [idp = h.idp, client = h.client] url, _, _ in
      let result = idp.authorize(url)
      if case .callback(let u) = result {
        let consumed = try await client.handleRedirectURL(u)
        XCTAssertNil(consumed)
      }
      return result
    }
    _ = try await h.signIn()
  }

  // MARK: State stream

  func testStateUpdates() async throws {
    let h = try Harness()
    let stream = await h.client.stateUpdates()
    let collector = Task { () -> [Bool] in
      var seen: [Bool] = []
      for await s in stream {
        seen.append(s.isSignedIn)
        if seen.count == 4 { break }
      }
      return seen
    }
    await h.client.initialize()
    _ = try await h.signIn()
    try await h.client.signOut(SignOutOptions(federated: false))
    let seen = await collector.value
    XCTAssertEqual(seen, [false, false, true, false])
  }
}

final class LockedBox<T>: @unchecked Sendable {
  private let lock = NSLock()
  private var stored: T
  init(_ value: T) { stored = value }
  var value: T {
    lock.lock()
    defer { lock.unlock() }
    return stored
  }
  func set(_ value: T) {
    lock.lock()
    stored = value
    lock.unlock()
  }
}
