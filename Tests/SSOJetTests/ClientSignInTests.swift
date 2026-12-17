import Foundation
import XCTest

@testable import SSOJet

final class ClientSignInTests: XCTestCase {
  func testSignInHappyPath() async throws {
    let h = try Harness { $0.authorizationParameters = ["ui_locales": "de"] }
    let user = try await h.signIn()
    XCTAssertEqual(user.sub, "user_1")
    XCTAssertEqual(user.id, "user_1")
    XCTAssertEqual(user.email, "jane@example.com")
    XCTAssertEqual(user.name, "Jane Doe")
    XCTAssertNil(user.claims["nonce"])
    XCTAssertNil(user.claims["sid"])
    XCTAssertEqual(user.claims["iss"], .string(TestIdP.issuer))

    // The authorization request.
    let call = try XCTUnwrap(h.browser.invocations.first)
    XCTAssertFalse(call.ephemeral)
    XCTAssertEqual(call.callback, CallbackTarget(StrictURL(TestIdP.redirect)!))
    XCTAssertEqual(call.url.host, "acme.auth.ssojet.com")
    XCTAssertEqual(call.url.path, "/oauth2/authorize")
    let q = queryItems(call.url)
    XCTAssertEqual(q["response_type"], "code")
    XCTAssertEqual(q["client_id"], TestIdP.clientID)
    XCTAssertEqual(q["redirect_uri"], TestIdP.redirect)
    XCTAssertEqual(q["scope"], "openid profile email offline_access")
    XCTAssertEqual(q["code_challenge_method"], "S256")
    XCTAssertEqual(q["code_challenge"]?.count, 43)
    XCTAssertEqual(q["state"]?.count, 43)
    XCTAssertEqual(q["nonce"]?.count, 43)
    XCTAssertNotEqual(q["state"], q["nonce"])
    XCTAssertEqual(q["ui_locales"], "de")
    XCTAssertNil(q["client_secret"])

    // The token request: PKCE verifier, no secret.
    let tokenRequest = try XCTUnwrap(h.transport.requests(to: "/oauth2/token").first)
    let form = formBody(tokenRequest)
    XCTAssertEqual(form["grant_type"], "authorization_code")
    XCTAssertEqual(form["code_verifier"]?.count, 43)
    XCTAssertNil(form["client_secret"])

    // State and storage.
    let state = await h.client.state
    XCTAssertTrue(state.isLoaded)
    XCTAssertTrue(state.isSignedIn)
    XCTAssertEqual(state.user, user)
    XCTAssertEqual(h.store.keys, ["ssojet.client_123.session"])
    let token = try await h.client.accessToken()
    XCTAssertNotNil(token)
    XCTAssertTrue(token!.hasPrefix("at_"))
  }

  func testOptionsAreSent() async throws {
    let h = try Harness()
    _ = try await h.client.signIn(
      SignInOptions(
        connectionID: "conn_1", loginHint: "a@b.com", prompt: "login",
        parameters: ["organization": "org_1"], prefersEphemeralSession: true))
    let call = try XCTUnwrap(h.browser.invocations.first)
    XCTAssertTrue(call.ephemeral)
    let q = queryItems(call.url)
    XCTAssertEqual(q["connection_id"], "conn_1")
    XCTAssertEqual(q["login_hint"], "a@b.com")
    XCTAssertEqual(q["prompt"], "login")
    XCTAssertEqual(q["organization"], "org_1")
  }

  func testReservedParametersRefused() async throws {
    let h = try Harness()
    for key in ["state", "nonce", "code_challenge", "redirect_uri", "client_secret"] {
      do {
        _ = try await h.client.signIn(SignInOptions(parameters: [key: "x"]))
        XCTFail(key)
      } catch let e as SSOJetError {
        XCTAssertEqual(e.code, .invalidConfig)
      }
    }
    XCTAssertTrue(h.browser.invocations.isEmpty)
  }

  func testCancelled() async throws {
    let h = try Harness()
    h.browser.setHandler { _, _, _ in .cancelled }
    let result = try await h.client.signIn()
    XCTAssertEqual(result, .cancelled)
    XCTAssertTrue(h.store.keys.isEmpty, "pending sign-in removed")
    let signedIn = await h.client.state.isSignedIn
    XCTAssertFalse(signedIn)
  }

  func testBrowserFailure() async throws {
    let h = try Harness()
    h.browser.setHandler { _, _, _ in throw TestFailure("no window") }
    await assertSignInFails(h, .loginFailed, "Could not open the browser")
    XCTAssertTrue(h.store.keys.isEmpty)
    h.browser.setHandler { _, _, _ in throw SSOJetError(.invalidConfig, "https needs 17.4") }
    await assertSignInFails(h, .invalidConfig, "17.4")
  }

  private func assertSignInFails(
    _ h: Harness, _ code: SSOJetError.Code, _ message: String, line: UInt = #line
  ) async {
    do {
      _ = try await h.client.signIn()
      XCTFail("signed in", line: line)
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, code, "\(e)", line: line)
      XCTAssertTrue(e.message.contains(message), e.message, line: line)
    } catch {
      XCTFail("\(error)", line: line)
    }
    let signedIn = await h.client.state.isSignedIn
    XCTAssertFalse(signedIn, line: line)
    XCTAssertNil(h.store.raw("ssojet.client_123.pending"), "pending is single-use", line: line)
  }

  private func respond(_ h: Harness, _ make: @escaping @Sendable (_ q: [String: String]) -> String) {
    h.browser.setHandler { url, _, _ in .callback(URL(string: make(queryItems(url)))!) }
  }

  func testStateMismatch() async throws {
    let h = try Harness()
    respond(h) { _ in "\(TestIdP.redirect)?code=c&state=forged" }
    await assertSignInFails(h, .stateMismatch, "does not belong")
    respond(h) { _ in "\(TestIdP.redirect)?code=c" }
    await assertSignInFails(h, .stateMismatch, "does not belong")
    XCTAssertTrue(h.transport.requests(to: "/oauth2/token").isEmpty, "nothing exchanged")
  }

  func testRepeatedParameterRefused() async throws {
    let h = try Harness()
    respond(h) { q in "\(TestIdP.redirect)?code=c&state=\(q["state"]!)&state=\(q["state"]!)" }
    await assertSignInFails(h, .loginFailed, "malformed")
  }

  func testRedirectMismatch() async throws {
    let h = try Harness()
    for wrong in ["com.example.app://evil", "com.evil.app://callback", "https://evil.com/callback"] {
      respond(h) { q in "\(wrong)?code=c&state=\(q["state"]!)" }
      await assertSignInFails(h, .redirectMismatch, "unexpected URL")
    }
  }

  func testOAuthErrorAndIssuer() async throws {
    let h = try Harness()
    respond(h) { q in
      "\(TestIdP.redirect)?error=access_denied&error_description=Nope+then&state=\(q["state"]!)"
    }
    do {
      _ = try await h.client.signIn()
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .loginFailed)
      XCTAssertEqual(e.oauthError, "access_denied")
      XCTAssertEqual(e.message, "Nope then")
    }
    respond(h) { q in "\(TestIdP.redirect)?error=server_error&state=\(q["state"]!)" }
    await assertSignInFails(h, .loginFailed, "SSOJet returned server_error")
    respond(h) { q in "\(TestIdP.redirect)?code=c&state=\(q["state"]!)&iss=https%3A%2F%2Fevil.com%2F" }
    await assertSignInFails(h, .loginFailed, "another issuer")
    respond(h) { q in "\(TestIdP.redirect)?state=\(q["state"]!)" }
    await assertSignInFails(h, .loginFailed, "no code")
  }

  func testMatchingIssParameterAccepted() async throws {
    let h = try Harness()
    h.browser.setHandler { [idp = h.idp] url, _, _ in
      idp.authorize(url, extra: "&iss=\(FormEncoding.escape(TestIdP.issuer))")
    }
    _ = try await h.signIn()
  }

  func testTokenExchangeFailures() async throws {
    let h = try Harness()
    h.idp.tokenOverride = { _ in response(400, ["error": "invalid_grant"]) }
    do {
      _ = try await h.client.signIn()
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .tokenExchangeFailed)
      XCTAssertEqual(e.status, 400)
      XCTAssertEqual(e.oauthError, "invalid_grant")
    }
    h.idp.tokenOverride = { _ in response(200, ["token_type": "Bearer"]) }
    await assertSignInFails(h, .tokenExchangeFailed, "no access token")
    h.idp.tokenOverride = { _ in response(200, ["access_token": "a", "token_type": "mac"]) }
    await assertSignInFails(h, .tokenExchangeFailed, "not a Bearer")
    h.idp.tokenOverride = { _ in response(200, ["access_token": "a", "token_type": "bearer"]) }
    await assertSignInFails(h, .invalidIDToken, "no ID token")
    h.idp.tokenOverride = nil
    h.idp.claimsOverride = ["nonce": "replayed"]
    await assertSignInFails(h, .invalidIDToken, "nonce")
    h.idp.claimsOverride = [:]
    h.transport.setHandler { [idp = h.idp] r in
      if r.url.path == "/oauth2/token" { throw URLError(.timedOut) }
      return try await idp.handle(r)
    }
    await assertSignInFails(h, .networkError, "failed")
  }

  func testDiscoveryFailureIsRetried() async throws {
    let h = try Harness()
    h.idp.discoveryStatus = 503
    await assertSignInFails(h, .discoveryFailed, "503")
    h.idp.discoveryStatus = 200
    _ = try await h.signIn()
    _ = try await h.client.signOut(SignOutOptions(federated: false))
    _ = try await h.signIn()
    let discoveries = h.transport.requests(to: "/.well-known/openid-configuration").count
    XCTAssertEqual(discoveries, 2, "failure not cached, success cached")
  }

  func testLoginInProgress() async throws {
    let h = try Harness()
    h.browser.setHandler { [idp = h.idp] url, _, _ in
      try await Task.sleep(nanoseconds: 200_000_000)
      return idp.authorize(url)
    }
    async let first = h.client.signIn()
    try await Task.sleep(nanoseconds: 50_000_000)
    do {
      _ = try await h.client.signIn()
      XCTFail("second sign-in started")
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .loginInProgress)
    }
    if case .signedIn = try await first {} else { XCTFail() }
  }

  func testStorageFailures() async throws {
    let h = try Harness()
    h.store.failWrites = true
    await assertSignInFails(h, .storageUnavailable, "Could not store the sign-in")
    XCTAssertTrue(h.browser.invocations.isEmpty, "never opens the browser without storage")

    // Pending stored, but the session cannot be.
    let h2 = try Harness()
    h2.browser.setHandler { [idp = h2.idp, store = h2.store] url, _, _ in
      store.failWrites = true
      return idp.authorize(url)
    }
    await assertSignInFails(h2, .storageUnavailable, "Could not store the session")
  }

  func testRandomnessFailure() async throws {
    let h = try Harness(crypto: FixedRandomCrypto(fail: true))
    await assertSignInFails(h, .loginFailed, "random")
  }

  func testExpiresInVariants() async throws {
    for (value, expected) in [
      (JSONValue.string("120"), 120.0), (.number(-5), 300), (.string("12a"), 300), (.null, 300),
    ] {
      let h = try Harness { $0.refreshLeeway = 0 }
      h.idp.expiresIn = value
      _ = try await h.signIn()
      let first = try await h.client.accessToken()
      h.clock.advance(expected - 1)
      let second = try await h.client.accessToken()
      XCTAssertEqual(first, second, "\(value)")
      h.clock.advance(2)
      let third = try await h.client.accessToken()
      XCTAssertNotEqual(first, third, "\(value)")
    }
  }

  func testHTTPSRedirectTarget() async throws {
    let h = try Harness { $0.redirectURI = URL(string: "https://app.example.com/auth/cb")! }
    _ = try await h.signIn()
    let call = try XCTUnwrap(h.browser.invocations.first)
    XCTAssertTrue(call.callback.isHTTPS)
    XCTAssertEqual(call.callback.host, "app.example.com")
    XCTAssertEqual(call.callback.path, "/auth/cb")
  }

  func testInvalidConfigurationThrows() {
    XCTAssertThrowsError(
      try SSOJetClient(
        configuration: SSOJetConfiguration(
          domain: "http://x", clientID: "c", redirectURI: URL(string: "a://b")!),
        dependencies: Dependencies(
          transport: MockTransport { _ in response(200, [:]) }, store: MemoryTokenStore(),
          authenticator: FakeAuthenticator { _, _, _ in .cancelled }, crypto: SwiftCryptoShim())))
  }
}
