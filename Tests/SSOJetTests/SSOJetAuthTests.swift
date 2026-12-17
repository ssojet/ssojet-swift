import Foundation
import XCTest

@testable import SSOJet

@MainActor
final class SSOJetAuthTests: XCTestCase {
  private func waitFor(_ auth: SSOJetAuth, _ condition: (SSOJetAuth) -> Bool) async {
    for _ in 0..<200 where !condition(auth) {
      try? await Task.sleep(nanoseconds: 10_000_000)
    }
  }

  func testFollowsClientState() async throws {
    let h = try Harness()
    let auth = SSOJetAuth(client: h.client)
    XCTAssertFalse(auth.isLoaded)
    await waitFor(auth) { $0.isLoaded }
    XCTAssertTrue(auth.isLoaded)
    XCTAssertFalse(auth.isSignedIn)

    let result = try await auth.signIn()
    guard case .signedIn(let user) = result else { return XCTFail() }
    await waitFor(auth) { $0.isSignedIn }
    XCTAssertEqual(auth.user, user)
    XCTAssertNil(auth.error)
    let token = try await auth.accessToken()
    XCTAssertNotNil(token)

    try await auth.signOut(SignOutOptions(federated: false))
    await waitFor(auth) { !$0.isSignedIn }
    XCTAssertNil(auth.user)
  }

  func testHandleReportsErrors() async throws {
    let h = try Harness()
    try SessionStore(store: h.store, clientID: TestIdP.clientID).savePending(
      PendingSignIn(
        state: "s", nonce: "n", codeVerifier: "v", redirectURI: TestIdP.redirect,
        createdAt: h.clock.now))
    let auth = SSOJetAuth(client: h.client)
    auth.handle(URL(string: "\(TestIdP.redirect)?code=c&state=forged")!)
    await waitFor(auth) { $0.error != nil }
    XCTAssertEqual(auth.error?.code, .stateMismatch)
  }
}
