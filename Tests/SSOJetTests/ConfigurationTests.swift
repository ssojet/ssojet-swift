import Foundation
import XCTest

@testable import SSOJet

final class ConfigurationTests: XCTestCase {
  private func make(
    domain: String = "acme.auth.ssojet.com", clientID: String = "cid",
    redirect: String = "com.example.app://callback",
    _ edit: (inout SSOJetConfiguration) -> Void = { _ in }
  ) throws -> ResolvedConfiguration {
    var c = SSOJetConfiguration(
      domain: domain, clientID: clientID, redirectURI: URL(string: redirect)!)
    edit(&c)
    return try ResolvedConfiguration(c)
  }

  private func assertInvalid(
    _ body: @autoclosure () throws -> ResolvedConfiguration, _ contains: String,
    line: UInt = #line
  ) {
    XCTAssertThrowsError(try body(), line: line) { error in
      let e = error as? SSOJetError
      XCTAssertEqual(e?.code, .invalidConfig, line: line)
      XCTAssertTrue(e?.message.contains(contains) == true, "\(String(describing: e))", line: line)
    }
  }

  func testDefaults() throws {
    let c = try make(domain: " HTTPS://Acme.Auth.SSOJet.com/ ")
    XCTAssertEqual(c.domain, "acme.auth.ssojet.com")
    XCTAssertEqual(c.issuer, "https://acme.auth.ssojet.com/")
    XCTAssertEqual(c.discoveryIssuer, c.issuer)
    XCTAssertEqual(c.discoveryURL, "https://acme.auth.ssojet.com/.well-known/openid-configuration")
    XCTAssertEqual(c.scope, "openid profile email offline_access")
    XCTAssertEqual(c.redirectURI, "com.example.app://callback")
    XCTAssertEqual(c.postLogoutRedirectURI, c.redirectURI)
    XCTAssertEqual(c.clockTolerance, 60)
    XCTAssertEqual(c.refreshLeeway, 60)
    XCTAssertEqual(c.requestTimeout, 15)
  }

  func testDomainRules() throws {
    XCTAssertEqual(try make(domain: "localhost:8443").domain, "localhost:8443")
    assertInvalid(try make(domain: "http://acme.com"), "domain")
    assertInvalid(try make(domain: "acme.com/path"), "domain")
    assertInvalid(try make(domain: ""), "domain")
    assertInvalid(try make(domain: "acme.com:"), "domain")
    assertInvalid(try make(domain: "acme.com:123456"), "domain")
    assertInvalid(try make(domain: "user@acme.com"), "domain")
    assertInvalid(try make(clientID: "  "), "clientID")
  }

  func testRedirectRules() throws {
    XCTAssertNoThrow(try make(redirect: "myapp:/cb"))
    XCTAssertNoThrow(try make(redirect: "https://app.example.com/cb"))
    assertInvalid(try make(redirect: "http://app.example.com/cb"), "http")
    assertInvalid(try make(redirect: "javascript://x"), "javascript")
    assertInvalid(try make(redirect: "myapp://cb?x=1"), "query or fragment")
    assertInvalid(try make(redirect: "myapp://cb#x"), "query or fragment")
    assertInvalid(try make(redirect: "myapp:"), "no host or path")
    assertInvalid(try make(redirect: "https:/cb"), "must have a host")
    assertInvalid(try make(redirect: "myapp://u@cb"), "not a valid absolute URI")
    assertInvalid(
      try make { $0.postLogoutRedirectURI = URL(string: "http://x/") }, "postLogoutRedirectURI")
    XCTAssertEqual(
      try make { $0.postLogoutRedirectURI = URL(string: "myapp://out") }.postLogoutRedirectURI,
      "myapp://out")
  }

  func testScopeAndParameters() throws {
    XCTAssertEqual(try make { $0.scope = "  openid   email " }.scope, "openid email")
    assertInvalid(try make { $0.scope = "profile email" }, "openid")
    assertInvalid(try make { $0.authorizationParameters = ["state": "x"] }, "state")
    assertInvalid(try make { $0.authorizationParameters = ["code_challenge": "x"] }, "code_challenge")
    XCTAssertEqual(
      try make { $0.authorizationParameters = ["ui_locales": "de"] }.authorizationParameters,
      ["ui_locales": "de"])
  }

  func testNumbers() {
    assertInvalid(try make { $0.clockTolerance = -1 }, "clockTolerance")
    assertInvalid(try make { $0.clockTolerance = .nan }, "clockTolerance")
    assertInvalid(try make { $0.clockTolerance = 301 }, "at most 300")
    assertInvalid(try make { $0.refreshLeeway = .infinity }, "refreshLeeway")
    assertInvalid(try make { $0.requestTimeout = 0 }, "positive")
  }

  func testIssuerRules() throws {
    let v1 = try make { $0.issuer = "https://acme.auth.ssojet.com/v1" }
    XCTAssertEqual(v1.issuer, "https://acme.auth.ssojet.com/v1/")
    XCTAssertEqual(v1.discoveryURL, "https://acme.auth.ssojet.com/v1/.well-known/openid-configuration")
    let custom = try make { $0.issuer = "https://tokens.example.com" }
    XCTAssertEqual(custom.issuer, "https://tokens.example.com")
    XCTAssertEqual(custom.discoveryIssuer, "https://acme.auth.ssojet.com/")
    assertInvalid(try make { $0.issuer = " " }, "empty")
    assertInvalid(try make { $0.issuer = "http://acme.auth.ssojet.com/" }, "https")
    assertInvalid(try make { $0.issuer = "https://acme.auth.ssojet.com/?x=1" }, "query")
  }

  func testErrorDescription() {
    let e = SSOJetError(.loginFailed, "boom", oauthError: "access_denied", status: 400)
    XCTAssertEqual(e.description, "SSOJetError(login_failed): boom")
    XCTAssertEqual(e.errorDescription, "boom")
    let wrapped = SSOJetError.wrap(TestFailure("x"), .networkError, "net")
    XCTAssertEqual(wrapped.code, .networkError)
    XCTAssertNotNil(wrapped.underlyingError)
    XCTAssertEqual(SSOJetError.wrap(e, .networkError, "net").code, .loginFailed)
    XCTAssertEqual(SSOJetError.Code.allCases.count, 13)
  }
}
