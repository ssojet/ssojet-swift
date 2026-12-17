import Foundation
import XCTest

@testable import SSOJet

#if canImport(FoundationNetworking)
  import FoundationNetworking
#endif

final class DiscoveryTests: XCTestCase {
  let url = "https://acme.auth.ssojet.com/.well-known/openid-configuration"
  let issuer = "https://acme.auth.ssojet.com/"

  private func fetch(_ body: JSONValue, status: Int = 200) async throws -> Discovery {
    let http = HTTPClient(transport: MockTransport { _ in response(status, body) }, timeout: 5)
    return try await Discovery.fetch(http, url: url, expectedIssuer: issuer)
  }

  private var good: [String: JSONValue] {
    [
      "issuer": .string(issuer), "authorization_endpoint": "https://acme.auth.ssojet.com/oauth2/authorize",
      "token_endpoint": "https://acme.auth.ssojet.com/oauth2/token",
      "jwks_uri": "https://acme.auth.ssojet.com/.well-known/jwks.json",
    ]
  }

  private func assertFails(_ body: JSONValue, status: Int = 200, _ message: String, line: UInt = #line) async
  {
    do {
      _ = try await fetch(body, status: status)
      XCTFail("accepted", line: line)
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .discoveryFailed, line: line)
      XCTAssertTrue(e.message.contains(message), e.message, line: line)
    } catch {
      XCTFail("\(error)", line: line)
    }
  }

  func testValid() async throws {
    var b = good
    b["revocation_endpoint"] = "https://acme.auth.ssojet.com/oauth2/revoke"
    b["end_session_endpoint"] = "http://acme.auth.ssojet.com/logout"  // ignored: not https
    b["code_challenge_methods_supported"] = ["plain", "S256"]
    let d = try await fetch(.object(b))
    XCTAssertEqual(d.tokenEndpoint, "https://acme.auth.ssojet.com/oauth2/token")
    XCTAssertEqual(d.revocationEndpoint, "https://acme.auth.ssojet.com/oauth2/revoke")
    XCTAssertNil(d.endSessionEndpoint)
  }

  func testFailures() async {
    await assertFails(.object(good), status: 404, "answered 404")
    await assertFails("x", "answered 200")
    for field in ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"] {
      var b = good
      b[field] = nil
      await assertFails(.object(b), "lacks \(field)")
    }
    var b = good
    b["issuer"] = "https://evil.example.com/"
    await assertFails(.object(b), "expected")
    b = good
    b["token_endpoint"] = "http://acme.auth.ssojet.com/oauth2/token"
    await assertFails(.object(b), "token_endpoint must be an https URL")
    b = good
    b["code_challenge_methods_supported"] = ["plain"]
    await assertFails(.object(b), "S256")
  }
}

final class HTTPClientTests: XCTestCase {
  func testRefusesNonHTTPS() async {
    let transport = MockTransport { _ in response(200, [:]) }
    let http = HTTPClient(transport: transport, timeout: 5)
    for url in ["http://x.com/a", "https:///a", "ftp://x", "not a url"] {
      do {
        _ = try await http.getJSON(url)
        XCTFail(url)
      } catch let e as SSOJetError {
        XCTAssertEqual(e.code, .invalidConfig)
      } catch { XCTFail("\(error)") }
    }
    XCTAssertTrue(transport.requests.isEmpty)
  }

  func testRequestShapeAndErrors() async throws {
    let transport = MockTransport { _ in HTTPResponse(status: 200, body: Data("{\"a\":1}".utf8)) }
    let http = HTTPClient(transport: transport, timeout: 7)
    let (status, body) = try await http.postForm("https://x.com/t", [("a b", "c&d")])
    XCTAssertEqual(status, 200)
    XCTAssertEqual(body?["a"], 1)
    let r = try XCTUnwrap(transport.requests.first)
    XCTAssertEqual(r.method, "POST")
    XCTAssertEqual(r.timeout, 7)
    XCTAssertEqual(r.headers["Content-Type"], "application/x-www-form-urlencoded")
    XCTAssertEqual(r.headers["Cache-Control"], "no-store")
    XCTAssertEqual(String(decoding: r.body ?? Data(), as: UTF8.self), "a%20b=c%26d")

    transport.setHandler { _ in throw URLError(.notConnectedToInternet) }
    do {
      _ = try await http.getJSON("https://x.com/a")
      XCTFail()
    } catch let e as SSOJetError {
      XCTAssertEqual(e.code, .networkError)
      XCTAssertEqual(e.message, "Request to x.com failed")
    }

    transport.setHandler { _ in HTTPResponse(status: 500, body: Data("<html>".utf8)) }
    let (s2, b2) = try await http.getJSON("https://x.com/a")
    XCTAssertEqual(s2, 500)
    XCTAssertNil(b2)

    let big = Data(repeating: 0x20, count: HTTPClient.maxBodyBytes + 1)
    transport.setHandler { _ in HTTPResponse(status: 200, body: big) }
    let oversized = try await http.getJSON("https://x.com/a")
    XCTAssertNil(oversized.body)
  }
}
