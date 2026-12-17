import Foundation
import XCTest

@testable import SSOJet

final class Base64URLTests: XCTestCase {
  func testRoundTrip() {
    for n in 0..<40 {
      let bytes = (0..<n).map { UInt8(($0 * 37 + 11) & 0xFF) }
      let s = Base64URL.encode(bytes)
      XCTAssertFalse(s.contains("=") || s.contains("+") || s.contains("/"))
      XCTAssertEqual(Base64URL.decode(s), bytes)
    }
  }

  func testRejectsNonAlphabet() {
    XCTAssertNil(Base64URL.decode("ab+c"))
    XCTAssertNil(Base64URL.decode("ab/c"))
    XCTAssertNil(Base64URL.decode("abc="))
    XCTAssertNil(Base64URL.decode("ab c"))
    XCTAssertNil(Base64URL.decode("a"))
    XCTAssertEqual(Base64URL.decode(""), [])
    XCTAssertEqual(Base64URL.decode("-_8"), [0xFB, 0xFF])
  }
}

final class JSONValueTests: XCTestCase {
  func testParsesTypes() throws {
    let o = try XCTUnwrap(
      JSONValue.parseObject(
        Data(#"{"s":"x","n":1.5,"i":3,"t":true,"f":false,"z":null,"a":[1,"b"],"o":{"k":"v"}}"#.utf8)))
    XCTAssertEqual(o["s"], "x")
    XCTAssertEqual(o["n"]?.numberValue, 1.5)
    XCTAssertEqual(o["i"], 3)
    XCTAssertEqual(o["t"]?.boolValue, true)
    XCTAssertEqual(o["f"], false)
    XCTAssertEqual(o["z"], .null)
    XCTAssertEqual(o["a"]?.arrayValue, [1, "b"])
    XCTAssertEqual(o["o"]?.objectValue, ["k": "v"])
    XCTAssertNil(o["s"]?.numberValue)
    XCTAssertNil(o["n"]?.stringValue)
    XCTAssertNil(o["s"]?.boolValue)
    XCTAssertNil(o["s"]?.arrayValue)
    XCTAssertNil(o["s"]?.objectValue)
    // Booleans are not numbers and numbers are not booleans.
    XCTAssertNil(o["t"]?.numberValue)
    XCTAssertNil(o["i"]?.boolValue)
  }

  func testRoundTripEncode() throws {
    let v: JSONValue = ["a": [1, 2.5, "x", true, .null], "b": ["c": false]]
    let data = try JSONEncoder().encode(v)
    XCTAssertEqual(try JSONDecoder().decode(JSONValue.self, from: data), v)
  }

  func testNonObjects() {
    XCTAssertNil(JSONValue.parseObject(Data()))
    XCTAssertNil(JSONValue.parseObject(Data("[1]".utf8)))
    XCTAssertNil(JSONValue.parseObject(Data("\"x\"".utf8)))
    XCTAssertNil(JSONValue.parseObject(Data("{nope".utf8)))
  }
}

final class FormEncodingTests: XCTestCase {
  func testEscape() {
    XCTAssertEqual(FormEncoding.escape("aZ09-._~"), "aZ09-._~")
    XCTAssertEqual(FormEncoding.escape("a b&c=d+e/f?g#h"), "a%20b%26c%3Dd%2Be%2Ff%3Fg%23h")
    XCTAssertEqual(FormEncoding.escape("é"), "%C3%A9")
    XCTAssertEqual(FormEncoding.escape("\n"), "%0A")
  }

  func testDecode() throws {
    XCTAssertEqual(try FormEncoding.decode(""), [:])
    XCTAssertEqual(
      try FormEncoding.decode("a=1&b=x+y&c=%C3%A9&d&&e="),
      ["a": "1", "b": "x y", "c": "é", "d": "", "e": ""])
    XCTAssertEqual(try FormEncoding.decode("k=a%3Db"), ["k": "a=b"])
  }

  func testDecodeRejectsDuplicatesAndBadEscapes() {
    XCTAssertThrowsError(try FormEncoding.decode("state=a&state=b"))
    XCTAssertThrowsError(try FormEncoding.decode("a=%2"))
    XCTAssertThrowsError(try FormEncoding.decode("a=%zz"))
    XCTAssertThrowsError(try FormEncoding.decode("a=%FF"))  // invalid UTF-8
    XCTAssertThrowsError(try FormEncoding.decode("a=%00"))  // NUL
  }

  func testAppending() {
    XCTAssertEqual(
      FormEncoding.appending([("a", "1"), ("b", "2 3")], to: "https://x/p"),
      "https://x/p?a=1&b=2%203")
    XCTAssertEqual(FormEncoding.appending([("a", "1")], to: "https://x/p?z=0"), "https://x/p?z=0&a=1")
    XCTAssertEqual(FormEncoding.appending([("a", "1")], to: "https://x/p?"), "https://x/p?a=1")
    XCTAssertEqual(FormEncoding.appending([("a", "1")], to: "https://x/p?z&"), "https://x/p?z&a=1")
    XCTAssertEqual(FormEncoding.appending([("a", "1")], to: "https://x/p#frag"), "https://x/p?a=1")
    XCTAssertEqual(FormEncoding.appending([], to: "https://x/p#f"), "https://x/p")
  }
}

final class StrictURLTests: XCTestCase {
  func testParsesShapes() throws {
    let u = try XCTUnwrap(StrictURL("HTTPS://Acme.Example.COM:8443/a/B?x=1#frag"))
    XCTAssertEqual(u.scheme, "https")
    XCTAssertEqual(u.host, "acme.example.com")
    XCTAssertEqual(u.port, "8443")
    XCTAssertEqual(u.path, "/a/B")
    XCTAssertEqual(u.query, "x=1")
    XCTAssertEqual(u.fragment, "frag")
    XCTAssertTrue(u.hasAuthority)
    XCTAssertTrue(u.isHTTPS)

    let custom = try XCTUnwrap(StrictURL("com.example.app:/callback"))
    XCTAssertFalse(custom.hasAuthority)
    XCTAssertEqual(custom.path, "/callback")
    XCTAssertNil(custom.query)
    XCTAssertFalse(custom.isHTTPS)

    let empty = try XCTUnwrap(StrictURL("myapp://cb?"))
    XCTAssertEqual(empty.query, "")
    XCTAssertEqual(empty.host, "cb")
    XCTAssertNil(empty.fragment)
  }

  func testRejectsAmbiguous() {
    for bad in [
      "", "nocolon", ":x", "1abc://x", "a b://x", "https://x y", "https://x\\y", "https://u@x",
      "https://[::1]/", "https://x:/", "https://x:123456/", "https://x:8a/", "https://é.com",
      "https://x/\u{0}", "https://x/\t", "ht_tp://x", String(repeating: "a", count: 9000),
    ] {
      XCTAssertNil(StrictURL(bad), bad)
    }
  }

  func testRedirectMatching() throws {
    let expected = try XCTUnwrap(StrictURL("com.example.app://callback"))
    let ok = [
      "com.example.app://callback", "com.example.app://callback?code=1&state=2",
      "COM.EXAMPLE.APP://CALLBACK?x",
    ]
    for s in ok { XCTAssertTrue(try XCTUnwrap(StrictURL(s)).matchesRedirect(expected), s) }
    let bad = [
      "com.example.app://callback/", "com.example.app://callbackx", "com.example.app://evil",
      "com.example.app:/callback", "com.example.app://callback:1", "com.example.ap://callback",
      "com.example.app://callback#code=1", "com.example.app://callback/../callback",
      "com.example.app://callback%2F",
    ]
    for s in bad {
      if let u = StrictURL(s) { XCTAssertFalse(u.matchesRedirect(expected), s) }
    }
    XCTAssertNil(StrictURL("com.example.app://evil@callback"))

    let https = try XCTUnwrap(StrictURL("https://app.example.com/auth/callback"))
    XCTAssertTrue(
      try XCTUnwrap(StrictURL("https://app.example.com/auth/callback?code=1")).matchesRedirect(https))
    XCTAssertFalse(
      try XCTUnwrap(StrictURL("https://app.example.com/auth/Callback")).matchesRedirect(https))
    XCTAssertFalse(
      try XCTUnwrap(StrictURL("https://app.example.com.evil.com/auth/callback")).matchesRedirect(
        https))
    XCTAssertFalse(
      try XCTUnwrap(StrictURL("https://app.example.com:443/auth/callback")).matchesRedirect(https))
  }

  func testConstantTimeEquals() {
    XCTAssertTrue(constantTimeEquals("abc", "abc"))
    XCTAssertFalse(constantTimeEquals("abc", "abd"))
    XCTAssertFalse(constantTimeEquals("abc", "abcd"))
    XCTAssertTrue(constantTimeEquals("", ""))
  }
}
