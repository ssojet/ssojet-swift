import Foundation

/// A strict parser for the few URL shapes the SDK handles.
///
/// Security decisions (is this https, is this our redirect URI) do not rest on
/// `URL`/`URLComponents`, whose leniency differs between OS versions. This
/// parser refuses anything ambiguous: whitespace, control characters,
/// backslashes, non-ASCII, userinfo and IPv6 literals.
struct StrictURL: Sendable, Equatable {
  /// Lower-cased, without the colon.
  let scheme: String
  /// Lower-cased host (no userinfo, no port). Empty when the URL has no authority.
  let host: String
  /// Port digits, or empty.
  let port: String
  /// Whether the URL has a `//authority` part at all.
  let hasAuthority: Bool
  let path: String
  /// Raw query, without `?`. Nil when there is no `?`.
  let query: String?
  /// Raw fragment, without `#`. Nil when there is no `#`.
  let fragment: String?

  static let maxLength = 8192

  init?(_ string: String) {
    let bytes = Array(string.utf8)
    guard !bytes.isEmpty, bytes.count <= Self.maxLength else { return nil }
    for b in bytes where b < 0x21 || b > 0x7E || b == UInt8(ascii: "\\") { return nil }

    // scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"
    guard let colon = bytes.firstIndex(of: UInt8(ascii: ":")), colon > 0,
      Self.isAlpha(bytes[0])
    else { return nil }
    for b in bytes[1..<colon]
    where !(Self.isAlpha(b) || Self.isDigit(b) || b == 0x2B || b == 0x2D || b == 0x2E) {
      return nil
    }
    let scheme = String(decoding: bytes[0..<colon], as: UTF8.self).lowercased()

    var i = colon + 1
    var authority: ArraySlice<UInt8>?
    if bytes.count - i >= 2 && bytes[i] == 0x2F && bytes[i + 1] == 0x2F {
      i += 2
      let start = i
      while i < bytes.count && !Self.isDelimiter(bytes[i], slash: true) { i += 1 }
      authority = bytes[start..<i]
    }
    let pathStart = i
    while i < bytes.count && !Self.isDelimiter(bytes[i], slash: false) { i += 1 }
    let path = String(decoding: bytes[pathStart..<i], as: UTF8.self)

    var query: String?
    if i < bytes.count && bytes[i] == UInt8(ascii: "?") {
      i += 1
      let start = i
      while i < bytes.count && bytes[i] != UInt8(ascii: "#") { i += 1 }
      query = String(decoding: bytes[start..<i], as: UTF8.self)
    }
    var fragment: String?
    if i < bytes.count && bytes[i] == UInt8(ascii: "#") {
      fragment = String(decoding: bytes[(i + 1)...], as: UTF8.self)
    }

    var host = ""
    var port = ""
    if let authority {
      if authority.contains(UInt8(ascii: "@")) { return nil }
      var hostBytes = authority
      if let c = authority.lastIndex(of: UInt8(ascii: ":")) {
        hostBytes = authority[authority.startIndex..<c]
        let portBytes = authority[(c + 1)...]
        guard (1...5).contains(portBytes.count), portBytes.allSatisfy(Self.isDigit) else {
          return nil
        }
        port = String(decoding: portBytes, as: UTF8.self)
      }
      for b in hostBytes where !(Self.isAlpha(b) || Self.isDigit(b) || b == 0x2D || b == 0x2E) {
        return nil
      }
      host = String(decoding: hostBytes, as: UTF8.self).lowercased()
    }

    self.scheme = scheme
    self.host = host
    self.port = port
    self.hasAuthority = authority != nil
    self.path = path
    self.query = query
    self.fragment = fragment
  }

  /// True for an `https://host...` URL with a host.
  var isHTTPS: Bool { scheme == "https" && !host.isEmpty }

  /// True when `self` is the redirect URI `expected`: same scheme, host, port
  /// and path, compared exactly (RFC 8252 §8.10; OAuth 2.0 Security BCP
  /// §4.1). Only the query, which carries the response, may differ. A
  /// fragment is refused: SSOJet never answers in one.
  func matchesRedirect(_ expected: StrictURL) -> Bool {
    scheme == expected.scheme && hasAuthority == expected.hasAuthority && host == expected.host
      && port == expected.port && path == expected.path && fragment == nil
  }

  private static func isAlpha(_ b: UInt8) -> Bool {
    (0x41...0x5A).contains(b) || (0x61...0x7A).contains(b)
  }
  private static func isDigit(_ b: UInt8) -> Bool { (0x30...0x39).contains(b) }
  private static func isDelimiter(_ b: UInt8, slash: Bool) -> Bool {
    b == UInt8(ascii: "?") || b == UInt8(ascii: "#") || (slash && b == UInt8(ascii: "/"))
  }
}

/// `application/x-www-form-urlencoded` encoding and decoding.
enum FormEncoding {
  /// Percent-encodes everything except the RFC 3986 unreserved characters.
  static func escape(_ string: String) -> String {
    var out = ""
    out.reserveCapacity(string.utf8.count)
    for b in string.utf8 {
      switch b {
      case 0x41...0x5A, 0x61...0x7A, 0x30...0x39, UInt8(ascii: "-"), UInt8(ascii: "."),
        UInt8(ascii: "_"), UInt8(ascii: "~"):
        out.unicodeScalars.append(UnicodeScalar(b))
      default:
        out += "%"
        out += String(b, radix: 16, uppercase: true).leftPadded(to: 2)
      }
    }
    return out
  }

  static func encode(_ pairs: [(String, String)]) -> String {
    pairs.map { "\(escape($0.0))=\(escape($0.1))" }.joined(separator: "&")
  }

  struct MalformedQuery: Error {
    let reason: String
  }

  /// Decodes a query. Throws on a malformed percent-escape, invalid UTF-8, or
  /// a parameter that appears more than once (RFC 6749 §3.1: request and
  /// response parameters MUST NOT be repeated).
  static func decode(_ query: String) throws -> [String: String] {
    var out: [String: String] = [:]
    if query.isEmpty { return out }
    for pair in query.split(separator: "&", omittingEmptySubsequences: true) {
      let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
      let key = try unescape(parts[0])
      let value = parts.count > 1 ? try unescape(parts[1]) : ""
      if out[key] != nil { throw MalformedQuery(reason: "a parameter appears more than once") }
      out[key] = value
    }
    return out
  }

  static func unescape(_ s: Substring) throws -> String {
    var bytes: [UInt8] = []
    bytes.reserveCapacity(s.utf8.count)
    var it = Array(s.utf8)[...]
    while let b = it.popFirst() {
      if b == UInt8(ascii: "+") {
        bytes.append(0x20)
      } else if b == UInt8(ascii: "%") {
        guard let h = it.popFirst(), let l = it.popFirst(), let hi = hex(h), let lo = hex(l) else {
          throw MalformedQuery(reason: "a percent-escape is malformed")
        }
        bytes.append(hi << 4 | lo)
      } else {
        bytes.append(b)
      }
    }
    guard let string = String(validatingUTF8CString: bytes) else {
      throw MalformedQuery(reason: "a parameter is not valid UTF-8")
    }
    return string
  }

  private static func hex(_ b: UInt8) -> UInt8? {
    switch b {
    case 0x30...0x39: return b - 0x30
    case 0x41...0x46: return b - 0x41 + 10
    case 0x61...0x66: return b - 0x61 + 10
    default: return nil
    }
  }

  /// `url` with `pairs` appended to its query string (any fragment dropped).
  static func appending(_ pairs: [(String, String)], to url: String) -> String {
    let base = url.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0]
    let query = encode(pairs)
    if query.isEmpty { return String(base) }
    let sep: String
    if base.contains("?") {
      sep = base.hasSuffix("?") || base.hasSuffix("&") ? "" : "&"
    } else {
      sep = "?"
    }
    return "\(base)\(sep)\(query)"
  }
}

extension String {
  fileprivate func leftPadded(to width: Int) -> String {
    count >= width ? self : String(repeating: "0", count: width - count) + self
  }

  /// Decodes UTF-8, refusing invalid sequences and NUL bytes.
  fileprivate init?(validatingUTF8CString bytes: [UInt8]) {
    if bytes.contains(0) { return nil }
    var decoder = UTF8()
    var iterator = bytes.makeIterator()
    var out = String.UnicodeScalarView()
    loop: while true {
      switch decoder.decode(&iterator) {
      case .scalarValue(let s): out.append(s)
      case .emptyInput: break loop
      case .error: return nil
      }
    }
    self = String(out)
  }
}
