import Foundation

/// Base64url without padding (RFC 4648 §5), as JOSE and PKCE use it.
enum Base64URL {
  static func encode<D: Sequence>(_ bytes: D) -> String where D.Element == UInt8 {
    Data(bytes).base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  /// Decodes strictly: only the base64url alphabet, no padding, no whitespace.
  static func decode(_ string: String) -> [UInt8]? {
    var b64 = ""
    b64.reserveCapacity(string.utf8.count + 3)
    for c in string.utf8 {
      switch c {
      case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
        UInt8(ascii: "0")...UInt8(ascii: "9"):
        b64.unicodeScalars.append(UnicodeScalar(c))
      case UInt8(ascii: "-"): b64.append("+")
      case UInt8(ascii: "_"): b64.append("/")
      default: return nil
      }
    }
    switch b64.utf8.count % 4 {
    case 1: return nil
    case 2: b64 += "=="
    case 3: b64 += "="
    default: break
    }
    guard let data = Data(base64Encoded: b64) else { return nil }
    return [UInt8](data)
  }
}
