// @preconcurrency: URL is not Sendable in older swift-corelibs-foundation (Linux).
@preconcurrency import Foundation

/// How the browser session ended.
enum WebAuthenticationResult: Sendable, Equatable {
  /// The browser was sent to the callback; this is the full URL.
  case callback(URL)
  /// The user closed the browser.
  case cancelled
}

/// The callback the browser session must catch.
struct CallbackTarget: Sendable, Equatable {
  let scheme: String
  let host: String
  let path: String

  init(_ url: StrictURL) {
    scheme = url.scheme
    host = url.host
    path = url.path
  }

  var isHTTPS: Bool { scheme == "https" }
}

/// Opens the system browser. On Apple platforms this is
/// `ASWebAuthenticationSession`; there is deliberately no WebView option.
protocol WebAuthenticator: Sendable {
  func authenticate(url: URL, callback: CallbackTarget, prefersEphemeralSession: Bool)
    async throws -> WebAuthenticationResult
}
