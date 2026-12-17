#if canImport(AuthenticationServices)
  import AuthenticationServices
  import Foundation

  #if canImport(UIKit)
    import UIKit
  #elseif canImport(AppKit)
    import AppKit
  #endif

  /// Supplies the window `ASWebAuthenticationSession` presents over.
  public typealias PresentationAnchorProvider = @MainActor @Sendable () -> ASPresentationAnchor

  /// `ASWebAuthenticationSession`, the system browser for sign-in (RFC 8252).
  struct SystemWebAuthenticator: WebAuthenticator {
    let anchor: PresentationAnchorProvider?

    func authenticate(url: URL, callback: CallbackTarget, prefersEphemeralSession: Bool)
      async throws -> WebAuthenticationResult
    {
      let box = await SessionBox()
      return try await withTaskCancellationHandler {
        try await Self.run(
          url: url, callback: callback, ephemeral: prefersEphemeralSession, anchor: anchor, box: box)
      } onCancel: {
        Task { @MainActor in box.session?.cancel() }
      }
    }

    @MainActor
    private static func run(
      url: URL, callback: CallbackTarget, ephemeral: Bool, anchor: PresentationAnchorProvider?,
      box: SessionBox
    ) async throws -> WebAuthenticationResult {
      let provider = AnchorProvider(anchor: anchor?() ?? defaultAnchor())
      return try await withCheckedThrowingContinuation { continuation in
        // @Sendable: the system may call it off the main thread.
        let completion: @Sendable (URL?, (any Error)?) -> Void = { callbackURL, error in
          Task { @MainActor in
            box.session = nil
            box.provider = nil
          }
          if let callbackURL {
            continuation.resume(returning: .callback(callbackURL))
          } else if let error = error as? ASWebAuthenticationSessionError,
            error.code == .canceledLogin
          {
            continuation.resume(returning: .cancelled)
          } else {
            continuation.resume(
              throwing: SSOJetError(
                .loginFailed, "The browser session failed", underlyingError: error))
          }
        }

        let session: ASWebAuthenticationSession
        if #available(iOS 17.4, macOS 14.4, *) {
          let target: ASWebAuthenticationSession.Callback =
            callback.isHTTPS
            ? .https(host: callback.host, path: callback.path)
            : .customScheme(callback.scheme)
          session = ASWebAuthenticationSession(
            url: url, callback: target, completionHandler: completion)
        } else {
          guard !callback.isHTTPS else {
            continuation.resume(
              throwing: SSOJetError(
                .invalidConfig, "An https redirect URI needs iOS 17.4 or macOS 14.4"))
            return
          }
          session = ASWebAuthenticationSession(
            url: url, callbackURLScheme: callback.scheme, completionHandler: completion)
        }
        session.presentationContextProvider = provider
        session.prefersEphemeralWebBrowserSession = ephemeral
        box.session = session
        box.provider = provider
        if !session.start() {
          box.session = nil
          box.provider = nil
          continuation.resume(
            throwing: SSOJetError(.loginFailed, "The browser session could not start"))
        }
      }
    }

    @MainActor
    private static func defaultAnchor() -> ASPresentationAnchor {
      #if canImport(UIKit)
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let windows = scenes.flatMap(\.windows)
        return windows.first(where: \.isKeyWindow) ?? windows.first ?? ASPresentationAnchor()
      #else
        return NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first
          ?? ASPresentationAnchor()
      #endif
    }
  }

  /// Keeps the session and its context provider alive while it runs.
  @MainActor
  private final class SessionBox {
    var session: ASWebAuthenticationSession?
    var provider: AnchorProvider?
  }

  private final class AnchorProvider: NSObject, ASWebAuthenticationPresentationContextProviding {
    let anchor: ASPresentationAnchor

    init(anchor: ASPresentationAnchor) {
      self.anchor = anchor
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
      anchor
    }
  }
#endif
