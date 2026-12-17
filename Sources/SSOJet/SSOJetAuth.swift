// @preconcurrency: URL is not Sendable in older swift-corelibs-foundation (Linux).
@preconcurrency import Foundation

#if canImport(Combine)
  import Combine
#endif

/// The client's state for SwiftUI: an `ObservableObject` that publishes
/// every change on the main actor.
///
/// ```swift
/// @main struct MyApp: App {
///   @StateObject private var auth = SSOJetAuth(client: try! SSOJetClient(configuration: config))
///   var body: some Scene {
///     WindowGroup {
///       ContentView()
///         .environmentObject(auth)
///         .onOpenURL { url in auth.handle(url) }
///     }
///   }
/// }
/// ```
@MainActor
public final class SSOJetAuth {
  public let client: SSOJetClient

  #if canImport(Combine)
    /// The latest state of ``client``.
    @Published public private(set) var state: SSOJetState = .loading
  #else
    /// The latest state of ``client``.
    public private(set) var state: SSOJetState = .loading
  #endif

  private var listener: Task<Void, Never>?

  /// Starts following `client` and restores the stored session.
  public init(client: SSOJetClient) {
    self.client = client
    listener = Task { [weak self, client] in
      await client.initialize()
      for await next in await client.stateUpdates() {
        guard let self else { return }
        self.state = next
      }
    }
  }

  deinit {
    listener?.cancel()
  }

  /// False until the stored session has been read. Show a splash screen until then.
  public var isLoaded: Bool { state.isLoaded }
  public var isSignedIn: Bool { state.isSignedIn }
  public var user: SSOJetUser? { state.user }
  /// The last background error, or nil.
  public var error: SSOJetError? { state.error }

  /// Opens SSOJet in the system browser. See ``SSOJetClient/signIn(_:)``.
  @discardableResult
  public func signIn(_ options: SignInOptions = SignInOptions()) async throws -> SignInResult {
    try await client.signIn(options)
  }

  /// Deletes the stored tokens and signs out. See ``SSOJetClient/signOut(_:)``.
  public func signOut(_ options: SignOutOptions = SignOutOptions()) async throws {
    try await client.signOut(options)
  }

  /// A valid access token, or nil when signed out. See ``SSOJetClient/accessToken(forceRefresh:)``.
  public func accessToken(forceRefresh: Bool = false) async throws -> String? {
    try await client.accessToken(forceRefresh: forceRefresh)
  }

  /// For `onOpenURL`: finishes an interrupted sign-in if `url` is the
  /// redirect URI. Other URLs are ignored. A failure appears in ``error``.
  public func handle(_ url: URL) {
    Task { [client] in _ = try? await client.handleRedirectURL(url) }
  }
}

#if canImport(Combine)
  extension SSOJetAuth: ObservableObject {}
#endif
