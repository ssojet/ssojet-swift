#if canImport(AuthenticationServices) && canImport(Security) && canImport(CryptoKit)
  import AuthenticationServices
  import Foundation

  extension SSOJetClient {
    /// Creates a client. Throws ``SSOJetError`` with code `invalid_config`
    /// when the configuration is unusable.
    ///
    /// - Parameters:
    ///   - configuration: Your SSOJet domain, client ID and redirect URI.
    ///   - tokenStore: Where tokens live. Default: ``KeychainTokenStore``.
    ///   - transport: How requests are sent. Default: ``URLSessionTransport``.
    ///   - presentationAnchor: The window to present the browser over.
    ///     Default: the key window.
    public init(
      configuration: SSOJetConfiguration,
      tokenStore: any TokenStore = KeychainTokenStore(),
      transport: any HTTPTransport = URLSessionTransport(),
      presentationAnchor: PresentationAnchorProvider? = nil
    ) throws {
      try self.init(
        configuration: configuration,
        dependencies: Dependencies(
          transport: transport, store: tokenStore,
          authenticator: SystemWebAuthenticator(anchor: presentationAnchor),
          crypto: AppleCrypto()))
    }
  }
#endif
