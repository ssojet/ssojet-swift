# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### 0.1.0 (not yet released)

- `SSOJetClient` (an actor): `signIn`, `signOut`, `accessToken(forceRefresh:)`,
  `handleRedirectURL`, `initialize`, `state` and `stateUpdates()`.
- `SSOJetAuth`: an `ObservableObject` for SwiftUI.
- Authorization code flow with PKCE (S256) in `ASWebAuthenticationSession`,
  optional ephemeral session; custom-scheme and (iOS 17.4+/macOS 14.4+) https
  redirect URIs, matched exactly.
- ID token verification on the device: RS256 only via `SecKeyVerifySignature`,
  JWKS with one rate-limited refetch for an unknown `kid`, exact `iss`, `aud`,
  `azp`, `exp`, `iat`, `nbf`, `nonce`, `sub`.
- Tokens in the Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`,
  never synchronized), automatic single-flight refresh with rotation, session
  ended on `invalid_grant`.
- Interrupted sign-ins finish through `handleRedirectURL` / `SSOJetAuth.handle`.
- Sign-out deletes local tokens, then revokes the refresh token and ends the
  SSOJet browser session when SSOJet advertises the endpoints.
- Swift Package Manager and CocoaPods; privacy manifest included.
