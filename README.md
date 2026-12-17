<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://ssojet.com/images/logo-white.png">
    <source media="(prefers-color-scheme: light)" srcset="https://ssojet.com/images/logo-black.png">
    <img alt="SSOJet" src="https://ssojet.com/images/logo-black.png" width="220">
  </picture>

# SSOJet for iOS and macOS

**Add enterprise SSO sign-in to a native Apple app in minutes.**
OAuth 2.0 with PKCE in `ASWebAuthenticationSession`, ID tokens verified on the
device, tokens in the Keychain. Swift concurrency throughout, no dependencies.

[![CI](https://github.com/ssojet/ssojet-swift/actions/workflows/ci.yml/badge.svg)](https://github.com/ssojet/ssojet-swift/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

</div>

---

## How it works

The app is a public OAuth client, as [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252)
("OAuth 2.0 for Native Apps") describes. There is no backend in between and no
client secret in the app.

```
App ── signIn() ──▶ ASWebAuthenticationSession ──▶ SSOJet (SAML, OIDC, Okta, Entra ID, ...)
    ◀── com.example.app://callback?code=...&state=... ──
App ── code + PKCE verifier ──▶ SSOJet /oauth2/token ──▶ access, refresh and ID tokens
    verifies the ID token (RS256, iss, aud, exp, nonce), stores the tokens in the Keychain
```

- **System browser only**: `ASWebAuthenticationSession`, never a WebView.
- **PKCE (S256), `state` and `nonce`** are fresh 256-bit values from
  `SecRandomCopyBytes` for every sign-in.
- **The ID token is verified on the device** with `SecKeyVerifySignature`
  against SSOJet's published keys. No third-party crypto.
- **Tokens live in the Keychain only**, `AfterFirstUnlockThisDeviceOnly`, never
  synchronized to iCloud.
- **Access tokens refresh automatically**, one refresh at a time, with
  refresh-token rotation.

The API mirrors [`@ssojet/react-native`](https://github.com/ssojet/ssojet-react-native),
in Swift's idiom:

| React Native | Swift |
|---|---|
| `signIn(options)` → `{ status }` | `try await signIn(options)` → `SignInResult.signedIn(user)` / `.cancelled` |
| `signOut({ federated })` | `try await signOut(SignOutOptions(federated:))` |
| `getAccessToken({ forceRefresh })` | `try await accessToken(forceRefresh:)` |
| `handleRedirectUrl(url)` | `try await handleRedirectURL(url)` / `auth.handle(url)` |
| `useAuth()` | `@EnvironmentObject var auth: SSOJetAuth` |
| `SSOJetError.code` (`'state_mismatch'`, ...) | `SSOJetError.code` (`.stateMismatch`, ...; `rawValue` is the same string) |

## Requirements

- iOS 15+ or macOS 12+ (Mac Catalyst works through the iOS build).
- Swift 5.9+ (Xcode 15+). Builds clean in the Swift 6 language mode.
- An `https://` redirect URI (universal link) needs iOS 17.4 / macOS 14.4;
  custom schemes work everywhere.

## Configure SSOJet

In the SSOJet dashboard:

1. Create an application of type **Native** (public client: no secret, PKCE required).
2. Add your callback URL, e.g. `com.example.myapp://callback`. Use a scheme
   that is unique to you: your reverse-DNS bundle ID is a good choice.
3. Enable **refresh tokens** (scope `offline_access`) if users should stay signed in.
4. Note your SSOJet domain (`acme.auth.ssojet.com`) and the client ID.

## Install

**Swift Package Manager**: in Xcode, File > Add Package Dependencies, enter
`https://github.com/ssojet/ssojet-swift`, add the `SSOJet` library. Or in `Package.swift`:

```swift
.package(url: "https://github.com/ssojet/ssojet-swift.git", from: "0.1.0")
```

**CocoaPods**:

```ruby
pod 'SSOJet', '~> 0.1'
```

## Quickstart (SwiftUI)

```swift
import SSOJet
import SwiftUI

@main
struct MyApp: App {
  @StateObject private var auth = SSOJetAuth(
    client: try! SSOJetClient(
      configuration: SSOJetConfiguration(
        domain: "acme.auth.ssojet.com",
        clientID: "YOUR_NATIVE_CLIENT_ID",
        redirectURI: URL(string: "com.example.myapp://callback")!)))

  var body: some Scene {
    WindowGroup {
      RootView()
        .environmentObject(auth)
        .onOpenURL { auth.handle($0) }   // finishes an interrupted sign-in
    }
  }
}

struct RootView: View {
  @EnvironmentObject var auth: SSOJetAuth

  var body: some View {
    if !auth.isLoaded {
      ProgressView()
    } else if let user = auth.user {
      Text("Hello \(user.name ?? user.sub)")
      Button("Sign out") { Task { try? await auth.signOut() } }
    } else {
      Button("Sign in with SSO") {
        Task { _ = try? await auth.signIn(SignInOptions(loginHint: "jane@acme.com")) }
      }
    }
  }
}
```

Calling your API:

```swift
if let token = try await auth.accessToken() {
  request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
}
```

A complete example app is in [`Examples/SSOJetExample`](Examples/SSOJetExample).

### Without SwiftUI

`SSOJetClient` is an actor and works anywhere:

```swift
let client = try SSOJetClient(configuration: configuration)
switch try await client.signIn() {
case .signedIn(let user): print(user.sub)
case .cancelled: break
}
for await state in await client.stateUpdates() { /* update UI */ }
```

## API

### `SSOJetConfiguration`

| Property | Default | |
|---|---|---|
| `domain` | required | Your SSOJet domain. `https://` is tolerated; `http://` is refused. |
| `clientID` | required | Client ID of a Native application. |
| `redirectURI` | required | Exactly as registered; compared exactly with the URL the browser returns to. No query or fragment; `http:` refused. |
| `scope` | `openid profile email offline_access` | Must include `openid`. |
| `issuer` | `https://<domain>/` | Only for `/v1/` endpoints or a custom token issuer. |
| `authorizationParameters` | `[:]` | Extra authorization parameters on every sign-in. Cannot set `state`, `nonce`, PKCE, `redirect_uri` and so on. |
| `postLogoutRedirectURI` | `redirectURI` | Used only when SSOJet advertises `end_session_endpoint`. |
| `clockTolerance` | 60 s | Clock skew allowed in token times (max 300). |
| `refreshLeeway` | 60 s | Refresh this long before the access token expires. |
| `requestTimeout` | 15 s | Per request to SSOJet. |

`SSOJetClient(configuration:tokenStore:transport:presentationAnchor:)`: the last
three are optional. `tokenStore` defaults to `KeychainTokenStore()` (pass
`KeychainTokenStore(accessGroup: "TEAMID.group.x")` to share with an extension);
`transport` to `URLSessionTransport()` (supply your own `HTTPTransport` for
certificate pinning); `presentationAnchor` to the key window.

### `SignInOptions`

`connectionID` (send the user straight to one customer's IdP, `connection_id`),
`loginHint` (route by email domain, `login_hint`), `prompt` (`"login"` forces
re-authentication), `parameters` (extra, non-reserved), `prefersEphemeralSession`
(no cookies shared with Safari; no "wants to use ... to sign in" prompt, but the
user signs in every time).

### Errors

Every failure is an `SSOJetError` with a `code`:

| Code | Meaning |
|---|---|
| `invalidConfig` | An option is unusable. |
| `storageUnavailable` | The Keychain could not be used (for example, before the first unlock after a reboot). Tokens are never kept anywhere else. |
| `networkError` | A request to SSOJet did not complete. The user stays signed in. |
| `discoveryFailed` | SSOJet's OpenID configuration was missing, malformed or for another issuer. |
| `loginInProgress` | `signIn()` was called while another sign-in was open. |
| `loginFailed` | SSOJet returned an OAuth error (`oauthError`, e.g. `access_denied`) or the browser failed. |
| `stateMismatch` | The response does not belong to this sign-in. Nothing was exchanged. |
| `redirectMismatch` | The browser returned to a URL other than `redirectURI`. |
| `tokenExchangeFailed` | The token endpoint refused the code. |
| `invalidIDToken` | The ID token failed verification. |
| `refreshFailed` | A refresh failed for a transient reason. The user stays signed in. |
| `sessionExpired` | The refresh token was refused. The user is signed out; `state.error` says why. |

## Interrupted sign-ins

The PKCE verifier, `state` and `nonce` are kept in the Keychain while the
browser is open (for at most 10 minutes, single use). If the system ends the
browser session and the redirect reaches the app later through `onOpenURL`
(or `application(_:open:options:)`), pass it to `auth.handle(url)` or
`client.handleRedirectURL(url)`. URLs that are not the redirect URI are
ignored, so you can pass every URL the app opens.

## Sign-out

`signOut()` deletes the Keychain items first, then (best effort) revokes the
refresh token at SSOJet's `revocation_endpoint` and, when SSOJet advertises an
`end_session_endpoint` and `federated` is true, ends the SSOJet browser session
in `ASWebAuthenticationSession`. The user is signed out locally even if those
calls fail.

## Security notes

- The redirect is matched exactly: scheme, host, port and path (RFC 8252 §8.10).
- The ID token's signature is checked once, when it is received. On a cold
  start the stored token's `iss` and `aud` are re-checked, not its signature.
- With `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, a background launch
  before the first unlock cannot read the session: `state.error` is
  `storageUnavailable` and the next call tries again. Nothing is deleted.
- On macOS the Keychain items use the data protection keychain
  (`kSecUseDataProtectionKeychain`), which needs a signed app with a team ID.
- See [SECURITY.md](SECURITY.md) for the threat model and how to report a vulnerability.

## Development

The protocol logic (PKCE, URL building and strict redirect matching, JWT/JWKS
verification, the token store, refresh) is platform-independent and tested on
Linux. The `AuthenticationServices`, Keychain, CryptoKit and Security adapters in
`Sources/SSOJet/Apple` are compiled only where those frameworks exist.

```bash
# Linux, in the official Swift image
docker run --rm -v "$PWD":/src -w /src swift:6.4 \
  bash -c 'swift build && swift test --enable-code-coverage && swift format lint --strict -r Sources Tests'
# macOS
swift test
xcodebuild build -scheme SSOJet -destination 'generic/platform=iOS Simulator'
```

The test target (only) depends on [swift-crypto](https://github.com/apple/swift-crypto):
on Linux there is no CryptoKit or Security framework, so the tests sign ID tokens
with `_CryptoExtras` RSA keys and verify them through a test-only crypto shim. The
library itself has no dependencies; apps never download swift-crypto.

## License

MIT, see [LICENSE](LICENSE).
