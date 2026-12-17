# SSOJet example (SwiftUI, iOS 16+)

Not part of the Swift package build. To run it:

1. In Xcode, create an iOS App (SwiftUI) named `SSOJetExample`, bundle ID
   `com.example.ssojetexample`.
2. File > Add Package Dependencies, add this repository (or "Add Local..." and
   pick the repository root), and add the `SSOJet` library to the app target.
3. Replace the generated `App` and `ContentView` files with the two files here.
4. In the SSOJet dashboard, create a **Native** application and add
   `com.example.ssojetexample://callback` as a callback URL. Put its domain
   and client ID in `SSOJetExampleApp.swift`.
5. Target > Info > URL Types: add the scheme `com.example.ssojetexample`
   (needed only for `onOpenURL`; `ASWebAuthenticationSession` catches the
   callback itself).
6. Run on a device or simulator.
