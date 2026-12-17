// Example app: not built by `swift build`. Create an iOS App target in Xcode,
// add the SSOJet package (File > Add Package Dependencies > this repository),
// replace the generated App and ContentView with these two files, and register
// the URL scheme (see README.md in this folder).
import SSOJet
import SwiftUI

@main
struct SSOJetExampleApp: App {
  @StateObject private var auth: SSOJetAuth

  init() {
    let configuration = SSOJetConfiguration(
      domain: "your-tenant.auth.ssojet.com",
      clientID: "YOUR_NATIVE_CLIENT_ID",
      redirectURI: URL(string: "com.example.ssojetexample://callback")!
    )
    do {
      let client = try SSOJetClient(configuration: configuration)
      _auth = StateObject(wrappedValue: SSOJetAuth(client: client))
    } catch {
      fatalError("SSOJet configuration is invalid: \(error)")
    }
  }

  var body: some Scene {
    WindowGroup {
      ContentView()
        .environmentObject(auth)
        // Finishes a sign-in whose browser session the system ended.
        .onOpenURL { url in auth.handle(url) }
    }
  }
}
