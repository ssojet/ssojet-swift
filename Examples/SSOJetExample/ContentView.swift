import SSOJet
import SwiftUI

struct ContentView: View {
  @EnvironmentObject private var auth: SSOJetAuth
  @State private var email = ""
  @State private var message: String?
  @State private var busy = false

  var body: some View {
    NavigationStack {
      Group {
        if !auth.isLoaded {
          ProgressView()
        } else if let user = auth.user {
          signedIn(user)
        } else {
          signedOut
        }
      }
      .padding()
      .navigationTitle("SSOJet")
    }
  }

  private var signedOut: some View {
    VStack(spacing: 16) {
      TextField("Work email", text: $email)
        .textContentType(.emailAddress)
        .textInputAutocapitalization(.never)
        .keyboardType(.emailAddress)
        .textFieldStyle(.roundedBorder)
      Button("Sign in with SSO") {
        run {
          let options = SignInOptions(loginHint: email.isEmpty ? nil : email)
          if case .cancelled = try await auth.signIn(options) { message = "Cancelled" }
        }
      }
      .buttonStyle(.borderedProminent)
      .disabled(busy)
      if let error = auth.error { Text(error.message).foregroundStyle(.red) }
      if let message { Text(message).foregroundStyle(.secondary) }
    }
  }

  private func signedIn(_ user: SSOJetUser) -> some View {
    VStack(alignment: .leading, spacing: 12) {
      Text(user.name ?? user.sub).font(.title2)
      if let email = user.email { Text(email).foregroundStyle(.secondary) }
      Button("Call my API") {
        run {
          guard let token = try await auth.accessToken() else { return }
          var request = URLRequest(url: URL(string: "https://api.example.com/me")!)
          request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
          let (_, response) = try await URLSession.shared.data(for: request)
          message = "API answered \((response as? HTTPURLResponse)?.statusCode ?? 0)"
        }
      }
      Button("Sign out", role: .destructive) { run { try await auth.signOut() } }
      if let message { Text(message).foregroundStyle(.secondary) }
    }
    .disabled(busy)
  }

  private func run(_ action: @escaping () async throws -> Void) {
    busy = true
    message = nil
    Task {
      defer { busy = false }
      do { try await action() } catch { message = (error as? SSOJetError)?.message ?? "\(error)" }
    }
  }
}
