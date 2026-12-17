import Foundation

/// The parts of SSOJet's OpenID configuration the SDK uses.
struct Discovery: Sendable, Equatable {
  var issuer: String
  var authorizationEndpoint: String
  var tokenEndpoint: String
  var jwksURI: String
  var endSessionEndpoint: String?
  var revocationEndpoint: String?

  /// Reads and checks `/.well-known/openid-configuration`.
  static func fetch(_ http: HTTPClient, url: String, expectedIssuer: String) async throws
    -> Discovery
  {
    let (status, body) = try await http.getJSON(url)
    guard status == 200, let body else {
      throw SSOJetError(
        .discoveryFailed, "OpenID configuration answered \(status)", status: status)
    }
    func required(_ field: String) throws -> String {
      guard let v = body[field]?.stringValue, !v.isEmpty else {
        throw SSOJetError(.discoveryFailed, "OpenID configuration lacks \(field)")
      }
      return v
    }
    let issuer = try required("issuer")
    // OIDC Discovery §4.3: the issuer must be exactly the one we asked about.
    guard issuer == expectedIssuer else {
      throw SSOJetError(
        .discoveryFailed,
        "OpenID configuration is for issuer \"\(issuer)\", expected \"\(expectedIssuer)\"")
    }
    var meta = Discovery(
      issuer: issuer,
      authorizationEndpoint: try required("authorization_endpoint"),
      tokenEndpoint: try required("token_endpoint"),
      jwksURI: try required("jwks_uri"))
    for (field, value) in [
      ("authorization_endpoint", meta.authorizationEndpoint), ("token_endpoint", meta.tokenEndpoint),
      ("jwks_uri", meta.jwksURI),
    ] where StrictURL(value)?.isHTTPS != true {
      throw SSOJetError(.discoveryFailed, "\(field) must be an https URL")
    }
    // An optional endpoint that is not https is ignored, never used.
    func optional(_ field: String) -> String? {
      guard let v = body[field]?.stringValue, StrictURL(v)?.isHTTPS == true else { return nil }
      return v
    }
    meta.endSessionEndpoint = optional("end_session_endpoint")
    meta.revocationEndpoint = optional("revocation_endpoint")
    if let methods = body["code_challenge_methods_supported"]?.arrayValue,
      !methods.contains(.string("S256"))
    {
      throw SSOJetError(.discoveryFailed, "The server does not support PKCE with S256")
    }
    return meta
  }
}
