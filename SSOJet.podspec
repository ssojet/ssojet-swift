Pod::Spec.new do |s|
  s.name             = 'SSOJet'
  s.version          = '0.1.0'
  s.summary          = 'Enterprise SSO sign-in for iOS and macOS apps with SSOJet.'
  s.description      = <<-DESC
    Native SSOJet sign-in: OAuth 2.0 authorization code flow with PKCE (S256) in
    ASWebAuthenticationSession, ID tokens verified on the device (RS256 with the
    Security framework), tokens in the Keychain, automatic refresh, and an
    ObservableObject for SwiftUI. No third-party dependencies.
  DESC
  s.homepage         = 'https://github.com/ssojet/ssojet-swift'
  s.license          = { :type => 'MIT', :file => 'LICENSE' }
  s.author           = { 'SSOJet' => 'https://ssojet.com' }
  s.source           = { :git => 'https://github.com/ssojet/ssojet-swift.git', :tag => "v#{s.version}" }

  s.ios.deployment_target = '15.0'
  s.osx.deployment_target = '12.0'
  s.swift_versions   = ['5.9', '5.10', '6.0']

  s.source_files     = 'Sources/SSOJet/**/*.swift'
  s.resource_bundles = { 'SSOJet_Privacy' => ['Sources/SSOJet/PrivacyInfo.xcprivacy'] }
  s.frameworks       = 'AuthenticationServices', 'CryptoKit', 'Security'
end
