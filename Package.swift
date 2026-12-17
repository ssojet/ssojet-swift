// swift-tools-version:5.9
import PackageDescription

let package = Package(
  name: "SSOJet",
  platforms: [.iOS(.v15), .macOS(.v12)],
  products: [
    .library(name: "SSOJet", targets: ["SSOJet"])
  ],
  dependencies: [
    // Used by the TEST target only: RSA signing and SHA-256 on Linux, where
    // CryptoKit and Security do not exist. The SSOJet library itself has no
    // dependencies; apps that add SSOJet never download swift-crypto.
    .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"6.0.0")
  ],
  targets: [
    .target(
      name: "SSOJet",
      resources: [.copy("PrivacyInfo.xcprivacy")],
      swiftSettings: [.enableExperimentalFeature("StrictConcurrency")]
    ),
    .testTarget(
      name: "SSOJetTests",
      dependencies: [
        "SSOJet",
        .product(name: "Crypto", package: "swift-crypto"),
        .product(name: "_CryptoExtras", package: "swift-crypto"),
      ],
      swiftSettings: [.enableExperimentalFeature("StrictConcurrency")]
    ),
  ]
)
