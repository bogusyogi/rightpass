// swift-tools-version: 6.1
import PackageDescription

// RightPass Apple credential provider (W2-04): Xcode-free Swift sources. Nothing here has been built.
//
// RightPassProviderCore  platform-neutral decisions: models, identity-store sync plan, verification of what a backend
//                        answers, the engine passkey backend, the attestation object. Foundation and CryptoKit only,
//                        so its tests run on any Mac with `swift test`.
// RightPassAppleGlue     the parts that touch Apple frameworks and the Rust library: Keychain through RightKitSwift,
//                        LocalAuthentication, ASCredentialIdentityStore, ASCredentialProviderViewController, and the C ABI
//                        of crates/apple-ffi (CRightPassApple).
//
// The app and the extension targets are Xcode targets (apple/README.md); they link RightPassAppleGlue and the static
// library built from crates/apple-ffi.
let package = Package(
    name: "RightPassApple",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "RightPassProviderCore", targets: ["RightPassProviderCore"]),
        .library(name: "RightPassAppleGlue", targets: ["RightPassAppleGlue"]),
    ],
    dependencies: [
        // PLACEHOLDER: where this checkout finds RightKitSwift (swift/RightKitSwift of the RightKit repository). Replace with
        // the registry or archive reference the other native apps use. It supplies Keychain access (os-credential-store:
        // RightKitCredentials), the App Group primitives (RightKitStore) and the engine client (RightKitEngineClient).
        .package(path: "../../rightkit/swift/RightKitSwift"),
    ],
    targets: [
        .target(name: "CRightPassApple"),
        .target(name: "RightPassProviderCore"),
        .target(
            name: "RightPassAppleGlue",
            dependencies: [
                "RightPassProviderCore",
                "CRightPassApple",
                .product(name: "RightKitCredentials", package: "RightKitSwift"),
                .product(name: "RightKitStore", package: "RightKitSwift"),
                .product(name: "RightKitEngineClient", package: "RightKitSwift"),
            ]
        ),
        .testTarget(name: "RightPassProviderCoreTests", dependencies: ["RightPassProviderCore"]),
    ],
    // Swift 5 mode: the AuthenticationServices and LocalAuthentication classes are not Sendable, and strict concurrency
    // errors could not be checked without a compiler. Move to Swift 6 mode when the sources have been built.
    swiftLanguageModes: [.v5]
)
