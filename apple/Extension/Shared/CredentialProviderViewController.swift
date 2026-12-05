import AuthenticationServices
import Foundation
import RightPassAppleGlue
import RightPassProviderCore

// The extension's principal class (Info.plist: NSExtensionPrincipalClass = $(PRODUCT_MODULE_NAME).CredentialProviderViewController),
// shared by the iOS and macOS extension targets. It only wires this device's backend into the shared controller.
//
//   iOS    VaultCopyBackend: the sealed vault copy in the App Group and the root key behind biometry, through the Rust
//          static library. No engine is assumed.
//   macOS  passkeys: the running RightPass engine when it answers, else the vault copy; passwords: the vault copy.
//          The engine path is dormant until `engineLocation` is filled in (see README, "Decisions").

final class CredentialProviderViewController: RightPassProviderController {
    /// PLACEHOLDER values; keep them equal to the entitlements.
    private let configuration = ProviderConfiguration.placeholder

    #if os(macOS)
    /// SEAM: where the engine's discovery record and executable are on a Mac. nil leaves the engine path off.
    private let engineLocation: (stateDirectory: URL, executable: URL)? = nil
    #endif

    override func makeEnvironment() -> ProviderEnvironment? {
        guard let vaultURL = configuration.vaultFileURL(),
              let rootKeys = try? RightKitRootKeyStore(configuration: configuration)
        else { return nil }
        let vaultCopy = VaultCopyBackend(vaultURL: vaultURL, rootKeys: rootKeys)

        #if os(macOS)
        var backend: CredentialBackend = vaultCopy
        if let engineLocation {
            let engine = MacEngineConnection.makeAttachedEngine(
                stateDirectory: engineLocation.stateDirectory,
                engineExecutable: engineLocation.executable
            )
            let viaEngine = EnginePasskeyBackend(
                transport: EngineClientTransport(client: engine),
                verifier: LocalAuthenticationVerifier()
            )
            backend = FallbackBackend(primary: viaEngine, fallback: vaultCopy)
        }
        #else
        let backend: CredentialBackend = vaultCopy
        #endif

        // The extension never reads the vault to list identities on its own; it only forgets a stale one. The host app owns
        // the sync (README, "Identity-store sync").
        let sync = IdentitySyncCoordinator(
            source: VaultCopyIdentitySource(vaultURL: vaultURL, rootKey: { throw ProviderError.needsApp(.notEnrolled) }),
            store: ASIdentityStoreClient(),
            clearPolicy: configuration.identityClearPolicy
        )
        return ProviderEnvironment(backend: backend, identitySync: sync)
    }
}
