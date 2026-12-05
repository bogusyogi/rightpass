import Foundation
import RightPassProviderCore

// The host app's side of the vault copy: put the sealed vault file in the App Group container and the root key in the
// Keychain, or take both away. The app is the only writer of the file. It writes atomically (a temporary file renamed over
// the old one), so the extension, which only reads, sees the whole old file or the whole new one and needs no lock.
//
// SEAM(host): where the file bytes and the root key come from. The app already holds the vault in its own Rust core:
// `Vault::to_bytes` is the sealed file and `Vault::export_root_key` is the 32-byte key (both in rightkit-password-vault
// 0.2.2, feature `root-key`). The app calls `install` after each unlock and each save, and `remove` on sign-out. The
// C ABI of crates/apple-ffi is deliberately read-only and exports neither.

public enum EnrollmentError: Error, Equatable, Sendable {
    /// The shared container is not available: the App Group entitlement or the group id is wrong.
    case containerUnavailable
    /// The root-key store binds the key less tightly than the caller required.
    case protectionTooWeak(have: RootKeyProtection, need: RootKeyProtection)
    case writeFailed
}

public struct VaultCopyEnrollment: Sendable {
    private let configuration: ProviderConfiguration
    private let rootKeys: RootKeyStore
    private let minimumProtection: RootKeyProtection

    /// `minimumProtection` defaults to `.biometryCurrentSet`, so a store that cannot give it (today's RightKitCredentials)
    /// refuses to enrol. Pass `.userPresenceWithBiometricGate` only as a deliberate, reviewed choice at the call site.
    public init(configuration: ProviderConfiguration, rootKeys: RootKeyStore,
                minimumProtection: RootKeyProtection = .biometryCurrentSet) {
        self.configuration = configuration
        self.rootKeys = rootKeys
        self.minimumProtection = minimumProtection
    }

    /// Writes the sealed vault file, then stores the root key. Nothing is stored unless the protection is strong enough.
    /// A reader that finds the file without the key, or the key without the file, answers "not enrolled", never a fill.
    public func install(sealedVault: Data, rootKey: Data) throws {
        guard rootKeys.protection >= minimumProtection else {
            throw EnrollmentError.protectionTooWeak(have: rootKeys.protection, need: minimumProtection)
        }
        guard let url = configuration.vaultFileURL() else { throw EnrollmentError.containerUnavailable }
        do {
            var options: Data.WritingOptions = [.atomic]
            #if os(iOS)
            options.insert(.completeFileProtectionUntilFirstUserAuthentication)
            #endif
            try sealedVault.write(to: url, options: options)
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var mutable = url
            try mutable.setResourceValues(values)
        } catch {
            throw EnrollmentError.writeFailed
        }
        try rootKeys.store(rootKey)
    }

    /// Takes the vault copy and the key away (sign-out, removal of the account from this device). The key goes first, so a
    /// failure half way leaves a file nobody can open.
    public func remove() throws {
        try rootKeys.remove()
        guard let url = configuration.vaultFileURL() else { throw EnrollmentError.containerUnavailable }
        if FileManager.default.fileExists(atPath: url.path) {
            do {
                try FileManager.default.removeItem(at: url)
            } catch {
                throw EnrollmentError.writeFailed
            }
        }
    }
}
