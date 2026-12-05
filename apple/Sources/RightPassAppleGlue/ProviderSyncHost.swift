#if canImport(AuthenticationServices)
import Foundation
import RightPassProviderCore

// The host app's one entry point for "the vault changed": it keeps the vault copy and the root key current for the
// extension, then reconciles the system identity store. The host calls these from wherever it learns of the event (on a Mac
// the engine's unlock, save, delete and lock; on iOS the app's own core).
//
// SEAM(host): the sealed bytes and the root key come from the host's own vault (`Vault::to_bytes`, `Vault::export_root_key`
// of rightkit-password-vault 0.2.2). On a Mac whose host is the Tauri shell, this type runs in a small native helper the
// shell tells (a socket message or a command line); that helper is not written here.

@available(iOS 17.0, macOS 14.0, *)
public final class ProviderSyncHost: @unchecked Sendable {
    private let enrollment: VaultCopyEnrollment
    private let coordinator: IdentitySyncCoordinator
    public init(configuration: ProviderConfiguration, rootKeys: RootKeyStore, store: IdentityStoreClient = ASIdentityStoreClient(),
                minimumProtection: RootKeyProtection = .biometryCurrentSet) throws {
        guard let vaultURL = configuration.vaultFileURL() else { throw EnrollmentError.containerUnavailable }
        let box = KeyBox()
        self.enrollment = VaultCopyEnrollment(configuration: configuration, rootKeys: rootKeys, minimumProtection: minimumProtection)
        self.keyBox = box
        self.coordinator = IdentitySyncCoordinator(
            source: VaultCopyIdentitySource(vaultURL: vaultURL, rootKey: { try box.get() }),
            store: store,
            clearPolicy: configuration.identityClearPolicy
        )
    }

    private let keyBox: KeyBox

    /// The vault was unlocked: refresh the copy, remember the key for this session's sync, replace the identities.
    @discardableResult
    public func vaultUnlocked(sealedVault: Data, rootKey: Data) async throws -> IdentitySyncOutcome {
        try await refresh(sealedVault: sealedVault, rootKey: rootKey, trigger: .unlocked)
    }

    /// An item was saved (login or passkey).
    @discardableResult
    public func itemSaved(sealedVault: Data, rootKey: Data) async throws -> IdentitySyncOutcome {
        try await refresh(sealedVault: sealedVault, rootKey: rootKey, trigger: .saved)
    }

    /// An item was deleted. The copy is replaced first, so the vault no longer holds the record the identity names.
    @discardableResult
    public func itemDeleted(sealedVault: Data, rootKey: Data) async throws -> IdentitySyncOutcome {
        try await refresh(sealedVault: sealedVault, rootKey: rootKey, trigger: .deleted)
    }

    /// A sync pass brought in changes.
    @discardableResult
    public func vaultSynced(sealedVault: Data, rootKey: Data) async throws -> IdentitySyncOutcome {
        try await refresh(sealedVault: sealedVault, rootKey: rootKey, trigger: .synced)
    }

    /// The vault locked. The session's key is forgotten; the identities are cleared only under `onEveryLock`. The vault copy
    /// and the Keychain item stay: they are what lets the next fill work cold.
    @discardableResult
    public func vaultLocked() async -> IdentitySyncOutcome {
        keyBox.clear()
        return await coordinator.handle(.locked)
    }

    /// The account left this device: the copy, the key and every identity go.
    @discardableResult
    public func signedOut() async throws -> IdentitySyncOutcome {
        keyBox.clear()
        try enrollment.remove()
        return await coordinator.handle(.signedOut)
    }

    /// The biometric set changed or the key item is gone: the extension can no longer open the copy. Clear the identities
    /// so AutoFill stops suggesting entries it cannot fill; the next unlock enrols again.
    @discardableResult
    public func rootKeyInvalidated() async -> IdentitySyncOutcome {
        keyBox.clear()
        return await coordinator.handle(.rootKeyInvalidated)
    }

    private func refresh(sealedVault: Data, rootKey: Data, trigger: IdentitySyncTrigger) async throws -> IdentitySyncOutcome {
        // Copy and key first, so the identities never name a record the extension cannot yet fill.
        try enrollment.install(sealedVault: sealedVault, rootKey: rootKey)
        keyBox.set(rootKey)
        return await coordinator.handle(trigger)
    }
}

/// The key the host holds for this session, for the identity source only. Cleared on lock.
private final class KeyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var key: Data?

    func set(_ value: Data) {
        lock.lock(); defer { lock.unlock() }
        key = value
    }

    func clear() {
        lock.lock(); defer { lock.unlock() }
        key = nil
    }

    func get() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard let key else { throw ProviderError.needsApp(.notEnrolled) }
        return key
    }
}
#endif
