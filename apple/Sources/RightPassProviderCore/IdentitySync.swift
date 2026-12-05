import Foundation

// Identity-store sync: the engine (or the vault copy) is the source of truth, the system's ASCredentialIdentityStore is a
// cache of what AutoFill may suggest. The store holds metadata only (user names, domains, relying parties, credential ids,
// user handles); it never holds a password or a private key.
//
// The rules, in one place so they can be tested:
//
//  * Unlock, save, delete, sync pass and app launch REPLACE the whole store with the current listing. A full replace is
//    atomic and has no diff state to go stale; a vault is thousands of entries at most.
//  * If the source cannot be read (locked, key invalidated), the store is left alone: stale suggestions that fail closed at
//    fill time (the vault refuses an unknown record) are better than a store emptied by a transient error.
//  * Sign-out, removal of the vault copy and an invalidated root key CLEAR the store: the account is gone from this device.
//  * Lock CLEARS the store only under `IdentityClearPolicy.onEveryLock` (an organisation or a person who does not want
//    account names visible to the system while locked). The default keeps it, because on iOS every fill is gated by
//    a fresh biometric and the app is "locked" in the app sense almost always: clearing on lock would empty the QuickType bar.
//  * A failed clear is reported, never swallowed: the caller retries, and the plan treats it as unfinished.
//  * The store is not written while the person has the extension switched off (`isEnabled` false).

public enum IdentitySyncTrigger: String, Equatable, Sendable {
    case appLaunch, unlocked, saved, deleted, synced, locked, signedOut, vaultRemoved, rootKeyInvalidated
}

public enum IdentityClearPolicy: Equatable, Sendable {
    /// Keep the identities when the vault locks; clear on sign-out, vault removal and an invalidated key.
    case onSignOutOnly
    /// Also clear on every lock.
    case onEveryLock
}

public enum IdentitySyncAction: Equatable, Sendable {
    case replace, clear, none
}

public enum IdentitySyncPlan {
    public static func action(for trigger: IdentitySyncTrigger, policy: IdentityClearPolicy) -> IdentitySyncAction {
        switch trigger {
        case .appLaunch, .unlocked, .saved, .deleted, .synced:
            return .replace
        case .locked:
            return policy == .onEveryLock ? .clear : .none
        case .signedOut, .vaultRemoved, .rootKeyInvalidated:
            return .clear
        }
    }
}

/// Where the current identities come from: the vault copy through the C ABI, or the engine. Throws when it cannot read.
public protocol IdentitySource: Sendable {
    func identities() async throws -> [IdentityRecord]
}

/// The system identity store. The glue implements it over `ASCredentialIdentityStore.shared`; tests use a recording fake.
public protocol IdentityStoreClient: Sendable {
    /// Whether the person has switched the extension on. Nothing is saved while it is off.
    func isEnabled() async -> Bool
    /// Atomically replaces every identity this provider saved.
    func replaceAll(_ records: [IdentityRecord]) async throws
    func removeAll() async throws
    /// Removes specific entries (a stale one the extension found it cannot fill).
    func remove(_ records: [IdentityRecord]) async throws
}

public enum IdentitySyncOutcome: Equatable, Sendable {
    case replaced(count: Int)
    case unchanged
    case cleared
    /// Nothing was done, on purpose (policy, store switched off, source unreadable). The store is as it was.
    case skipped(String)
    /// A write the plan required did not happen. The caller retries.
    case failed(String)
}

public actor IdentitySyncCoordinator {
    private let source: IdentitySource
    private let store: IdentityStoreClient
    private let clearPolicy: IdentityClearPolicy
    /// What was last written by this process; lets an unchanged listing skip the write. Reset by a clear.
    private var lastApplied: Set<IdentityRecord>?

    public init(source: IdentitySource, store: IdentityStoreClient, clearPolicy: IdentityClearPolicy = .onSignOutOnly) {
        self.source = source
        self.store = store
        self.clearPolicy = clearPolicy
    }

    public func handle(_ trigger: IdentitySyncTrigger) async -> IdentitySyncOutcome {
        switch IdentitySyncPlan.action(for: trigger, policy: clearPolicy) {
        case .none:
            return .skipped("policy keeps the identities on \(trigger.rawValue)")
        case .clear:
            do {
                try await store.removeAll()
                lastApplied = nil
                return .cleared
            } catch {
                // The store may still hold names the account no longer should show. Say so; do not pretend.
                lastApplied = nil
                return .failed("clear did not complete")
            }
        case .replace:
            guard await store.isEnabled() else { return .skipped("extension is switched off") }
            let records: [IdentityRecord]
            do {
                records = try await source.identities()
            } catch {
                return .skipped("source cannot be read")
            }
            let set = Set(records)
            if set == lastApplied { return .unchanged }
            do {
                try await store.replaceAll(records)
                lastApplied = set
                return .replaced(count: records.count)
            } catch {
                lastApplied = nil
                return .failed("replace did not complete")
            }
        }
    }

    /// Removes one identity the extension could not fill because the vault no longer holds it.
    public func forget(_ record: IdentityRecord) async {
        do {
            try await store.remove([record])
            lastApplied = nil
        } catch {
            // The next replace corrects the store; a stale entry only fails closed meanwhile.
        }
    }
}
