import Foundation
import LocalAuthentication
import RightKitCredentials
import RightPassProviderCore
import Security

// The Account Root Key of the vault copy, kept in the Keychain behind the owner's biometry, and the one place a fill's
// user verification happens on the vault-copy path: reading the key IS the verification, in this request, with a context
// that cannot be reused from an earlier one.
//
// Keychain access goes through RightKitCredentials (os-credential-store), not through SecItem calls written here.

/// How well the stored key is bound to the person's biometry.
public enum RootKeyProtection: Int, Comparable, Sendable {
    /// What RightKitCredentials offers today: the item carries `.userPresence` (biometry or the device passcode) and this
    /// store evaluates a biometrics-only policy first and hands that authenticated context to the Keychain read. A person
    /// without Face ID or Touch ID cannot use it, and the Keychain itself would still release the item to the passcode if
    /// another code path asked.
    case userPresenceWithBiometricGate = 1
    /// The item is created with `SecAccessControlCreateWithFlags(..., .biometryCurrentSet, ...)`: only the enrolled
    /// fingers or face open it, and a change of the enrolled set invalidates it.
    case biometryCurrentSet = 2

    public static func < (lhs: RootKeyProtection, rhs: RootKeyProtection) -> Bool { lhs.rawValue < rhs.rawValue }
}

public protocol RootKeyStore: Sendable {
    var protection: RootKeyProtection { get }
    /// Stores (or replaces) the 32-byte root key.
    func store(_ key: Data) throws
    /// Verifies the person with biometry NOW and returns the key. A fresh context per call: nothing is reused.
    func read(reason: String) async throws -> Data
    /// Whether the item exists, decided without a prompt.
    func exists() -> Bool
    func remove() throws
}

public struct RightKitRootKeyStore: RootKeyStore {
    private let secrets: SecretsStore
    private let account: String

    /// SEAM(rightkit-credentials): `SecretsStore.set(_:_:requiringPresence:)` can only attach `.userPresence`. Ask the
    /// RightKitCredentials owner for a `.biometryCurrentSet` requirement on `SecretsPresenceAccessibility`'s sibling and
    /// return `.biometryCurrentSet` here when it exists. Writing the `SecAccessControl` and `SecItemAdd` here instead would
    /// duplicate the os-credential-store owner, which the ownership scanner flags.
    public let protection: RootKeyProtection = .userPresenceWithBiometricGate

    public init(configuration: ProviderConfiguration) throws {
        // `.deny`: when a guard variable trips, every call throws. The in-memory fallback must never stand in for the
        // Keychain here: a key that vanishes with the process would look like "not enrolled" and hide a misconfiguration.
        let store = try SecretsStore(
            namespace: configuration.rootKeyNamespace,
            accessGroup: configuration.keychainAccessGroup,
            guardMode: .deny
        )
        guard store.isDurable else { throw ProviderError.failed("the Keychain is not available") }
        self.secrets = store
        self.account = configuration.rootKeyAccount
    }

    public func store(_ key: Data) throws {
        guard key.count == 32 else { throw ProviderError.failed("the root key is not 32 bytes") }
        do {
            try secrets.set(account, key, requiringPresence: true, accessibility: .whenPasscodeSetThisDeviceOnly)
        } catch {
            throw ProviderError.failed("the root key could not be stored")
        }
    }

    public func read(reason: String) async throws -> Data {
        let context = OwnerKey.makeContext(reason: reason, reuseDuration: 0)
        let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
        var probe: NSError?
        guard context.canEvaluatePolicy(policy, error: &probe) else { throw ProviderError.verificationFailed }
        do {
            guard try await context.evaluatePolicy(policy, localizedReason: reason) else {
                throw ProviderError.verificationFailed
            }
        } catch let failure as LAError {
            switch failure.code {
            case .userCancel, .appCancel, .systemCancel: throw ProviderError.userCancelled
            default: throw ProviderError.verificationFailed
            }
        }
        do {
            guard let key = try secrets.get(account, context: context), key.count == 32 else {
                throw ProviderError.needsApp(.notEnrolled)
            }
            return key
        } catch let failure as SecretsError {
            if case .keychain(let status) = failure {
                if status == errSecUserCanceled { throw ProviderError.userCancelled }
                // An item made with `.biometryCurrentSet` answers like this once the enrolled biometry changed.
                if status == errSecAuthFailed { throw ProviderError.needsApp(.biometricsChanged) }
            }
            throw ProviderError.failed("the root key could not be read")
        }
    }

    public func exists() -> Bool {
        (try? secrets.exists(account)) ?? false
    }

    public func remove() throws {
        do {
            _ = try secrets.delete(account)
        } catch {
            throw ProviderError.failed("the root key could not be removed")
        }
    }
}

/// `UserVerifier` over LocalAuthentication, for the engine path (the engine takes the verification as a fact): Touch ID or
/// Face ID, or on a Mac the account password.
public struct LocalAuthenticationVerifier: UserVerifier {
    public init() {}

    public func verify(reason: String) async throws {
        switch await UserVerification.verify(reason: reason, biometricsOnly: false) {
        case .verified: return
        case .cancelled: throw ProviderError.userCancelled
        case .failed, .unavailable: throw ProviderError.verificationFailed
        }
    }
}
