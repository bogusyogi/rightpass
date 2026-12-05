import Foundation

/// Everything that names this app's identity on the device. Every value here is a PLACEHOLDER: replace the team id, the
/// bundle ids and the group ids with the real ones, and keep them identical to the entitlement files in `apple/App` and
/// `apple/Extension`. A mismatch fails closed (the extension cannot open the container or read the Keychain item).
public struct ProviderConfiguration: Sendable {
    /// The App Group the host app and the extension share. iOS: `group.<bundle prefix>`. macOS: the team id prefixed form.
    public var appGroupID: String
    /// The Keychain access group of the root-key item: `<TEAMID>.<shared group name>`, the resolved form of
    /// `$(AppIdentifierPrefix)<shared group name>` in the `keychain-access-groups` entitlement.
    public var keychainAccessGroup: String
    /// Keychain service name of the root-key item.
    public var rootKeyNamespace: String
    /// Keychain account name of the root-key item.
    public var rootKeyAccount: String
    /// File name of the sealed vault copy inside the App Group container.
    public var vaultFileName: String
    public var identityClearPolicy: IdentityClearPolicy

    public init(appGroupID: String, keychainAccessGroup: String, rootKeyNamespace: String, rootKeyAccount: String,
                vaultFileName: String, identityClearPolicy: IdentityClearPolicy = .onSignOutOnly) {
        self.appGroupID = appGroupID
        self.keychainAccessGroup = keychainAccessGroup
        self.rootKeyNamespace = rootKeyNamespace
        self.rootKeyAccount = rootKeyAccount
        self.vaultFileName = vaultFileName
        self.identityClearPolicy = identityClearPolicy
    }

    /// Synthetic values. Not usable on a device until replaced.
    public static let placeholder = ProviderConfiguration(
        // macOS group ids are prefixed with the team id; iOS ones are `group.` ids (see the entitlement templates).
        appGroupID: platformGroupID,
        keychainAccessGroup: "TEAMID1234.com.example.rightpass.shared",
        rootKeyNamespace: "com.example.rightpass.autofill",
        rootKeyAccount: "vault-root-key",
        vaultFileName: "autofill-vault.rpv"
    )

    private static var platformGroupID: String {
        #if os(macOS)
        return "TEAMID1234.group.com.example.rightpass"
        #else
        return "group.com.example.rightpass"
        #endif
    }

    /// The vault copy inside the App Group container, or nil when the container is not available (the entitlement or the
    /// group id is wrong). Never falls back to another directory: a copy outside the group would not be the one the app wrote.
    public func vaultFileURL() -> URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID)?
            .appendingPathComponent(vaultFileName, isDirectory: false)
    }
}

/// How a request's service (a domain or a URL the system names) becomes the exact origin the vault compares.
public enum ServiceOrigin {
    /// `https://host` or `https://host:port`, lower-case; nil for anything that is not an https URL with a host and no
    /// user-info. Path, query and fragment are dropped, as the vault's own origin parser does.
    public static func normalize(_ url: String) -> String? {
        guard let parts = URLComponents(string: url), parts.scheme?.lowercased() == "https",
              let host = parts.host?.lowercased(), !host.isEmpty, parts.user == nil, parts.password == nil
        else { return nil }
        if let port = parts.port, port != 443 { return "https://\(host):\(port)" }
        return "https://\(host)"
    }
}

/// The C ABI's status codes (`rightpass_apple.h`) as provider errors. Pure, so the table is tested without the library.
public enum VaultCopyStatus {
    public static func providerError(_ code: Int32) -> ProviderError {
        switch code {
        case 2: return .needsApp(.notEnrolled)                 // RPA_NOT_FOUND: no vault file
        case 3, 5: return .needsApp(.vaultKeyMismatch)         // RPA_UNLOCK_FAILED, RPA_VAULT_FORMAT
        case 6, 9: return .recordNotFound                      // RPA_NO_RECORD, RPA_NO_CREDENTIAL
        case 7: return .refused("the saved origins do not include this service")
        case 8: return .refused("the user name differs from the identity's")
        case 10: return .refused("the passkey core refused the request")
        case 11: return .refused("this passkey is device-bound and cannot be signed from the vault copy")
        case 12: return .refused("the person was not verified for this request")
        case 1, 4: return .failed("the request was not valid")
        default: return .failed("the vault library failed")
        }
    }
}
