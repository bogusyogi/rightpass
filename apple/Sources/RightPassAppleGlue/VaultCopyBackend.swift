import CRightPassApple
import Foundation
import RightPassProviderCore

// The vault-copy path: the extension opens the sealed vault file in the App Group container with the root key, through
// the C ABI of crates/apple-ffi (rightkit-password-vault and rightkit-passkeys linked as a static library). It works cold,
// with no engine. Every call opens the vault, does one thing and closes it: nothing stays resident in an extension that has
// a small memory limit, and no key outlives the request that verified the person.

enum VaultCopyFFI {
    /// Refuses to run against a library built for another ABI.
    static func checkABI() throws {
        guard rpa_abi_version() == Int32(RPA_ABI_VERSION) else { throw ProviderError.failed("vault library version") }
    }

    static func open(path: String, key: Data) throws -> OpaquePointer {
        var handle: OpaquePointer?
        let status: Int32 = key.withUnsafeBytes { raw in
            let base = raw.bindMemory(to: UInt8.self).baseAddress
            return path.withCString { rpa_vault_open($0, base, raw.count, &handle) }
        }
        guard status == 0, let handle else { throw VaultCopyStatus.providerError(status) }
        return handle
    }

    /// Copies a returned buffer out and has Rust zero and free it.
    static func take(_ buffer: inout RpaBuffer) -> Data {
        defer { rpa_buffer_free(&buffer) }
        guard let bytes = buffer.data, buffer.len > 0 else { return Data() }
        return Data(bytes: bytes, count: buffer.len)
    }

    static func identities(_ handle: OpaquePointer) throws -> VaultIdentities {
        var out = RpaBuffer(data: nil, len: 0)
        let status = rpa_vault_identities(handle, &out)
        var json = take(&out)
        defer { json.resetBytes(in: 0..<json.count) }
        guard status == 0 else { throw VaultCopyStatus.providerError(status) }
        return try VaultIdentities.decode(json)
    }
}

/// The identities of the vault copy for the host app's sync, given a key the app already holds (it just unlocked the vault).
/// No biometric prompt here: the host chooses when to call it. It cannot sign or fill; only the backend below can.
public struct VaultCopyIdentitySource: IdentitySource {
    private let vaultURL: URL
    private let rootKey: @Sendable () async throws -> Data

    public init(vaultURL: URL, rootKey: @escaping @Sendable () async throws -> Data) {
        self.vaultURL = vaultURL
        self.rootKey = rootKey
    }

    public func identities() async throws -> [IdentityRecord] {
        try VaultCopyFFI.checkABI()
        guard FileManager.default.fileExists(atPath: vaultURL.path) else { throw ProviderError.needsApp(.notEnrolled) }
        var key = try await rootKey()
        defer { key.resetBytes(in: 0..<key.count) }
        let handle = try VaultCopyFFI.open(path: vaultURL.path, key: key)
        defer { rpa_vault_close(handle) }
        return IdentityRecord.records(from: try VaultCopyFFI.identities(handle))
    }
}

public struct VaultCopyBackend: CredentialBackend {
    private let vaultURL: URL
    private let rootKeys: RootKeyStore

    public init(vaultURL: URL, rootKeys: RootKeyStore) {
        self.vaultURL = vaultURL
        self.rootKeys = rootKeys
    }

    /// Opens the vault after the person was verified by the biometric read of the root key, runs `body`, and closes it.
    /// Nothing is prompted when there is nothing to open.
    private func withVault<T>(reason: String, _ body: (OpaquePointer) throws -> T) async throws -> T {
        try VaultCopyFFI.checkABI()
        guard FileManager.default.fileExists(atPath: vaultURL.path), rootKeys.exists() else {
            throw ProviderError.needsApp(.notEnrolled)
        }
        // The verification of the person for THIS request. `user_verified` below is only ever 1 on this path.
        var key = try await rootKeys.read(reason: reason)
        defer { key.resetBytes(in: 0..<key.count) }
        let handle = try VaultCopyFFI.open(path: vaultURL.path, key: key)
        defer { rpa_vault_close(handle) }
        return try body(handle)
    }

    public func fillPassword(_ request: PasswordFillRequest) async throws -> PasswordFill {
        try await withVault(reason: "Fill your password") { handle in
            var out = RpaBuffer(data: nil, len: 0)
            let status: Int32 = request.recordID.withCString { record in
                request.serviceURL.withCString { service in
                    if let user = request.expectedUser {
                        return user.withCString { rpa_password_fill(handle, record, service, $0, &out) }
                    }
                    return rpa_password_fill(handle, record, service, nil, &out)
                }
            }
            var json = VaultCopyFFI.take(&out)
            defer { json.resetBytes(in: 0..<json.count) }
            guard status == 0 else { throw VaultCopyStatus.providerError(status) }
            struct Answer: Decodable { let user: String; let password: String }
            guard let answer = try? JSONDecoder().decode(Answer.self, from: json) else {
                throw ProviderError.refused("the vault's answer is not understood")
            }
            return PasswordFill(user: answer.user, password: answer.password)
        }
    }

    public func assertPasskey(_ request: PasskeyAssertRequest) async throws -> PasskeyAssertion {
        try await withVault(reason: "Sign in with a passkey for \(request.rpID)") { handle in
            var out = RpaBuffer(data: nil, len: 0)
            let status: Int32 = request.rpID.withCString { rp in
                request.clientDataHash.withUnsafeBytes { hash in
                    request.credentialID.withUnsafeBytes { credential in
                        var asked = RpaAssertRequest(
                            rp_id: rp,
                            client_data_hash: hash.bindMemory(to: UInt8.self).baseAddress,
                            client_data_hash_len: hash.count,
                            credential_id: credential.bindMemory(to: UInt8.self).baseAddress,
                            credential_id_len: credential.count,
                            user_verified: 1
                        )
                        return rpa_passkey_assert(handle, &asked, &out)
                    }
                }
            }
            let json = VaultCopyFFI.take(&out)
            guard status == 0 else { throw VaultCopyStatus.providerError(status) }
            struct Answer: Decodable {
                let credential_id: String
                let authenticator_data: String
                let signature: String
                let user_handle: String
            }
            guard let answer = try? JSONDecoder().decode(Answer.self, from: json),
                  let id = Base64URL.decode(answer.credential_id),
                  let data = Base64URL.decode(answer.authenticator_data),
                  let signature = Base64URL.decode(answer.signature),
                  let handleBytes = Base64URL.decode(answer.user_handle)
            else { throw ProviderError.refused("the vault's answer is not understood") }
            return PasskeyAssertion(credentialID: id, authenticatorData: data, signature: signature, userHandle: handleBytes)
        }
    }

    public func registerPasskey(_ request: PasskeyRegistrationRequest) async throws -> PasskeyRegistration {
        // A new passkey is a write to the vault, and the vault has one writer. On iOS that is the app (it also syncs); a
        // second writer in the extension would lose updates to a stale copy. See apple/README.md.
        throw ProviderError.needsApp(.registrationOnThisPath)
    }

    public func passwordCandidates(forServiceURLs serviceURLs: [String]) async throws -> [PasswordIdentityRecord] {
        let wanted = Set(serviceURLs.compactMap(ServiceOrigin.normalize))
        guard !wanted.isEmpty else { return [] }
        return try await withVault(reason: "Choose a login to fill") { handle in
            // Display filter only. The vault compares the exact origin again when the chosen login is filled.
            try VaultCopyFFI.identities(handle).passwords.filter { login in
                login.origins.contains { wanted.contains($0) }
            }
        }
    }
}
