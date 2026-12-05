import Foundation

// macOS: the extension asks the running RightPass engine, the one holder of the vault keys, over the same
// `rightpass-passkey` service the Windows provider uses (crates/engine/src/passkey.rs, wire contract in
// crates/win-passkey/src/engine.rs). The extension holds no key and no passkey on this path.
//
// What this path covers today: passkey assertion and creation. The service has no password method and `vault.passkey.list`
// withholds the user handle by design, so passwords and the identity listing on a Mac come from the vault copy
// (`FallbackBackend`), until the engine gains methods for them. See apple/README.md, "Decisions for the integration owner".

/// The connection to the engine's passkey service. SEAM: the concrete transport is the glue's `EngineClientTransport`
/// over RightKitSwift's `AttachedEngine` (a verified Unix-socket client of a `rightkit-daemon` service), and two things
/// about it cannot be settled without a Mac: whether `AttachedEngine` can attach to the `rightpass-passkey` service's
/// discovery record, and whether the sandboxed extension may reach the socket at all (README, "What must be verified").
public protocol PasskeyEngineTransport: Sendable {
    /// One request/response. `params` is a JSON object; the answer is the JSON `result` object. Throws
    /// `EngineTransportFailure` for anything that is not an answer.
    func call(method: String, params: Data) async throws -> Data
}

public enum EngineTransportFailure: Error, Equatable, Sendable {
    /// The engine answered with an error frame carrying this stable code.
    case service(code: String)
    /// Nothing is listening, or the connection closed.
    case unreachable
    /// Something answered that is not the engine executable (the verified connect refused it). Nothing was sent.
    case hostNotVerified
}

public struct EnginePasskeyBackend: CredentialBackend {
    public static let methodStatus = "vault.passkey.status"
    public static let methodCreate = "vault.passkey.create"
    public static let methodGet = "vault.passkey.get"
    /// The only proof this provider ever sends: the person was verified for this operation.
    static let proofVerification = "verification"

    private let transport: PasskeyEngineTransport
    private let verifier: UserVerifier

    public init(transport: PasskeyEngineTransport, verifier: UserVerifier) {
        self.transport = transport
        self.verifier = verifier
    }

    /// Whether the engine is running and its vault is unlocked. Any failure is "no".
    public func isUnlocked() async -> Bool {
        guard let answer = try? await transport.call(method: Self.methodStatus, params: Data("null".utf8)),
              let object = try? JSONSerialization.jsonObject(with: answer) as? [String: Any]
        else { return false }
        return object["unlocked"] as? Bool == true
    }

    public func fillPassword(_ request: PasswordFillRequest) async throws -> PasswordFill {
        // SEAM(engine): no password method on the rightpass-passkey service. The fallback backend serves it.
        throw ProviderError.unavailable
    }

    public func passwordCandidates(forServiceURLs serviceURLs: [String]) async throws -> [PasswordIdentityRecord] {
        throw ProviderError.unavailable
    }

    public func assertPasskey(_ request: PasskeyAssertRequest) async throws -> PasskeyAssertion {
        guard request.clientDataHash.count == 32, !request.credentialID.isEmpty else {
            throw ProviderError.refused("malformed passkey request")
        }
        // Ask whether the engine can answer before the person is prompted: a prompt followed by "engine locked" would be
        // followed by a second prompt on the fallback path.
        guard await isUnlocked() else { throw ProviderError.unavailable }
        // The engine takes the verification as a fact, so the person is verified first and only then asked.
        try await verifier.verify(reason: "Sign in with a passkey for \(request.rpID)")
        let params: [String: Any] = [
            "rp_id": request.rpID,
            "client_data_hash": Base64URL.encode(request.clientDataHash),
            "allow": [String](),
            "credential_id": Base64URL.encode(request.credentialID),
            "user_proof": Self.proofVerification,
            "transaction_id": Self.transactionID(),
        ]
        let answer = try await call(Self.methodGet, params)
        guard let credentialID = Self.binary(answer, "credential_id"),
              let authenticatorData = Self.binary(answer, "authenticator_data"),
              let signature = Self.binary(answer, "signature")
        else { throw ProviderError.refused("the engine's answer is incomplete") }
        // The engine omits the user handle when an allow list is given; this request sends none, so it is present. If it is
        // not, fall back to the identity's own handle, which `VerifiedBackend` then compares with the request's.
        let userHandle = Self.binary(answer, "user_handle") ?? request.expectedUserHandle ?? Data()
        return PasskeyAssertion(credentialID: credentialID, authenticatorData: authenticatorData,
                                signature: signature, userHandle: userHandle)
    }

    public func registerPasskey(_ request: PasskeyRegistrationRequest) async throws -> PasskeyRegistration {
        guard request.supportedAlgorithms.isEmpty || request.supportedAlgorithms.contains(-7) else {
            throw ProviderError.refused("relying party does not accept ES256")
        }
        guard await isUnlocked() else { throw ProviderError.unavailable }
        try await verifier.verify(reason: "Create a passkey for \(request.rpID)")
        let params: [String: Any] = [
            "rp_id": request.rpID,
            "client_data_hash": Base64URL.encode(request.clientDataHash),
            "user": [
                "id": Base64URL.encode(request.userHandle),
                "name": request.userName,
                "display_name": request.userName,
            ] as [String: Any],
            // The engine refuses an empty list; ES256 is the one algorithm the core supports.
            "algorithms": [-7],
            // SEAM(api): the request's exclude list. `ASPasskeyCredentialRequest` is not known to carry one on iOS 17 and
            // macOS 14, so none is sent; the core still refuses a duplicate it finds in its own vault.
            "exclude": [String](),
            "user_proof": Self.proofVerification,
            "transaction_id": Self.transactionID(),
        ]
        let answer = try await call(Self.methodCreate, params)
        guard let credentialID = Self.binary(answer, "credential_id"),
              let authenticatorData = Self.binary(answer, "authenticator_data")
        else { throw ProviderError.refused("the engine's answer is incomplete") }
        let registration = PasskeyRegistration(
            credentialID: credentialID,
            attestationObject: AttestationObject.none(authenticatorData: authenticatorData)
        )
        try AssertionCheck.verify(registration, authenticatorData: authenticatorData, for: request)
        return registration
    }

    // MARK: Wire

    private func call(_ method: String, _ params: [String: Any]) async throws -> [String: Any] {
        guard JSONSerialization.isValidJSONObject(params),
              let body = try? JSONSerialization.data(withJSONObject: params)
        else { throw ProviderError.failed("request is not JSON") }
        do {
            let answer = try await transport.call(method: method, params: body)
            guard let object = try JSONSerialization.jsonObject(with: answer) as? [String: Any] else {
                throw ProviderError.refused("the engine's answer is not an object")
            }
            return object
        } catch let failure as EngineTransportFailure {
            throw Self.classify(failure)
        } catch let error as ProviderError {
            throw error
        } catch {
            throw ProviderError.refused("the engine's answer is not JSON")
        }
    }

    /// The engine's error codes as the provider sees them (the same table as the Windows provider's `classify`).
    /// `locked` and an unreachable engine are "this path cannot answer": another path may. Everything else is a refusal.
    static func classify(_ failure: EngineTransportFailure) -> ProviderError {
        switch failure {
        case .unreachable:
            return .unavailable
        case .hostNotVerified:
            return .refused("the process that answered is not the RightPass engine")
        case .service(let code):
            switch code {
            case "locked", "no_vault", "service_unavailable", "connection_closed", "request_timeout":
                return .unavailable
            case "no_credential":
                return .recordNotFound
            default:
                // denied, forbidden, request_not_allowed, unauthenticated, invalid, credential_excluded,
                // unsupported_algorithm and anything unknown.
                return .refused(code)
            }
        }
    }

    private static func binary(_ object: [String: Any], _ key: String) -> Data? {
        guard let text = object[key] as? String else { return nil }
        return Base64URL.decode(text)
    }

    private static func transactionID() -> String {
        UUID().uuidString.lowercased().replacingOccurrences(of: "-", with: "")
    }
}

/// Tries `primary`; when it says it cannot answer (`ProviderError.unavailable`), asks `fallback`. A refusal, a stale record
/// or a person's cancellation is final: it is never retried on another path, so a "no" cannot be shopped around.
public struct FallbackBackend: CredentialBackend {
    private let primary: CredentialBackend
    private let fallback: CredentialBackend

    public init(primary: CredentialBackend, fallback: CredentialBackend) {
        self.primary = primary
        self.fallback = fallback
    }

    private func attempt<T>(_ first: () async throws -> T, _ second: () async throws -> T) async throws -> T {
        do {
            return try await first()
        } catch let error as ProviderError where error.allowsFallback {
            return try await second()
        }
    }

    public func fillPassword(_ request: PasswordFillRequest) async throws -> PasswordFill {
        try await attempt({ try await primary.fillPassword(request) }, { try await fallback.fillPassword(request) })
    }

    public func assertPasskey(_ request: PasskeyAssertRequest) async throws -> PasskeyAssertion {
        try await attempt({ try await primary.assertPasskey(request) }, { try await fallback.assertPasskey(request) })
    }

    public func registerPasskey(_ request: PasskeyRegistrationRequest) async throws -> PasskeyRegistration {
        try await attempt({ try await primary.registerPasskey(request) }, { try await fallback.registerPasskey(request) })
    }

    public func passwordCandidates(forServiceURLs serviceURLs: [String]) async throws -> [PasswordIdentityRecord] {
        try await attempt({ try await primary.passwordCandidates(forServiceURLs: serviceURLs) },
                          { try await fallback.passwordCandidates(forServiceURLs: serviceURLs) })
    }
}
