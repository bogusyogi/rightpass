import Foundation
import RightKitEngineClient
import RightPassProviderCore

// macOS: `PasskeyEngineTransport` over RightKitSwift's `EngineClient` (for the engine: `AttachedEngine`, a verified
// Unix-socket client of a resident `rightkit-daemon` service). This adapter only carries bytes and maps the error frame's
// code; whether `AttachedEngine` can attach to the `rightpass-passkey` service, and whether a sandboxed extension may reach
// its socket, are SEAMS that need a Mac (apple/README.md, "What must be verified on real devices").

public struct EngineClientTransport: PasskeyEngineTransport {
    private let client: any EngineClient
    private let timeout: Duration

    public init(client: any EngineClient, timeout: Duration = .seconds(30)) {
        self.client = client
        self.timeout = timeout
    }

    public func call(method: String, params: Data) async throws -> Data {
        do {
            return try await client.call(method, params: params, timeout: timeout, onEvent: nil)
        } catch let error as EngineError {
            // `engine_unavailable` is RightKitEngineClient's "nothing to talk to". Every other code is the service's own.
            if error.code == "engine_unavailable" { throw EngineTransportFailure.unreachable }
            if error.code == "host_identity" { throw EngineTransportFailure.hostNotVerified }
            throw EngineTransportFailure.service(code: error.code)
        } catch is CancellationError {
            throw ProviderError.userCancelled
        } catch {
            throw EngineTransportFailure.unreachable
        }
    }
}

#if os(macOS)
public enum MacEngineConnection {
    /// The engine's passkey service as an `AttachedEngine`.
    ///
    /// SEAM, every argument marked here is an assumption to confirm: `stateDirectory` is where the engine writes its
    /// discovery record; `engineExecutable` is the `rightpass-engine` binary the verified connect must find on the other
    /// end; `eventsPollMethod` is required by the initializer and is unused here (this client never subscribes), so any
    /// stable string will do. The app label `rp-passkey` is the engine's (`rightpass_protocol::PASSKEY_APP`).
    public static func makeAttachedEngine(stateDirectory: URL, engineExecutable: URL) -> AttachedEngine {
        AttachedEngine(
            stateDirectory: stateDirectory,
            expectedExecutables: [engineExecutable],
            app: "rp-passkey",
            engineName: "rightpass-engine",
            eventsPollMethod: "events.poll"
        )
    }
}
#endif
