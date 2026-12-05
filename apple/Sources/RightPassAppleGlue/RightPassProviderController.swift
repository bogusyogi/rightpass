#if canImport(AuthenticationServices)
import AuthenticationServices
import Foundation
import RightPassProviderCore
import SwiftUI
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

// The principal class of the credential provider extension, shared by the iOS and macOS targets. It maps the system's
// requests onto a `CredentialBackend`, and maps what the backend answers (or refuses) back onto the system.
//
// Rules it keeps:
//  * Every fill needs a fresh verification of the person, which needs UI, so the "without user interaction" entry point
//    always answers `userInteractionRequired` and the interactive one does the work.
//  * The backend it uses is always wrapped in `VerifiedBackend`: no answer reaches the system unchecked.
//  * One request at a time. A second one is refused, not queued.
//  * A stale identity (the vault no longer holds the record) is removed from the system store and reported as
//    `credentialIdentityNotFound`.
//
// API confidence is listed in apple/README.md. The overrides below are the ones RightKitSwift's own
// `RightKitCredentialProviderController` also uses (iOS 17 / macOS 14): `provideCredentialWithoutUserInteraction(for:)`,
// `prepareInterfaceToProvideCredential(for:)`, `prepareInterface(forPasskeyRegistration:)`; plus the iOS 12 list entry
// point `prepareCredentialList(for:)`.

/// What the subclass hands the controller: the backend, and the sync coordinator used to forget a stale identity.
public struct ProviderEnvironment {
    public let backend: CredentialBackend
    public let identitySync: IdentitySyncCoordinator?

    public init(backend: CredentialBackend, identitySync: IdentitySyncCoordinator?) {
        self.backend = backend
        self.identitySync = identitySync
    }
}

@available(iOS 17.0, macOS 14.0, *)
open class RightPassProviderController: ASCredentialProviderViewController {
    /// Builds the backend for this device and platform. nil means "not configured": every request is cancelled.
    open func makeEnvironment() -> ProviderEnvironment? { nil }

    private var environment: ProviderEnvironment?
    private var busy = false

    // MARK: Requests

    open override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        cancel(.userInteractionRequired)
    }

    open override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        showStatus("Verifying…")
        if let request = credentialRequest as? ASPasskeyCredentialRequest,
           let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity {
            assertPasskey(request: request, identity: identity)
        } else if let identity = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity {
            fill(identity: identity)
        } else {
            cancel(.failed)
        }
    }

    open override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        showStatus("Verifying…")
        let urls = serviceIdentifiers.map { Self.serviceURL(of: $0) }
        run(stale: nil) { backend in
            let candidates = try await backend.passwordCandidates(forServiceURLs: urls)
            guard !candidates.isEmpty else { throw ProviderError.recordNotFound }
            await MainActor.run { self.presentCandidates(candidates, serviceURLs: urls) }
        }
    }

    open override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        showStatus("Creating passkey…")
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            cancel(.failed)
            return
        }
        let asked = PasskeyRegistrationRequest(
            rpID: identity.relyingPartyIdentifier,
            clientDataHash: request.clientDataHash,
            userName: identity.userName,
            userHandle: identity.userHandle,
            // `ASCOSEAlgorithmIdentifier` is a typed enum over an integer; `rawValue` is the COSE number (ES256 is -7).
            supportedAlgorithms: request.supportedAlgorithms.map { $0.rawValue }
        )
        run(stale: nil) { backend in
            let made = try await backend.registerPasskey(asked)
            let credential = ASPasskeyRegistrationCredential(
                relyingParty: asked.rpID,
                clientDataHash: asked.clientDataHash,
                credentialID: made.credentialID,
                attestationObject: made.attestationObject
            )
            await self.extensionContext.completeRegistrationRequest(using: credential)
        }
    }

    // MARK: Fills

    private func assertPasskey(request: ASPasskeyCredentialRequest, identity: ASPasskeyCredentialIdentity) {
        let asked = PasskeyAssertRequest(
            rpID: identity.relyingPartyIdentifier,
            clientDataHash: request.clientDataHash,
            credentialID: identity.credentialID,
            expectedUserHandle: identity.userHandle
        )
        let stale = IdentityRecord.passkey(
            recordID: identity.recordIdentifier ?? "",
            rpID: identity.relyingPartyIdentifier,
            userName: identity.userName,
            credentialID: identity.credentialID,
            userHandle: identity.userHandle
        )
        run(stale: stale) { backend in
            let answer = try await backend.assertPasskey(asked)
            let credential = ASPasskeyAssertionCredential(
                userHandle: answer.userHandle,
                relyingParty: asked.rpID,
                signature: answer.signature,
                clientDataHash: asked.clientDataHash,
                authenticatorData: answer.authenticatorData,
                credentialID: answer.credentialID
            )
            await self.extensionContext.completeAssertionRequest(using: credential)
        }
    }

    private func fill(identity: ASPasswordCredentialIdentity) {
        guard let recordID = identity.recordIdentifier else {
            cancel(.credentialIdentityNotFound)
            return
        }
        let url = Self.serviceURL(of: identity.serviceIdentifier)
        let asked = PasswordFillRequest(recordID: recordID, serviceURL: url, expectedUser: identity.user)
        let service = ServiceIdentifierValue(
            kind: identity.serviceIdentifier.type == .domain ? .domain : .url,
            identifier: identity.serviceIdentifier.identifier
        )
        let stale = IdentityRecord.password(recordID: recordID, service: service, user: identity.user)
        complete(password: asked, stale: stale)
    }

    private func complete(password asked: PasswordFillRequest, stale: IdentityRecord?) {
        run(stale: stale) { backend in
            let answer = try await backend.fillPassword(asked)
            let credential = ASPasswordCredential(user: answer.user, password: answer.password)
            self.extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
        }
    }

    // MARK: Plumbing

    /// The exact URL a system service identifier stands for: a domain is `https://<domain>`, a URL is itself.
    static func serviceURL(of identifier: ASCredentialServiceIdentifier) -> String {
        ServiceIdentifierValue(
            kind: identifier.type == .domain ? .domain : .url,
            identifier: identifier.identifier
        ).expectedURL
    }

    private func run(stale: IdentityRecord?, _ work: @escaping (CredentialBackend) async throws -> Void) {
        guard !busy else {
            cancel(.failed)
            return
        }
        if environment == nil { environment = makeEnvironment() }
        guard let environment else {
            cancel(.failed)
            return
        }
        busy = true
        let backend = VerifiedBackend(environment.backend)
        Task { @MainActor in
            defer { self.busy = false }
            do {
                try await work(backend)
            } catch {
                await self.fail(error, stale: stale, sync: environment.identitySync)
            }
        }
    }

    @MainActor
    private func fail(_ error: Error, stale: IdentityRecord?, sync: IdentitySyncCoordinator?) async {
        switch error as? ProviderError {
        case .userCancelled?:
            cancel(.userCanceled)
        case .recordNotFound?:
            if let stale, let sync { await sync.forget(stale) }
            cancel(.credentialIdentityNotFound)
        case .needsApp(let reason)?:
            presentNeedsApp(reason)
        default:
            // A refusal, a verification that failed, an unreachable engine: the system gets a plain failure and no detail.
            cancel(.failed)
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    // MARK: Interface

    private func presentCandidates(_ candidates: [PasswordIdentityRecord], serviceURLs: [String]) {
        let origins = serviceURLs.compactMap(ServiceOrigin.normalize)
        embed(CandidateListView(
            candidates: candidates,
            onSelect: { [weak self] chosen in
                guard let self else { return }
                // The service the chosen login is saved for among the ones the system asked about. The vault compares the
                // exact origin again before releasing the password.
                guard let origin = origins.first(where: { chosen.origins.contains($0) }) else {
                    self.cancel(.credentialIdentityNotFound)
                    return
                }
                self.showStatus("Verifying…")
                self.complete(
                    password: PasswordFillRequest(recordID: chosen.recordID, serviceURL: origin, expectedUser: chosen.user),
                    stale: nil
                )
            },
            onCancel: { [weak self] in self?.cancel(.userCanceled) }
        ))
    }

    private func presentNeedsApp(_ reason: NeedsAppReason) {
        embed(MessageView(
            message: Self.message(for: reason),
            close: { [weak self] in self?.cancel(.userCanceled) }
        ))
    }

    static func message(for reason: NeedsAppReason) -> String {
        switch reason {
        case .notEnrolled: return "Open RightPass and turn on AutoFill."
        case .vaultKeyMismatch, .biometricsChanged: return "Open RightPass and unlock it once to keep using AutoFill."
        case .engineUnavailable: return "Open RightPass and unlock it."
        case .registrationOnThisPath: return "Create this passkey in the RightPass app."
        }
    }

    private func showStatus(_ text: String) {
        embed(MessageView(message: text, close: nil))
    }

    private var hosted: [AnyObject] = []

    private func embed<Content: View>(_ content: Content) {
        for old in hosted {
            #if canImport(UIKit)
            if let controller = old as? UIViewController {
                controller.willMove(toParent: nil)
                controller.view.removeFromSuperview()
                controller.removeFromParent()
            }
            #elseif canImport(AppKit)
            if let controller = old as? NSViewController {
                controller.view.removeFromSuperview()
                controller.removeFromParent()
            }
            #endif
        }
        hosted.removeAll()
        #if canImport(UIKit)
        let host = UIHostingController(rootView: content)
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(host.view)
        host.didMove(toParent: self)
        hosted.append(host)
        #elseif canImport(AppKit)
        preferredContentSize = NSSize(width: 360, height: 240)
        let host = NSHostingController(rootView: content)
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.width, .height]
        view.addSubview(host.view)
        hosted.append(host)
        #endif
    }
}

struct MessageView: View {
    let message: String
    let close: (() -> Void)?

    var body: some View {
        VStack(spacing: 16) {
            Text(message).multilineTextAlignment(.center)
            if let close { Button("Close", action: close) } else { ProgressView() }
        }
        .padding(24)
    }
}

struct CandidateListView: View {
    let candidates: [PasswordIdentityRecord]
    let onSelect: (PasswordIdentityRecord) -> Void
    let onCancel: () -> Void

    var body: some View {
        VStack(spacing: 12) {
            Text("Choose a login").font(.headline)
            List(candidates, id: \.recordID) { candidate in
                Button { onSelect(candidate) } label: {
                    VStack(alignment: .leading) {
                        Text(candidate.title)
                        Text(candidate.user).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Button("Cancel", action: onCancel)
        }
        .padding()
    }
}
#endif
