import AuthenticationServices
import LocalAuthentication
import UIKit

/// iOS Credential Provider Extension (`ASCredentialProviderViewController`) backed by
/// `fw-ffi` in strictly read-only WAL mode.
///
/// Security invariants:
/// - Zero Argon2id/PBKDF2 key derivation, zero network I/O, and zero SQLite writes.
/// - Opens `vault.db` via `FwFfiBridge` (`fw_ffi_open_readonly`) and unlocks exclusively
///   from the biometric-protected wrapped `UserKey` in `KeychainGroupStore`.
/// - Never sets `uvVerified = true` unless `LAContext.evaluatePolicy` actually succeeded.
/// - Always locks and zeroizes the `FwFfiBridge` handle on completion, cancellation, or error.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private struct PasskeyListRequestParams {
        let rpId: String
        let clientDataHash: Data
        let allowedCredentialIds: Set<String>
        let userVerification: FfiUserVerification
    }

    private let keychainStore = KeychainGroupStore()
    private var activeBridge: FwFfiBridge?
    private var currentMatches: [FfiItemSummary] = []
    private var currentPasskeyMatches: [FfiPasskeySummary] = []
    private var activePasskeyListParams: PasskeyListRequestParams?
    private var lastPasskeyListUvVerified = false
    private var activeServiceIdentifiers: [ASCredentialServiceIdentifier] = []

    private let titleLabel = UILabel()
    private let statusLabel = UILabel()
    private let primaryButton = UIButton(type: .system)
    private let cancelButton = UIButton(type: .system)
    private let listStack = UIStackView()
    private var primaryAction: (() -> Void)?
    private var pendingAutoTrigger: (() -> Void)?
    private var didAutoTriggerForCurrentPresentation = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground

        titleLabel.text = "FreshWarden AutoFill"
        titleLabel.font = UIFont.preferredFont(forTextStyle: .headline)
        titleLabel.adjustsFontForContentSizeCategory = true

        statusLabel.textColor = .secondaryLabel
        statusLabel.font = UIFont.preferredFont(forTextStyle: .subheadline)
        statusLabel.adjustsFontForContentSizeCategory = true
        statusLabel.numberOfLines = 0

        listStack.axis = .vertical
        listStack.alignment = .fill
        listStack.spacing = 8
        listStack.translatesAutoresizingMaskIntoConstraints = false

        let scrollView = UIScrollView()
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.layer.borderWidth = 1
        scrollView.layer.borderColor = UIColor.separator.cgColor
        scrollView.layer.cornerRadius = 8
        scrollView.addSubview(listStack)

        if primaryButton.title(for: .normal) == nil {
            primaryButton.setTitle("Unlock with Face ID / Touch ID", for: .normal)
        }
        primaryButton.titleLabel?.font = UIFont.preferredFont(forTextStyle: .headline)
        primaryButton.addTarget(self, action: #selector(handlePrimaryButton), for: .touchUpInside)

        cancelButton.setTitle("Cancel", for: .normal)
        cancelButton.addTarget(self, action: #selector(handleCancelButton), for: .touchUpInside)

        let buttonRow = UIStackView(arrangedSubviews: [cancelButton, primaryButton])
        buttonRow.axis = .horizontal
        buttonRow.alignment = .center
        buttonRow.distribution = .equalSpacing
        buttonRow.spacing = 12

        let container = UIStackView(arrangedSubviews: [titleLabel, statusLabel, scrollView, buttonRow])
        container.axis = .vertical
        container.alignment = .fill
        container.spacing = 12
        container.translatesAutoresizingMaskIntoConstraints = false

        view.addSubview(container)
        NSLayoutConstraint.activate([
            container.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 16),
            container.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -16),
            container.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 16),
            container.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -16),
            scrollView.heightAnchor.constraint(greaterThanOrEqualToConstant: 120),
            listStack.leadingAnchor.constraint(equalTo: scrollView.contentLayoutGuide.leadingAnchor, constant: 8),
            listStack.trailingAnchor.constraint(equalTo: scrollView.contentLayoutGuide.trailingAnchor, constant: -8),
            listStack.topAnchor.constraint(equalTo: scrollView.contentLayoutGuide.topAnchor, constant: 8),
            listStack.bottomAnchor.constraint(equalTo: scrollView.contentLayoutGuide.bottomAnchor, constant: -8),
            listStack.widthAnchor.constraint(equalTo: scrollView.frameLayoutGuide.widthAnchor, constant: -16),
        ])
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard !didAutoTriggerForCurrentPresentation, let action = pendingAutoTrigger else {
            return
        }
        didAutoTriggerForCurrentPresentation = true
        pendingAutoTrigger = nil
        action()
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        pendingAutoTrigger = nil
    }

    deinit {
        cleanupSession()
    }

    // MARK: - ASCredentialProviderViewController (iOS 12+)

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        super.prepareCredentialList(for: serviceIdentifiers)
        activeServiceIdentifiers = serviceIdentifiers
        activePasskeyListParams = nil
        lastPasskeyListUvVerified = false
        clearAutoTrigger()
        clearMatchButtons()
        primaryButton.isHidden = false
        primaryButton.setTitle("Unlock with Face ID / Touch ID", for: .normal)
        statusLabel.text = "Authenticate to unlock matching credentials in read-only mode."
        primaryAction = { [weak self] in
            self?.unlockAndPopulateMatches()
        }
    }

    @available(iOS 17.0, *)
    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        super.prepareCredentialList(for: serviceIdentifiers, requestParameters: requestParameters)
        activeServiceIdentifiers = serviceIdentifiers
        activePasskeyListParams = PasskeyListRequestParams(
            rpId: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash,
            allowedCredentialIds: Set(
                requestParameters.allowedCredentials.map { $0.base64URLEncodedString() }
            ),
            userVerification: Self.mapUserVerificationPreference(
                requestParameters.userVerificationPreference
            )
        )
        lastPasskeyListUvVerified = false
        clearAutoTrigger()
        clearMatchButtons()
        primaryButton.isHidden = false
        primaryButton.setTitle("Unlock with Face ID / Touch ID", for: .normal)
        statusLabel.text =
            "Authenticate to unlock passkeys for \(requestParameters.relyingPartyIdentifier)."
        primaryAction = { [weak self] in
            self?.unlockAndPopulatePasskeyMatches()
        }
    }

    override func prepareInterfaceToProvideCredential(
        for credentialIdentity: ASPasswordCredentialIdentity
    ) {
        super.prepareInterfaceToProvideCredential(for: credentialIdentity)
        preparePasswordCredentialInterface(for: credentialIdentity)
    }

    override func provideCredentialWithoutUserInteraction(
        for credentialIdentity: ASPasswordCredentialIdentity
    ) {
        let silentContext = LAContext()
        silentContext.interactionNotAllowed = true

        do {
            let result = try openAndUnlockBridge(context: silentContext)
            defer { result.bridge.lockAndFree() }
            let credential = try resolvePasswordCredential(
                bridge: result.bridge,
                identity: credentialIdentity
            )
            extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
        } catch KeychainGroupStoreError.interactionRequired,
                KeychainGroupStoreError.authFailed,
                KeychainGroupStoreError.userCanceled {
            extensionContext.cancelRequest(withError: Self.extensionError(.userInteractionRequired))
        } catch KeychainGroupStoreError.keyNotFound, FwFfiError.notFound {
            extensionContext.cancelRequest(withError: Self.extensionError(.credentialIdentityNotFound))
        } catch {
            extensionContext.cancelRequest(
                withError: Self.extensionError(.failed, description: error.localizedDescription)
            )
        }
    }

    private func preparePasswordCredentialInterface(
        for credentialIdentity: ASPasswordCredentialIdentity
    ) {
        clearMatchButtons()
        primaryButton.isHidden = false
        primaryButton.setTitle("Authenticate & Fill", for: .normal)
        statusLabel.text = "Authenticate to provide credentials for \(credentialIdentity.user)."
        let action: () -> Void = { [weak self] in
            self?.authenticateAndProvidePassword(identity: credentialIdentity)
        }
        primaryAction = action
        // Defer auto-prompting until viewDidAppear (once per presentation).
        scheduleAutoTrigger(action)
    }

    override func prepareInterfaceForExtensionConfiguration() {
        super.prepareInterfaceForExtensionConfiguration()
        clearAutoTrigger()
        clearMatchButtons()
        primaryButton.isHidden = false
        primaryButton.setTitle("Done", for: .normal)
        primaryAction = { [weak self] in
            self?.cleanupSession()
            self?.extensionContext.completeExtensionConfigurationRequest()
        }

        let dbStatus: String
        do {
            let dbURL = try keychainStore.sharedVaultDatabaseURL()
            let bridge = try FwFfiBridge(databasePath: dbURL.path)
            defer { bridge.lockAndFree() }
            let status = try bridge.sessionStatus()
            dbStatus = status.readOnly
                ? "Shared vault mirror found (read-only WAL mode)."
                : "Shared vault mirror found."
        } catch KeychainGroupStoreError.vaultDatabaseMissing {
            dbStatus = "Shared read-only vault mirror was not found."
        } catch {
            dbStatus = "Shared vault mirror is unavailable."
        }

        let keyStatus: String
        do {
            if try keychainStore.hasStoredWrappedUserKey() {
                keyStatus = "Biometric-protected wrapped UserKey is configured."
            } else {
                keyStatus = "Open FreshWarden and enable biometric AutoFill to enroll a wrapped UserKey."
            }
        } catch {
            keyStatus = "Unable to verify wrapped UserKey configuration."
        }

        statusLabel.text = "\(dbStatus)\n\(keyStatus)"
    }

    // MARK: - ASCredentialProviderViewController (iOS 17+ Generalized Requests)

    @available(iOS 17.0, *)
    override func provideCredentialWithoutUserInteraction(
        for credentialRequest: any ASCredentialRequest
    ) {
        if let passwordRequest = credentialRequest as? ASPasswordCredentialRequest {
            guard let passwordIdentity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity else {
                extensionContext.cancelRequest(
                    withError: Self.extensionError(
                        .failed,
                        description: "Unexpected credential identity type for password request."
                    )
                )
                return
            }
            provideCredentialWithoutUserInteraction(for: passwordIdentity)
            return
        }

        if let passkeyRequest = credentialRequest as? ASPasskeyCredentialRequest {
            guard let passkeyIdentity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity else {
                extensionContext.cancelRequest(
                    withError: Self.extensionError(
                        .failed,
                        description: "Unexpected credential identity type for passkey request."
                    )
                )
                return
            }
            // Strictly refuse silent assertion whenever UV is required; never forge UV=1.
            if passkeyRequest.userVerificationPreference == .required {
                extensionContext.cancelRequest(withError: Self.extensionError(.userInteractionRequired))
                return
            }

            let silentContext = LAContext()
            silentContext.interactionNotAllowed = true

            do {
                let opened = try openAndUnlockBridge(context: silentContext)
                defer { opened.bridge.lockAndFree() }
                // No interactive verification occurred in the silent path, so uvVerified MUST be false.
                let assertion = try resolvePasskeyAssertion(
                    bridge: opened.bridge,
                    request: passkeyRequest,
                    identity: passkeyIdentity,
                    uvVerified: false
                )
                extensionContext.completeAssertionRequest(using: assertion, completionHandler: nil)
            } catch KeychainGroupStoreError.interactionRequired,
                    KeychainGroupStoreError.authFailed,
                    KeychainGroupStoreError.userCanceled {
                extensionContext.cancelRequest(withError: Self.extensionError(.userInteractionRequired))
            } catch KeychainGroupStoreError.keyNotFound, FwFfiError.notFound {
                extensionContext.cancelRequest(withError: Self.extensionError(.credentialIdentityNotFound))
            } catch {
                extensionContext.cancelRequest(
                    withError: Self.extensionError(.failed, description: error.localizedDescription)
                )
            }
            return
        }

        extensionContext.cancelRequest(withError: Self.extensionError(.failed))
    }

    @available(iOS 17.0, *)
    override func prepareInterfaceToProvideCredential(
        for credentialRequest: any ASCredentialRequest
    ) {
        super.prepareInterfaceToProvideCredential(for: credentialRequest)
        if let passwordRequest = credentialRequest as? ASPasswordCredentialRequest {
            guard let passwordIdentity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity else {
                extensionContext.cancelRequest(
                    withError: Self.extensionError(
                        .failed,
                        description: "Unexpected credential identity type for password request."
                    )
                )
                return
            }
            preparePasswordCredentialInterface(for: passwordIdentity)
            return
        }

        if let passkeyRequest = credentialRequest as? ASPasskeyCredentialRequest {
            guard let passkeyIdentity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity else {
                extensionContext.cancelRequest(
                    withError: Self.extensionError(
                        .failed,
                        description: "Unexpected credential identity type for passkey request."
                    )
                )
                return
            }
            clearMatchButtons()
            primaryButton.isHidden = false
            primaryButton.setTitle("Verify & Sign Passkey", for: .normal)
            statusLabel.text =
                "Verify your identity for passkey on \(passkeyIdentity.relyingPartyIdentifier)."
            let action: () -> Void = { [weak self] in
                self?.authenticateAndHandlePasskeyRequest(passkeyRequest, identity: passkeyIdentity)
            }
            primaryAction = action
            // Defer auto-prompting until viewDidAppear (once per presentation).
            scheduleAutoTrigger(action)
            return
        }

        extensionContext.cancelRequest(withError: Self.extensionError(.failed))
    }

    // MARK: - Actions & Helpers

    @objc private func handlePrimaryButton() {
        didAutoTriggerForCurrentPresentation = true
        pendingAutoTrigger = nil
        primaryAction?()
    }

    @objc private func handleCancelButton() {
        cleanupSession()
        extensionContext.cancelRequest(withError: Self.extensionError(.userCanceled))
    }

    @objc private func handleMatchSelected(_ sender: UIButton) {
        let index = sender.tag
        guard index >= 0, index < currentMatches.count, let bridge = activeBridge else {
            return
        }
        let summary = currentMatches[index]
        do {
            let item = try bridge.getCredential(cipherId: summary.id)
            guard !item.signature.isInvalid else {
                throw FwFfiError.signatureInvalid
            }
            guard case let .login(username, password, _, _, _) = item.data,
                  let resolvedPassword = password else {
                throw FwFfiError.notFound
            }
            let credential = ASPasswordCredential(
                user: username ?? "",
                password: resolvedPassword
            )
            cleanupSession()
            extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
        } catch {
            statusLabel.text = error.localizedDescription
        }
    }

    @objc private func handlePasskeyMatchSelected(_ sender: UIButton) {
        guard #available(iOS 17.0, *) else {
            return
        }
        let index = sender.tag
        guard index >= 0,
              index < currentPasskeyMatches.count,
              let bridge = activeBridge,
              let params = activePasskeyListParams else {
            return
        }
        let summary = currentPasskeyMatches[index]
        do {
            guard params.clientDataHash.count == 32 else {
                throw FwFfiError.invalidArg("clientDataHash must be exactly 32 bytes.")
            }
            if params.userVerification == .required && !lastPasskeyListUvVerified {
                throw FwFfiError.invalidArg("User verification is required.")
            }
            let ffiRequest = FfiPasskeyAssertionHashRequest(
                rpId: params.rpId,
                clientDataHash: params.clientDataHash,
                credentialId: summary.credentialId,
                userVerification: params.userVerification,
                uvVerified: lastPasskeyListUvVerified
            )
            let response = try bridge.passkeyAssertClientDataHash(request: ffiRequest)
            guard let userHandle = response.userHandleData,
                  let authenticatorData = response.authenticatorDataBytes,
                  let signature = response.signatureBytes,
                  let credentialID = response.credentialIdBytes else {
                throw FwFfiError.decodingFailed(
                    "Invalid base64url bytes in passkey assertion response."
                )
            }
            let assertion = ASPasskeyAssertionCredential(
                userHandle: userHandle,
                relyingParty: params.rpId,
                signature: signature,
                clientDataHash: params.clientDataHash,
                authenticatorData: authenticatorData,
                credentialID: credentialID
            )
            cleanupSession()
            extensionContext.completeAssertionRequest(using: assertion, completionHandler: nil)
        } catch {
            statusLabel.text = error.localizedDescription
        }
    }

    private func unlockAndPopulateMatches() {
        evaluateUserVerification(
            reason: "Unlock FreshWarden AutoFill credentials",
            required: true
        ) { [weak self] uvVerified, context, _ in
            guard let self else { return }
            guard uvVerified else {
                self.statusLabel.text = "Authentication canceled or failed."
                return
            }
            do {
                self.cleanupSession()
                let opened = try self.openAndUnlockBridge(context: context)
                self.activeBridge = opened.bridge

                var seen = Set<String>()
                var matches: [FfiItemSummary] = []
                for identifier in self.activeServiceIdentifiers {
                    let queryURL = Self.normalizedURL(for: identifier)
                    for item in try opened.bridge.matchDomain(url: queryURL) {
                        guard !item.signature.isInvalid, seen.insert(item.id).inserted else {
                            continue
                        }
                        matches.append(item)
                    }
                }
                self.currentMatches = matches
                self.renderMatchButtons(matches)
                self.statusLabel.text = matches.isEmpty
                    ? "No matching logins found in the shared vault mirror."
                    : "Select an account to AutoFill:"
            } catch {
                self.cleanupSession()
                self.statusLabel.text = error.localizedDescription
            }
        }
    }

    private func unlockAndPopulatePasskeyMatches() {
        guard let params = activePasskeyListParams else {
            return
        }
        let uvRequired = params.userVerification == .required
        evaluateUserVerification(
            reason: "Unlock FreshWarden passkeys for \(params.rpId)",
            required: uvRequired
        ) { [weak self] uvVerified, context, errorCode in
            guard let self else { return }
            if uvRequired && !uvVerified {
                if Self.isCancellation(errorCode) {
                    self.cleanupSession()
                    self.extensionContext.cancelRequest(withError: Self.extensionError(.userCanceled))
                } else {
                    self.statusLabel.text = "Authentication failed."
                }
                return
            }
            if !uvVerified && Self.isCancellation(errorCode) {
                self.cleanupSession()
                self.extensionContext.cancelRequest(withError: Self.extensionError(.userCanceled))
                return
            }

            let keychainContext: LAContext
            if uvVerified {
                keychainContext = context
            } else {
                let silentContext = LAContext()
                silentContext.interactionNotAllowed = true
                keychainContext = silentContext
            }

            do {
                self.cleanupSession()
                self.activePasskeyListParams = params
                self.lastPasskeyListUvVerified = uvVerified
                let opened = try self.openAndUnlockBridge(context: keychainContext)
                self.activeBridge = opened.bridge

                let allPasskeys = try opened.bridge.listPasskeys(rpId: params.rpId)
                let filtered = allPasskeys.filter { passkey in
                    params.allowedCredentialIds.isEmpty ||
                        params.allowedCredentialIds.contains(passkey.credentialId)
                }
                self.currentPasskeyMatches = filtered
                self.renderPasskeyButtons(filtered)
                self.statusLabel.text = filtered.isEmpty
                    ? "No matching passkeys found for \(params.rpId)."
                    : "Select a passkey to sign in:"
            } catch {
                self.cleanupSession()
                self.statusLabel.text = error.localizedDescription
            }
        }
    }

    private func authenticateAndProvidePassword(identity: ASPasswordCredentialIdentity) {
        evaluateUserVerification(
            reason: "Fill password for \(identity.serviceIdentifier.identifier)",
            required: true
        ) { [weak self] uvVerified, context, errorCode in
            guard let self else { return }
            guard uvVerified else {
                self.cleanupSession()
                let code: ASExtensionError.Code = Self.isCancellation(errorCode)
                    ? .userCanceled
                    : .failed
                self.extensionContext.cancelRequest(withError: Self.extensionError(code))
                return
            }
            do {
                let opened = try self.openAndUnlockBridge(context: context)
                defer { opened.bridge.lockAndFree() }
                let credential = try self.resolvePasswordCredential(
                    bridge: opened.bridge,
                    identity: identity
                )
                self.extensionContext.completeRequest(
                    withSelectedCredential: credential,
                    completionHandler: nil
                )
            } catch {
                self.cleanupSession()
                self.statusLabel.text = error.localizedDescription
                self.extensionContext.cancelRequest(
                    withError: Self.asExtensionError(for: error)
                )
            }
        }
    }

    @available(iOS 17.0, *)
    private func authenticateAndHandlePasskeyRequest(
        _ request: ASPasskeyCredentialRequest,
        identity: ASPasskeyCredentialIdentity
    ) {
        let uvRequired = request.userVerificationPreference == .required
        let rpID = identity.relyingPartyIdentifier

        evaluateUserVerification(
            reason: "Verify your identity to sign in to \(rpID)",
            required: uvRequired
        ) { [weak self] uvVerified, context, errorCode in
            guard let self else { return }

            // Security invariant: never proceed with UV=true unless LAContext succeeded,
            // and abort whenever userVerification == .required and verification failed.
            if uvRequired && !uvVerified {
                self.cleanupSession()
                let code: ASExtensionError.Code = Self.isCancellation(errorCode)
                    ? .userCanceled
                    : .failed
                self.extensionContext.cancelRequest(withError: Self.extensionError(code))
                return
            }
            if !uvVerified && Self.isCancellation(errorCode) {
                self.cleanupSession()
                self.extensionContext.cancelRequest(withError: Self.extensionError(.userCanceled))
                return
            }

            // Do not pass an already-failed LAContext into Keychain prompting when `!uvRequired`.
            let keychainContext: LAContext
            if uvVerified {
                keychainContext = context
            } else {
                let silentContext = LAContext()
                silentContext.interactionNotAllowed = true
                keychainContext = silentContext
            }

            do {
                let opened = try self.openAndUnlockBridge(context: keychainContext)
                defer { opened.bridge.lockAndFree() }
                let assertion = try self.resolvePasskeyAssertion(
                    bridge: opened.bridge,
                    request: request,
                    identity: identity,
                    uvVerified: uvVerified
                )
                self.cleanupSession()
                self.extensionContext.completeAssertionRequest(using: assertion, completionHandler: nil)
            } catch {
                self.cleanupSession()
                self.extensionContext.cancelRequest(
                    withError: Self.asExtensionError(for: error)
                )
            }
        }
    }

    @available(iOS 17.0, *)
    private func resolvePasskeyAssertion(
        bridge: FwFfiBridge,
        request: ASPasskeyCredentialRequest,
        identity: ASPasskeyCredentialIdentity,
        uvVerified: Bool
    ) throws -> ASPasskeyAssertionCredential {
        guard request.clientDataHash.count == 32 else {
            throw FwFfiError.invalidArg("clientDataHash must be exactly 32 bytes.")
        }

        // Verify the backing record exists and passes signature verification if mapped.
        if let recordID = identity.recordIdentifier, !recordID.isEmpty {
            let item = try bridge.getCredential(cipherId: recordID)
            guard !item.signature.isInvalid else {
                throw FwFfiError.signatureInvalid
            }
        }

        let rpID = identity.relyingPartyIdentifier
        let ffiRequest = FfiPasskeyAssertionHashRequest(
            rpId: rpID,
            clientDataHash: request.clientDataHash,
            credentialId: identity.credentialID.base64URLEncodedString(),
            userVerification: Self.mapUserVerificationPreference(request.userVerificationPreference),
            uvVerified: uvVerified
        )
        let response = try bridge.passkeyAssertClientDataHash(request: ffiRequest)

        guard let userHandle = response.userHandleData,
              let authenticatorData = response.authenticatorDataBytes,
              let signature = response.signatureBytes,
              let credentialID = response.credentialIdBytes else {
            throw FwFfiError.decodingFailed("Invalid base64url bytes in passkey assertion response.")
        }
        guard credentialID == identity.credentialID else {
            throw FwFfiError.invalidArg("Passkey assertion credential ID mismatch.")
        }

        return ASPasskeyAssertionCredential(
            userHandle: userHandle,
            relyingParty: rpID,
            signature: signature,
            clientDataHash: request.clientDataHash,
            authenticatorData: authenticatorData,
            credentialID: credentialID
        )
    }

    private func openAndUnlockBridge(context: LAContext) throws -> (bridge: FwFfiBridge, accountID: String) {
        let dbURL = try keychainStore.sharedVaultDatabaseURL()
        guard let accountID = try keychainStore.findFirstStoredAccountID(context: context) else {
            throw KeychainGroupStoreError.keyNotFound
        }
        var wrappedKey = try keychainStore.loadWrappedUserKey(accountID: accountID, context: context)
        defer {
            if !wrappedKey.isEmpty {
                wrappedKey.resetBytes(in: 0..<wrappedKey.count)
            }
        }
        let bridge = try FwFfiBridge(databasePath: dbURL.path)
        do {
            try bridge.unlock(accountId: accountID, mutableUserKey: &wrappedKey)
            return (bridge, accountID)
        } catch {
            bridge.lockAndFree()
            throw error
        }
    }

    private func resolvePasswordCredential(
        bridge: FwFfiBridge,
        identity: ASPasswordCredentialIdentity
    ) throws -> ASPasswordCredential {
        let queryURL = Self.normalizedURL(for: identity.serviceIdentifier)
        let summaries = try bridge.matchDomain(url: queryURL)
        if let recordID = identity.recordIdentifier, !recordID.isEmpty {
            guard summaries.contains(where: { $0.id == recordID && !$0.signature.isInvalid }) else {
                throw FwFfiError.notFound
            }
            let item = try bridge.getCredential(cipherId: recordID)
            guard !item.signature.isInvalid else {
                throw FwFfiError.signatureInvalid
            }
            if case let .login(username, password, _, _, _) = item.data,
               let resolvedPassword = password {
                return ASPasswordCredential(user: username ?? identity.user, password: resolvedPassword)
            }
            throw FwFfiError.notFound
        }

        for summary in summaries where !summary.signature.isInvalid {
            let item = try bridge.getCredential(cipherId: summary.id)
            guard !item.signature.isInvalid else {
                continue
            }
            if case let .login(username, password, _, _, _) = item.data,
               let resolvedPassword = password,
               (username ?? "").caseInsensitiveCompare(identity.user) == .orderedSame {
                return ASPasswordCredential(user: username ?? identity.user, password: resolvedPassword)
            }
        }
        throw FwFfiError.notFound
    }

    /// Evaluates `LAContext` policy aligned 1:1 with `KeychainGroupStore`'s `SecAccessControl`:
    /// - `.userPresence` pairs with `.deviceOwnerAuthentication` (default; Face ID / Touch ID / passcode).
    /// - `.biometryCurrentSet` pairs with `.deviceOwnerAuthenticationWithBiometrics` (no passcode fallback).
    ///
    /// The completion handler passes `uvVerified = true` strictly when `evaluatePolicy` returned `true`.
    private func evaluateUserVerification(
        reason: String,
        required: Bool,
        requireCurrentBiometry: Bool = KeychainGroupStore.defaultRequiresCurrentBiometry,
        completion: @escaping (Bool, LAContext, LAError.Code?) -> Void
    ) {
        let context = LAContext()
        var authError: NSError?

        let policy: LAPolicy = requireCurrentBiometry
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        guard context.canEvaluatePolicy(policy, error: &authError) else {
            let code = (authError as? LAError)?.code
            DispatchQueue.main.async {
                completion(false, context, code)
            }
            return
        }

        // Request verification even when `!required`; if denied/unavailable, `uvVerified` stays `false`.
        _ = required
        context.evaluatePolicy(policy, localizedReason: reason) { success, evalError in
            let code = (evalError as? LAError)?.code
            DispatchQueue.main.async {
                completion(success, context, code)
            }
        }
    }

    private func renderMatchButtons(_ matches: [FfiItemSummary]) {
        clearMatchButtons()
        currentMatches = matches
        for (index, item) in matches.enumerated() {
            let label = item.subtitle.map { "\(item.name) (\($0))" } ?? item.name
            let button = UIButton(type: .system)
            button.setTitle(label, for: .normal)
            button.contentHorizontalAlignment = .leading
            button.tag = index
            button.addTarget(self, action: #selector(handleMatchSelected(_:)), for: .touchUpInside)
            listStack.addArrangedSubview(button)
        }
    }

    private func renderPasskeyButtons(_ passkeys: [FfiPasskeySummary]) {
        clearMatchButtons()
        currentPasskeyMatches = passkeys
        for (index, passkey) in passkeys.enumerated() {
            let label = passkey.userName?.isEmpty == false ? passkey.userName!
                : passkey.userDisplayName?.isEmpty == false ? passkey.userDisplayName!
                : passkey.itemName?.isEmpty == false ? passkey.itemName!
                : passkey.rpId
            let button = UIButton(type: .system)
            button.setTitle(label, for: .normal)
            button.contentHorizontalAlignment = .leading
            button.tag = index
            button.addTarget(
                self,
                action: #selector(handlePasskeyMatchSelected(_:)),
                for: .touchUpInside
            )
            listStack.addArrangedSubview(button)
        }
    }

    private func clearMatchButtons() {
        for view in listStack.arrangedSubviews {
            listStack.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        currentMatches.removeAll()
        currentPasskeyMatches.removeAll()
    }

    private func scheduleAutoTrigger(_ action: @escaping () -> Void) {
        didAutoTriggerForCurrentPresentation = false
        pendingAutoTrigger = action
    }

    private func clearAutoTrigger() {
        didAutoTriggerForCurrentPresentation = false
        pendingAutoTrigger = nil
    }

    private func cleanupSession() {
        clearAutoTrigger()
        activeBridge?.lockAndFree()
        activeBridge = nil
        currentMatches.removeAll()
        currentPasskeyMatches.removeAll()
        lastPasskeyListUvVerified = false
    }

    private static func isCancellation(_ code: LAError.Code?) -> Bool {
        guard let code else { return false }
        switch code {
        case .userCancel, .systemCancel, .appCancel, .userFallback:
            return true
        default:
            return false
        }
    }

    private static func asExtensionError(for error: Error) -> NSError {
        if let laError = error as? LAError, isCancellation(laError.code) {
            return extensionError(.userCanceled)
        }
        if let storeError = error as? KeychainGroupStoreError {
            switch storeError {
            case .userCanceled:
                return extensionError(.userCanceled)
            case .keyNotFound:
                return extensionError(.credentialIdentityNotFound)
            case .interactionRequired, .authFailed:
                return extensionError(.userInteractionRequired)
            default:
                return extensionError(.failed, description: storeError.localizedDescription)
            }
        }
        if let ffiError = error as? FwFfiError, ffiError == .notFound {
            return extensionError(.credentialIdentityNotFound)
        }
        return extensionError(.failed, description: error.localizedDescription)
    }

    @available(iOS 17.0, *)
    private static func mapUserVerificationPreference(
        _ preference: ASAuthorizationPublicKeyCredentialUserVerificationPreference
    ) -> FfiUserVerification {
        switch preference {
        case .required:
            return .required
        case .discouraged:
            return .discouraged
        default:
            return .preferred
        }
    }

    private static func normalizedURL(for serviceIdentifier: ASCredentialServiceIdentifier) -> String {
        let raw = serviceIdentifier.identifier
        if serviceIdentifier.type == .URL || raw.contains("://") {
            return raw
        }
        return "https://\(raw)"
    }

    private static func extensionError(
        _ code: ASExtensionError.Code,
        description: String? = nil
    ) -> NSError {
        let userInfo: [String: Any]? = description.map { [NSLocalizedDescriptionKey: $0] }
        return NSError(domain: ASExtensionErrorDomain, code: code.rawValue, userInfo: userInfo)
    }
}
