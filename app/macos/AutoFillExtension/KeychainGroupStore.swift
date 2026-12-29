import Foundation
import LocalAuthentication
import Security

/// Errors raised while locating the shared WAL mirror or reading the wrapped `UserKey`.
enum KeychainGroupStoreError: Error, LocalizedError, Equatable {
    case appGroupContainerUnavailable(String)
    case invalidConfiguration(String)
    case vaultDatabaseMissing(String)
    case keyNotFound
    case interactionRequired
    case userCanceled
    case authFailed
    case missingEntitlement
    case accessControlCreationFailed(String)
    case keychainFailure(OSStatus)

    var errorDescription: String? {
        switch self {
        case .appGroupContainerUnavailable(let group):
            return "Shared App Group container unavailable for \(group)."
        case .invalidConfiguration(let detail):
            return "Invalid extension configuration: \(detail)"
        case .vaultDatabaseMissing(let path):
            return "Shared read-only vault mirror not found at \(path)."
        case .keyNotFound:
            return "No biometric-protected wrapped UserKey found in the shared Keychain group."
        case .interactionRequired:
            return "Biometric or user-presence authentication is required to read the wrapped UserKey."
        case .userCanceled:
            return "Authentication was canceled."
        case .authFailed:
            return "Keychain authentication failed."
        case .missingEntitlement:
            return "Missing Keychain Access Group entitlement or mismatched Team ID."
        case .accessControlCreationFailed(let message):
            return "Failed to construct SecAccessControl: \(message)"
        case .keychainFailure(let status):
            return "Keychain query failed with OSStatus \(status)."
        }
    }
}

/// Read-only access to the App Group container (`vault.db`) and Data Protection Keychain
/// Access Group holding the pre-unwrapped `UserKey` (zero Argon2id inside `.appex`).
///
/// The containing desktop app / `fw-agent` owns writing and syncing `vault.db` in WAL mode
/// and persisting the wrapped `UserKey` protected by `biometricAccessControl(...)`.
final class KeychainGroupStore {
    static let defaultAppGroupIdentifier = "group.com.freshwarden.shared"
    static let defaultKeychainAccessGroup = "com.freshwarden.shared"
    static let keychainService = "com.freshwarden.wrapped-user-key"
    static let vaultDatabaseFileName = "vault.db"
    /// Default policy pairing: `false` uses `.userPresence` paired with
    /// `LAContext.evaluatePolicy(.deviceOwnerAuthentication)` so Macs without Touch ID
    /// remain usable; set to `true` only when both writer and reader enforce strict
    /// `.biometryCurrentSet` + `.deviceOwnerAuthenticationWithBiometrics`.
    static let defaultRequiresCurrentBiometry = false

    let rawAppGroupIdentifier: String?
    let rawKeychainAccessGroup: String?

    init(
        appGroupIdentifier: String? = Bundle.main.object(forInfoDictionaryKey: "FWAppGroupIdentifier") as? String,
        keychainAccessGroup: String? = Bundle.main.object(forInfoDictionaryKey: "FWKeychainAccessGroup") as? String
    ) {
        self.rawAppGroupIdentifier = appGroupIdentifier
        self.rawKeychainAccessGroup = keychainAccessGroup
    }

    /// Creates the access-control policy expected when the main app writes the wrapped `UserKey`.
    /// Requires the device to be unlocked on this device only and enforces biometric/presence.
    static func biometricAccessControl(
        requireCurrentBiometry: Bool = KeychainGroupStore.defaultRequiresCurrentBiometry
    ) throws -> SecAccessControl {
        let flags: SecAccessControlCreateFlags = requireCurrentBiometry
            ? .biometryCurrentSet
            : .userPresence
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &error
        ) else {
            let description = error?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw KeychainGroupStoreError.accessControlCreationFailed(description)
        }
        return control
    }

    /// Validates and returns the expanded App Group identifier (fails closed on `$(...)` or missing `<10-char TeamID>.` prefix).
    func resolvedAppGroupIdentifier() throws -> String {
        guard let value = rawAppGroupIdentifier, !value.isEmpty else {
            throw KeychainGroupStoreError.invalidConfiguration(
                "Missing FWAppGroupIdentifier in Info.plist."
            )
        }
        guard !value.contains("$(") else {
            throw KeychainGroupStoreError.invalidConfiguration(
                "Unexpanded Xcode variable in FWAppGroupIdentifier: \(value). Set DEVELOPMENT_TEAM to a concrete 10-character Apple Team ID."
            )
        }
        guard Self.hasValidTeamIDPrefix(value) else {
            throw KeychainGroupStoreError.invalidConfiguration(
                "FWAppGroupIdentifier must begin with a 10-character Apple Team ID prefix (<TEAMID>.): \(value)"
            )
        }
        return value
    }

    /// Validates and returns the expanded Keychain Access Group (fails closed on `$(...)` or missing `<10-char TeamID>.` prefix).
    func resolvedKeychainAccessGroup() throws -> String {
        guard let value = rawKeychainAccessGroup, !value.isEmpty else {
            throw KeychainGroupStoreError.invalidConfiguration(
                "Missing FWKeychainAccessGroup in Info.plist."
            )
        }
        guard !value.contains("$(") else {
            throw KeychainGroupStoreError.invalidConfiguration(
                "Unexpanded Xcode variable in FWKeychainAccessGroup: \(value). Set DEVELOPMENT_TEAM to a concrete 10-character Apple Team ID."
            )
        }
        guard Self.hasValidTeamIDPrefix(value) else {
            throw KeychainGroupStoreError.invalidConfiguration(
                "FWKeychainAccessGroup must begin with a 10-character Apple Team ID prefix (<TEAMID>.): \(value)"
            )
        }
        return value
    }

    static func hasValidTeamIDPrefix(_ value: String) -> Bool {
        guard let dotIndex = value.firstIndex(of: ".") else {
            return false
        }
        let prefix = value[..<dotIndex]
        guard prefix.count == 10 else {
            return false
        }
        return prefix.unicodeScalars.allSatisfy { scalar in
            (scalar >= "A" && scalar <= "Z") || (scalar >= "0" && scalar <= "9")
        }
    }

    /// Resolves the shared `vault.db` URL without creating files or mutating permissions.
    func sharedVaultDatabaseURL() throws -> URL {
        let appGroupIdentifier = try resolvedAppGroupIdentifier()
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroupIdentifier
        ) else {
            throw KeychainGroupStoreError.appGroupContainerUnavailable(appGroupIdentifier)
        }
        let dbURL = containerURL.appendingPathComponent(Self.vaultDatabaseFileName, isDirectory: false)
        guard FileManager.default.fileExists(atPath: dbURL.path) else {
            throw KeychainGroupStoreError.vaultDatabaseMissing(dbURL.path)
        }
        return dbURL
    }

    /// Checks whether any wrapped `UserKey` entry exists without triggering biometric UI.
    /// Treats `errSecInteractionNotAllowed` as present.
    func hasStoredWrappedUserKey() throws -> Bool {
        let silentContext = LAContext()
        silentContext.interactionNotAllowed = true

        var query = try baseQuery(accountID: nil)
        query[kSecReturnAttributes as String] = true
        query[kSecReturnData as String] = false
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = silentContext

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess || status == errSecInteractionNotAllowed {
            return true
        }
        if status == errSecItemNotFound {
            return false
        }
        throw Self.mapStatus(status)
    }

    /// Looks up the first stored wrapped `UserKey` account ID.
    /// Pass an authenticated `LAContext` when unlocking so `SecAccessControl` items do not
    /// fail spuriously with `errSecInteractionNotAllowed`.
    func findFirstStoredAccountID(context: LAContext? = nil) throws -> String? {
        let authContext: LAContext
        if let context {
            authContext = context
        } else {
            let silentContext = LAContext()
            silentContext.interactionNotAllowed = true
            authContext = silentContext
        }

        var query = try baseQuery(accountID: nil)
        query[kSecReturnAttributes as String] = true
        query[kSecReturnData as String] = false
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = authContext

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw Self.mapStatus(status)
        }
        guard let attrs = item as? [String: Any],
              let accountID = attrs[kSecAttrAccount as String] as? String,
              !accountID.isEmpty else {
            return nil
        }
        return accountID
    }

    /// Reads the biometric-protected wrapped `UserKey` using the caller-provided `LAContext`.
    /// Callers must wipe the returned `Data` buffer via `resetBytes(in:)` after unlocking `FwFfiBridge`.
    func loadWrappedUserKey(accountID: String, context: LAContext) throws -> Data {
        var query = try baseQuery(accountID: accountID)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else {
            throw Self.mapStatus(status)
        }
        guard let data = item as? Data, !data.isEmpty else {
            throw KeychainGroupStoreError.keyNotFound
        }
        return data
    }

    private func baseQuery(accountID: String?) throws -> [String: Any] {
        let accessGroup = try resolvedKeychainAccessGroup()
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccessGroup as String: accessGroup,
            // Required on macOS so `kSecAttrAccessGroup` and `SecAccessControl` use the
            // iOS-unified Data Protection Keychain instead of the legacy ACL keychain.
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accountID, !accountID.isEmpty {
            query[kSecAttrAccount as String] = accountID
        }
        return query
    }

    private static func mapStatus(_ status: OSStatus) -> KeychainGroupStoreError {
        switch status {
        case errSecItemNotFound:
            return .keyNotFound
        case errSecInteractionNotAllowed:
            return .interactionRequired
        case errSecUserCanceled:
            return .userCanceled
        case errSecAuthFailed:
            return .authFailed
        case errSecMissingEntitlement:
            return .missingEntitlement
        default:
            return .keychainFailure(status)
        }
    }
}
