import Foundation
import LocalAuthentication
import Security

/// Errors raised while locating the shared WAL mirror or reading the wrapped `UserKey`.
enum KeychainGroupStoreError: Error, LocalizedError, Equatable {
    case appGroupContainerUnavailable(String)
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

    let appGroupIdentifier: String
    let keychainAccessGroup: String?

    init(
        appGroupIdentifier: String = KeychainGroupStore.resolvedInfoPlistValue(
            key: "FWAppGroupIdentifier",
            fallback: KeychainGroupStore.defaultAppGroupIdentifier
        ),
        keychainAccessGroup: String? = KeychainGroupStore.resolvedOptionalAccessGroup()
    ) {
        self.appGroupIdentifier = appGroupIdentifier
        self.keychainAccessGroup = keychainAccessGroup
    }

    /// Creates the access-control policy expected when the main app writes the wrapped `UserKey`.
    /// Requires the device to be unlocked on this device only and enforces biometric/presence.
    static func biometricAccessControl(requireCurrentBiometry: Bool = true) throws -> SecAccessControl {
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

    /// Resolves the shared `vault.db` URL without creating files or mutating permissions.
    func sharedVaultDatabaseURL() throws -> URL {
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

    /// Checks whether a wrapped `UserKey` metadata entry exists without triggering biometric UI.
    func findFirstStoredAccountID() throws -> String? {
        let silentContext = LAContext()
        silentContext.interactionNotAllowed = true

        var query = baseQuery(accountID: nil)
        query[kSecReturnAttributes as String] = true
        query[kSecReturnData as String] = false
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = silentContext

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
        var query = baseQuery(accountID: accountID)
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

    private func baseQuery(accountID: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            // Required on macOS so `kSecAttrAccessGroup` and `SecAccessControl` use the
            // iOS-unified Data Protection Keychain instead of the legacy ACL keychain.
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accountID, !accountID.isEmpty {
            query[kSecAttrAccount as String] = accountID
        }
        if let keychainAccessGroup, !keychainAccessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = keychainAccessGroup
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

    private static func resolvedInfoPlistValue(key: String, fallback: String) -> String {
        guard let value = Bundle.main.object(forInfoDictionaryKey: key) as? String,
              !value.isEmpty,
              !value.contains("$(") else {
            return fallback
        }
        return value
    }

    private static func resolvedOptionalAccessGroup() -> String? {
        guard let value = Bundle.main.object(forInfoDictionaryKey: "FWKeychainAccessGroup") as? String,
              !value.isEmpty,
              !value.contains("$(") else {
            return defaultKeychainAccessGroup
        }
        return value
    }
}
