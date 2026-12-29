import Foundation
import Security

/// Synchronous iOS Keychain `SecretStore` registered directly with Rust `fw-frb`
/// via `fw_ios_register_secret_store` (`fw_ios_secret_store.h`).
///
/// Secrets remain strictly between native Rust memory and the iOS Keychain and
/// never cross the Dart isolate.
///
/// Access-group strategy (dual-track paid / free Personal Team):
/// - When `FWKeychainAccessGroup` resolves to a valid `<10-char TeamID>.*` group
///   (paid AutoFill/App Group build), private secrets are pinned explicitly to
///   `FWPrivateKeychainAccessGroup` (or `<TEAMID>.<CFBundleIdentifier>`) so they
///   never inherit or leak into the shared AutoFill Keychain Access Group.
/// - When `FWKeychainAccessGroup` is unconfigured/unexpanded (free Apple ID
///   Personal Team or Simulator build), `kSecAttrAccessGroup` is omitted so iOS
///   isolates items inside this app's default private Keychain automatically.
final class IosKeychainSecretStore {
  static let keystoreService = "com.freshwarden.keystore"
  private static let statusOk: Int32 = 0
  private static let statusNotFound: Int32 = 1
  private static let statusError: Int32 = -1
  private static let maxSecretLen = 1024 * 1024

  private static var registered = false
  private static let lock = NSLock()
  private static let keychainOpLock = NSLock()

  /// Overwrites `data` bytes in place using `memset_s` when uniquely referenced.
  static func zeroizeData(_ data: inout Data) {
    guard !data.isEmpty else { return }
    data.withUnsafeMutableBytes { rawBuf in
      if let base = rawBuf.baseAddress, rawBuf.count > 0 {
        _ = memset_s(base, rawBuf.count, 0, rawBuf.count)
      }
    }
    data.removeAll(keepingCapacity: false)
  }

  @discardableResult
  static func register() -> Bool {
    lock.lock()
    defer { lock.unlock() }
    if registered {
      return true
    }

    let callbacks = FwIosSecretStoreCallbacks(
      ctx: nil,
      get_secret: { _, accountPtr, accountLen, keyPtr, keyLen, outDataPtr, outDataLen in
        IosKeychainSecretStore.handleGet(
          accountPtr: accountPtr,
          accountLen: accountLen,
          keyPtr: keyPtr,
          keyLen: keyLen,
          outDataPtr: outDataPtr,
          outDataLen: outDataLen
        )
      },
      set_secret: { _, accountPtr, accountLen, keyPtr, keyLen, valPtr, valLen in
        IosKeychainSecretStore.handleSet(
          accountPtr: accountPtr,
          accountLen: accountLen,
          keyPtr: keyPtr,
          keyLen: keyLen,
          valPtr: valPtr,
          valLen: valLen
        )
      },
      delete_secret: { _, accountPtr, accountLen, keyPtr, keyLen in
        IosKeychainSecretStore.handleDelete(
          accountPtr: accountPtr,
          accountLen: accountLen,
          keyPtr: keyPtr,
          keyLen: keyLen
        )
      },
      free_buf: { _, ptr, len in
        guard let ptr else { return }
        if len > 0 && len <= IosKeychainSecretStore.maxSecretLen {
          _ = memset_s(ptr, len, 0, len)
        }
        ptr.deallocate()
      }
    )

    let ok = fw_ios_register_secret_store(callbacks)
    registered = ok
    return ok
  }

  static func privateKeychainQuery(
    accountId: String,
    key: String,
    includeExplicitGroup: Bool = true
  ) -> [String: Any] {
    // Length-prefixed composite key prevents delimiter collisions across arbitrary account IDs.
    let scopedAccount = "\(accountId.utf8.count):\(accountId):\(key)"
    var query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: keystoreService,
      kSecAttrAccount as String: scopedAccount,
    ]
    if includeExplicitGroup, let privateGroup = explicitPrivateKeychainAccessGroup() {
      query[kSecAttrAccessGroup as String] = privateGroup
    }
    return query
  }

  /// Reads a private Keychain item, falling back to the app-default private Keychain
  /// when an explicit access group fails with `errSecMissingEntitlement` (e.g. Free
  /// Personal Team builds with `Runner-PersonalTeam.entitlements`).
  static func readPrivateSecret(accountId: String, key: String) -> (OSStatus, Data?) {
    let hasExplicitGroup = explicitPrivateKeychainAccessGroup() != nil
    var query = privateKeychainQuery(
      accountId: accountId,
      key: key,
      includeExplicitGroup: hasExplicitGroup
    )
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne

    var item: CFTypeRef?
    var status = SecItemCopyMatching(query as CFDictionary, &item)
    if hasExplicitGroup && status == errSecMissingEntitlement {
      var fallbackQuery = privateKeychainQuery(
        accountId: accountId,
        key: key,
        includeExplicitGroup: false
      )
      fallbackQuery[kSecReturnData as String] = true
      fallbackQuery[kSecMatchLimit as String] = kSecMatchLimitOne
      item = nil
      status = SecItemCopyMatching(fallbackQuery as CFDictionary, &item)
    }
    return (status, item as? Data)
  }

  static func sharedKeychainAccessGroup() -> String? {
    if let configured = Bundle.main.object(forInfoDictionaryKey: "FWKeychainAccessGroup") as? String,
       !configured.isEmpty,
       !configured.contains("$("),
       hasValidTeamIDPrefix(configured) {
      return configured
    }
    return nil
  }

  /// Returns an explicit private Keychain Access Group only when the shared
  /// AutoFill Keychain Access Group is validly configured (paid Team build).
  static func explicitPrivateKeychainAccessGroup() -> String? {
    if let configured = Bundle.main.object(forInfoDictionaryKey: "FWPrivateKeychainAccessGroup") as? String,
       !configured.isEmpty,
       !configured.contains("$("),
       hasValidTeamIDPrefix(configured) {
      return configured
    }
    if let shared = sharedKeychainAccessGroup(),
       let dot = shared.firstIndex(of: "."),
       let bundleId = Bundle.main.bundleIdentifier,
       !bundleId.isEmpty {
      return "\(shared[..<dot]).\(bundleId)"
    }
    return nil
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

  private static func decodeUTF8(ptr: UnsafePointer<UInt8>?, len: Int) -> String? {
    if len == 0 {
      return ""
    }
    guard let ptr else { return nil }
    let buffer = UnsafeBufferPointer(start: ptr, count: len)
    return String(bytes: buffer, encoding: .utf8)
  }

  private static func handleGet(
    accountPtr: UnsafePointer<UInt8>?,
    accountLen: Int,
    keyPtr: UnsafePointer<UInt8>?,
    keyLen: Int,
    outDataPtr: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
    outDataLen: UnsafeMutablePointer<Int>?
  ) -> Int32 {
    guard let outDataPtr, let outDataLen else { return statusError }
    outDataPtr.pointee = nil
    outDataLen.pointee = 0

    guard let accountId = decodeUTF8(ptr: accountPtr, len: accountLen),
          let key = decodeUTF8(ptr: keyPtr, len: keyLen) else {
      return statusError
    }

    keychainOpLock.lock()
    defer { keychainOpLock.unlock() }

    var readResult = readPrivateSecret(accountId: accountId, key: key)
    let status = readResult.0
    if status == errSecItemNotFound {
      return statusNotFound
    }
    guard status == errSecSuccess, var data = readResult.1 else {
      return statusError
    }
    // Drop the tuple's reference before mutating/zeroizing to avoid Swift CoW copying.
    readResult.1 = nil
    defer {
      zeroizeData(&data)
    }

    if data.isEmpty {
      return statusOk
    }

    let raw = UnsafeMutablePointer<UInt8>.allocate(capacity: data.count)
    data.copyBytes(to: raw, count: data.count)
    outDataPtr.pointee = raw
    outDataLen.pointee = data.count
    return statusOk
  }

  private static func handleSet(
    accountPtr: UnsafePointer<UInt8>?,
    accountLen: Int,
    keyPtr: UnsafePointer<UInt8>?,
    keyLen: Int,
    valPtr: UnsafePointer<UInt8>?,
    valLen: Int
  ) -> Int32 {
    guard let accountId = decodeUTF8(ptr: accountPtr, len: accountLen),
          let key = decodeUTF8(ptr: keyPtr, len: keyLen) else {
      return statusError
    }
    if valLen > 0 && valPtr == nil {
      return statusError
    }

    var valueData = (valLen > 0 && valPtr != nil)
      ? Data(bytes: valPtr!, count: valLen)
      : Data()
    defer {
      zeroizeData(&valueData)
    }

    keychainOpLock.lock()
    defer { keychainOpLock.unlock() }

    let hasExplicitGroup = explicitPrivateKeychainAccessGroup() != nil
    // Build Keychain attribute dictionaries inside a nested scope so all dictionary
    // references to `valueData` are released before `defer { zeroizeData(&valueData) }`
    // runs (otherwise refcount > 1 triggers Swift CoW and leaves original bytes intact).
    let finalStatus: OSStatus = {
      let updateAttrs: [String: Any] = [
        kSecValueData as String: valueData,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      ]
      let status = upsertPrivateSecret(
        accountId: accountId,
        key: key,
        updateAttrs: updateAttrs,
        valueData: valueData,
        includeExplicitGroup: hasExplicitGroup
      )
      if hasExplicitGroup && status == errSecMissingEntitlement {
        return upsertPrivateSecret(
          accountId: accountId,
          key: key,
          updateAttrs: updateAttrs,
          valueData: valueData,
          includeExplicitGroup: false
        )
      }
      return status
    }()
    return finalStatus == errSecSuccess ? statusOk : statusError
  }

  private static func upsertPrivateSecret(
    accountId: String,
    key: String,
    updateAttrs: [String: Any],
    valueData: Data,
    includeExplicitGroup: Bool
  ) -> OSStatus {
    let baseQuery = privateKeychainQuery(
      accountId: accountId,
      key: key,
      includeExplicitGroup: includeExplicitGroup
    )
    let updateStatus = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
    if updateStatus == errSecSuccess {
      return errSecSuccess
    }
    if updateStatus != errSecItemNotFound {
      return updateStatus
    }
    var addQuery = baseQuery
    addQuery[kSecValueData as String] = valueData
    addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    if addStatus == errSecDuplicateItem {
      // Retry update once if a concurrent writer created the item between update and add.
      return SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
    }
    return addStatus
  }

  private static func handleDelete(
    accountPtr: UnsafePointer<UInt8>?,
    accountLen: Int,
    keyPtr: UnsafePointer<UInt8>?,
    keyLen: Int
  ) -> Int32 {
    guard let accountId = decodeUTF8(ptr: accountPtr, len: accountLen),
          let key = decodeUTF8(ptr: keyPtr, len: keyLen) else {
      return statusError
    }

    keychainOpLock.lock()
    defer { keychainOpLock.unlock() }

    let hasExplicitGroup = explicitPrivateKeychainAccessGroup() != nil
    let query = privateKeychainQuery(
      accountId: accountId,
      key: key,
      includeExplicitGroup: hasExplicitGroup
    )
    var status = SecItemDelete(query as CFDictionary)
    if hasExplicitGroup && status == errSecMissingEntitlement {
      let fallbackQuery = privateKeychainQuery(
        accountId: accountId,
        key: key,
        includeExplicitGroup: false
      )
      status = SecItemDelete(fallbackQuery as CFDictionary)
    }
    return (status == errSecSuccess || status == errSecItemNotFound) ? statusOk : statusError
  }
}
