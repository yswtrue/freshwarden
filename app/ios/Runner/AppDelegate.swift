import AVFoundation
import Flutter
import LocalAuthentication
import Security
import UIKit
import UniformTypeIdentifiers

@main
@objc class AppDelegate: FlutterAppDelegate {
  private static let mobileChannelName = "com.freshwarden/mobile_platform"
  private static let keystoreService = "com.freshwarden.keystore"
  private static let wrappedUserKeyService = "com.freshwarden.wrapped-user-key"
  private static let biometricUserKeyName = "biometric_user_key"
  private static let defaultAppGroupIdentifier = "group.com.freshwarden.shared"

  private var mobileChannel: FlutterMethodChannel?
  private var activeQrCompletion: ((String?) -> Void)?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    GeneratedPluginRegistrant.register(with: self)

    if let controller = window?.rootViewController as? FlutterViewController {
      let channel = FlutterMethodChannel(
        name: Self.mobileChannelName,
        binaryMessenger: controller.binaryMessenger
      )
      channel.setMethodCallHandler { [weak self] call, result in
        self?.handleMobilePlatformCall(call, result: result)
      }
      self.mobileChannel = channel
    }

    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  private func handleMobilePlatformCall(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    switch call.method {
    case "biometricCapability":
      handleBiometricCapability(result: result)

    case "authenticateBiometrics":
      handleAuthenticateBiometrics(call, result: result)

    case "copySensitiveClipboard":
      handleCopySensitiveClipboard(call, result: result)

    case "scanQrCode":
      handleScanQrCode(result: result)

    case "drainPendingAutofillUsage":
      let args = call.arguments as? [String: Any]
      _ = args?["accountId"] as? String
      DispatchQueue.main.async {
        result([])
      }

    case "getNoBackupDir":
      handleGetNoBackupDir(result: result)

    case "enrollBiometricUserKey":
      handleEnrollBiometricUserKey(call, result: result)

    case "clearBiometricUserKey":
      handleClearBiometricUserKey(call, result: result)

    default:
      DispatchQueue.main.async {
        result(FlutterMethodNotImplemented)
      }
    }
  }

  // MARK: - Biometrics (LAContext)

  private func handleBiometricCapability(result: @escaping FlutterResult) {
    let bioContext = LAContext()
    var bioError: NSError?
    let bioAvailable = bioContext.canEvaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics,
      error: &bioError
    )
    let ownerContext = LAContext()
    var ownerError: NSError?
    let ownerAvailable = ownerContext.canEvaluatePolicy(
      .deviceOwnerAuthentication,
      error: &ownerError
    )

    let available: Bool
    let assurance: String
    let notice: String?
    if bioAvailable {
      available = true
      assurance = "hardwareBound"
      switch bioContext.biometryType {
      case .faceID:
        notice = "Face ID or device passcode available (Secure Enclave)."
      case .touchID:
        notice = "Touch ID or device passcode available (Secure Enclave)."
      default:
        if #available(iOS 17.0, *), bioContext.biometryType == .opticID {
          notice = "Optic ID or device passcode available (Secure Enclave)."
        } else {
          notice = "Biometric or device passcode authentication available."
        }
      }
    } else if ownerAvailable {
      available = true
      assurance = "softwareGated"
      notice = "Device passcode authentication available (biometrics not enrolled)."
    } else {
      available = false
      assurance = "unavailable"
      notice = ownerError?.localizedDescription
        ?? bioError?.localizedDescription
        ?? "System authentication is unavailable."
    }

    var payload: [String: Any] = [
      "available": available,
      "enabledByUser": available && Self.hasWrappedUserKey(),
      "assurance": assurance,
    ]
    if let notice {
      payload["notice"] = notice
    }

    DispatchQueue.main.async {
      result(payload)
    }
  }

  private func handleAuthenticateBiometrics(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    let args = call.arguments as? [String: Any]
    let reason = (args?["reason"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
    let localizedReason = (reason?.isEmpty == false) ? reason! : "Unlock FreshWarden vault"

    let context = LAContext()
    var canEvaluateError: NSError?
    guard context.canEvaluatePolicy(
      .deviceOwnerAuthentication,
      error: &canEvaluateError
    ) else {
      DispatchQueue.main.async {
        result(false)
      }
      return
    }

    context.evaluatePolicy(
      .deviceOwnerAuthentication,
      localizedReason: localizedReason
    ) { success, _ in
      DispatchQueue.main.async {
        result(success)
      }
    }
  }

  // MARK: - Sensitive Clipboard (UIPasteboard)

  private func handleCopySensitiveClipboard(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard let args = call.arguments as? [String: Any],
          let text = args["text"] as? String else {
      DispatchQueue.main.async {
        result(
          FlutterError(
            code: "invalid_args",
            message: "copySensitiveClipboard requires a string 'text' argument.",
            details: nil
          )
        )
      }
      return
    }

    let ttlSeconds = (args["ttlSeconds"] as? NSNumber)?.intValue ?? 30
    guard ttlSeconds > 0 else {
      DispatchQueue.main.async {
        result(
          FlutterError(
            code: "invalid_args",
            message: "copySensitiveClipboard requires 'ttlSeconds' > 0.",
            details: nil
          )
        )
      }
      return
    }

    let expirationDate = Date(timeIntervalSinceNow: TimeInterval(ttlSeconds))
    let plainTextUTI: String
    if #available(iOS 14.0, *) {
      plainTextUTI = UTType.utf8PlainText.identifier
    } else {
      plainTextUTI = "public.utf8-plain-text"
    }

    DispatchQueue.main.async {
      UIPasteboard.general.setItems(
        [[plainTextUTI: text]],
        options: [
          .localOnly: true,
          .expirationDate: expirationDate,
        ]
      )
      result(nil)
    }
  }

  // MARK: - QR Camera Handoff (AVFoundation)

  private func handleScanQrCode(result: @escaping FlutterResult) {
    DispatchQueue.main.async { [weak self] in
      guard let self else {
        result(nil)
        return
      }
      guard self.activeQrCompletion == nil else {
        result(
          FlutterError(
            code: "scan_in_progress",
            message: "A QR code scan is already active.",
            details: nil
          )
        )
        return
      }
      guard let presenter = self.topViewController() else {
        result(
          FlutterError(
            code: "presentation_unavailable",
            message: "No active view controller available to present the QR scanner.",
            details: nil
          )
        )
        return
      }
      guard AVCaptureDevice.default(for: .video) != nil else {
        result(
          FlutterError(
            code: "camera_unavailable",
            message: "No camera is available on this device.",
            details: nil
          )
        )
        return
      }

      let finish: (String?) -> Void = { [weak self] value in
        DispatchQueue.main.async {
          guard let completion = self?.activeQrCompletion else { return }
          self?.activeQrCompletion = nil
          completion(value)
        }
      }
      self.activeQrCompletion = { value in
        result(value)
      }

      switch AVCaptureDevice.authorizationStatus(for: .video) {
      case .authorized:
        self.presentQrScanner(from: presenter, onComplete: finish)

      case .notDetermined:
        AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
          DispatchQueue.main.async {
            guard let self else { return }
            if granted, let currentPresenter = self.topViewController() {
              self.presentQrScanner(from: currentPresenter, onComplete: finish)
            } else {
              self.activeQrCompletion = nil
              result(
                FlutterError(
                  code: "camera_permission_denied",
                  message: "Camera permission is required to scan TOTP QR codes.",
                  details: nil
                )
              )
            }
          }
        }

      case .denied, .restricted:
        self.activeQrCompletion = nil
        result(
          FlutterError(
            code: "camera_permission_denied",
            message: "Camera permission is denied. Enable camera access in Settings or paste an otpauth:// URI.",
            details: nil
          )
        )

      @unknown default:
        self.activeQrCompletion = nil
        result(
          FlutterError(
            code: "camera_unavailable",
            message: "Camera authorization state is unavailable.",
            details: nil
          )
        )
      }
    }
  }

  private func presentQrScanner(
    from presenter: UIViewController,
    onComplete: @escaping (String?) -> Void
  ) {
    let scanner = FwQrScannerViewController(onComplete: onComplete)
    scanner.modalPresentationStyle = .formSheet
    scanner.presentationController?.delegate = scanner
    presenter.present(scanner, animated: true)
  }

  private func topViewController() -> UIViewController? {
    var current = window?.rootViewController
    while let presented = current?.presentedViewController {
      current = presented
    }
    return current
  }

  // MARK: - No-Backup Storage & Native Biometric UserKey Enrollment

  private func handleGetNoBackupDir(result: @escaping FlutterResult) {
    do {
      var targetDir: URL
      let appGroupId = Self.resolvedAppGroupIdentifier()
      if let appGroupId,
         let containerURL = FileManager.default.containerURL(
           forSecurityApplicationGroupIdentifier: appGroupId
         ) {
        targetDir = containerURL
      } else {
        let appSupport = try FileManager.default.url(
          for: .applicationSupportDirectory,
          in: .userDomainMask,
          appropriateFor: nil,
          create: true
        )
        targetDir = appSupport.appendingPathComponent("FreshWarden", isDirectory: true)
      }

      try FileManager.default.createDirectory(
        at: targetDir,
        withIntermediateDirectories: true,
        attributes: nil
      )
      var resourceValues = URLResourceValues()
      resourceValues.isExcludedFromBackup = true
      try targetDir.setResourceValues(resourceValues)

      let resolvedPath = targetDir.path
      DispatchQueue.main.async {
        result(resolvedPath)
      }
    } catch {
      DispatchQueue.main.async {
        result(
          FlutterError(
            code: "no_backup_dir_error",
            message: "Failed to resolve no-backup storage directory: \(error.localizedDescription)",
            details: nil
          )
        )
      }
    }
  }

  private func handleEnrollBiometricUserKey(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard let args = call.arguments as? [String: Any],
          let accountId = args["accountId"] as? String,
          !accountId.isEmpty else {
      DispatchQueue.main.async {
        result(
          FlutterError(
            code: "invalid_args",
            message: "enrollBiometricUserKey requires a non-empty accountId.",
            details: nil
          )
        )
      }
      return
    }

    guard let baseSharedQuery = Self.wrappedUserKeyBaseQuery(accountId: accountId) else {
      DispatchQueue.main.async {
        result(
          FlutterError(
            code: "invalid_configuration",
            message: "Shared Keychain Access Group (FWKeychainAccessGroup) is missing or has an invalid Team ID prefix.",
            details: nil
          )
        )
      }
      return
    }

    guard var readQuery = Self.keystoreBaseQuery(
      accountId: accountId,
      key: Self.biometricUserKeyName
    ) else {
      DispatchQueue.main.async {
        result(
          FlutterError(
            code: "invalid_configuration",
            message: "Private Keychain Access Group (FWPrivateKeychainAccessGroup) is missing or has an invalid Team ID prefix.",
            details: nil
          )
        )
      }
      return
    }
    readQuery[kSecReturnData as String] = true
    readQuery[kSecMatchLimit as String] = kSecMatchLimitOne

    var item: CFTypeRef?
    let readStatus = SecItemCopyMatching(readQuery as CFDictionary, &item)
    guard readStatus == errSecSuccess, var secretData = item as? Data, !secretData.isEmpty else {
      let code = readStatus == errSecItemNotFound ? "key_not_found" : "keystore_error"
      DispatchQueue.main.async {
        result(
          FlutterError(
            code: code,
            message: "Biometric user key could not be read from private Keychain (OSStatus \(readStatus)).",
            details: nil
          )
        )
      }
      return
    }
    defer {
      if !secretData.isEmpty {
        secretData.resetBytes(in: 0..<secretData.count)
      }
    }

    var accessControlError: Unmanaged<CFError>?
    guard let accessControl = SecAccessControlCreateWithFlags(
      kCFAllocatorDefault,
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      .userPresence,
      &accessControlError
    ) else {
      let detail = accessControlError?.takeRetainedValue().localizedDescription ?? "unknown error"
      DispatchQueue.main.async {
        result(
          FlutterError(
            code: "keystore_error",
            message: "Failed to create biometric SecAccessControl: \(detail)",
            details: nil
          )
        )
      }
      return
    }

    _ = SecItemDelete(baseSharedQuery as CFDictionary)

    var addQuery = baseSharedQuery
    addQuery[kSecValueData as String] = secretData
    addQuery[kSecAttrAccessControl as String] = accessControl

    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    DispatchQueue.main.async {
      if addStatus == errSecSuccess {
        result(true)
      } else {
        result(
          FlutterError(
            code: "keystore_error",
            message: "Failed to store wrapped biometric UserKey (OSStatus \(addStatus)).",
            details: nil
          )
        )
      }
    }
  }

  private func handleClearBiometricUserKey(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    let args = call.arguments as? [String: Any]
    let accountId = (args?["accountId"] as? String)?.isEmpty == false
      ? args?["accountId"] as? String
      : nil
    guard let query = Self.wrappedUserKeyBaseQuery(accountId: accountId) else {
      DispatchQueue.main.async {
        result(
          FlutterError(
            code: "invalid_configuration",
            message: "Shared Keychain Access Group (FWKeychainAccessGroup) is missing or has an invalid Team ID prefix.",
            details: nil
          )
        )
      }
      return
    }
    let status = SecItemDelete(query as CFDictionary)
    DispatchQueue.main.async {
      if status == errSecSuccess || status == errSecItemNotFound {
        result(nil)
      } else {
        result(
          FlutterError(
            code: "keystore_error",
            message: "Failed to clear wrapped biometric UserKey (OSStatus \(status)).",
            details: nil
          )
        )
      }
    }
  }

  private static func hasWrappedUserKey() -> Bool {
    guard var query = wrappedUserKeyBaseQuery(accountId: nil) else {
      return false
    }
    let silentContext = LAContext()
    silentContext.interactionNotAllowed = true
    query[kSecReturnAttributes as String] = true
    query[kSecReturnData as String] = false
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    query[kSecUseAuthenticationContext as String] = silentContext

    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    return status == errSecSuccess || status == errSecInteractionNotAllowed
  }

  private static func wrappedUserKeyBaseQuery(accountId: String?) -> [String: Any]? {
    // Fail closed when the shared AutoFill Keychain Access Group is unconfigured.
    guard let sharedGroup = sharedKeychainAccessGroup() else {
      return nil
    }
    var query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: wrappedUserKeyService,
      kSecAttrAccessGroup as String: sharedGroup,
    ]
    if let accountId, !accountId.isEmpty {
      query[kSecAttrAccount as String] = accountId
    }
    return query
  }

  private static func keystoreBaseQuery(accountId: String, key: String) -> [String: Any]? {
    // Fail closed when the private Keychain Access Group is unconfigured so private items
    // never inherit or leak into the shared AutoFill Keychain Access Group.
    guard let privateGroup = privateKeychainAccessGroup() else {
      return nil
    }
    // Length-prefixed composite key prevents delimiter collisions across arbitrary account IDs.
    let scopedAccount = "\(accountId.utf8.count):\(accountId):\(key)"
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: keystoreService,
      kSecAttrAccount as String: scopedAccount,
      kSecAttrAccessGroup as String: privateGroup,
    ]
  }

  private static func resolvedAppGroupIdentifier() -> String? {
    if let configured = Bundle.main.object(forInfoDictionaryKey: "FWAppGroupIdentifier") as? String,
       !configured.isEmpty,
       !configured.contains("$(") {
      return configured
    }
    return defaultAppGroupIdentifier
  }

  private static func sharedKeychainAccessGroup() -> String? {
    if let configured = Bundle.main.object(forInfoDictionaryKey: "FWKeychainAccessGroup") as? String,
       !configured.isEmpty,
       !configured.contains("$("),
       hasValidTeamIDPrefix(configured) {
      return configured
    }
    return nil
  }

  private static func privateKeychainAccessGroup() -> String? {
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

  private static func hasValidTeamIDPrefix(_ value: String) -> Bool {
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
}

/// Lightweight camera QR scanner modal used by `scanQrCode`.
/// Never logs scanned payloads because `otpauth://` URIs carry TOTP secrets.
private final class FwQrScannerViewController: UIViewController,
  AVCaptureMetadataOutputObjectsDelegate,
  UIAdaptivePresentationControllerDelegate {
  private let captureSession = AVCaptureSession()
  private let sessionQueue = DispatchQueue(label: "com.freshwarden.qr-scanner")
  private var previewLayer: AVCaptureVideoPreviewLayer?
  private var onComplete: ((String?) -> Void)?
  private var didFinish = false

  init(onComplete: @escaping (String?) -> Void) {
    self.onComplete = onComplete
    super.init(nibName: nil, bundle: nil)
  }

  @available(*, unavailable)
  required init?(coder: NSCoder) {
    fatalError("init(coder:) has not been implemented")
  }

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black

    let preview = AVCaptureVideoPreviewLayer(session: captureSession)
    preview.videoGravity = .resizeAspectFill
    preview.frame = view.bounds
    view.layer.addSublayer(preview)
    self.previewLayer = preview

    let cancelButton = UIButton(type: .system)
    cancelButton.setTitle("Cancel", for: .normal)
    cancelButton.setTitleColor(.white, for: .normal)
    cancelButton.backgroundColor = UIColor.black.withAlphaComponent(0.6)
    cancelButton.layer.cornerRadius = 8
    cancelButton.contentEdgeInsets = UIEdgeInsets(top: 10, left: 18, bottom: 10, right: 18)
    cancelButton.translatesAutoresizingMaskIntoConstraints = false
    cancelButton.addTarget(self, action: #selector(handleCancel), for: .touchUpInside)
    view.addSubview(cancelButton)

    NSLayoutConstraint.activate([
      cancelButton.centerXAnchor.constraint(equalTo: view.safeAreaLayoutGuide.centerXAnchor),
      cancelButton.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -24),
    ])

    configureCaptureSession()
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    previewLayer?.frame = view.bounds
  }

  override func viewWillDisappear(_ animated: Bool) {
    super.viewWillDisappear(animated)
    stopSession()
  }

  override func viewDidDisappear(_ animated: Bool) {
    super.viewDidDisappear(animated)
    if isBeingDismissed || presentingViewController == nil {
      finish(with: nil, dismiss: false)
    }
  }

  deinit {
    let session = captureSession
    sessionQueue.async {
      if session.isRunning {
        session.stopRunning()
      }
    }
    if !didFinish, let callback = onComplete {
      didFinish = true
      onComplete = nil
      DispatchQueue.main.async {
        callback(nil)
      }
    }
  }

  private func configureCaptureSession() {
    sessionQueue.async { [weak self] in
      guard let self else { return }
      guard let device = AVCaptureDevice.default(for: .video),
            let input = try? AVCaptureDeviceInput(device: device),
            self.captureSession.canAddInput(input) else {
        DispatchQueue.main.async {
          self.finish(with: nil, dismiss: true)
        }
        return
      }

      self.captureSession.beginConfiguration()
      self.captureSession.addInput(input)

      let metadataOutput = AVCaptureMetadataOutput()
      guard self.captureSession.canAddOutput(metadataOutput) else {
        self.captureSession.commitConfiguration()
        DispatchQueue.main.async {
          self.finish(with: nil, dismiss: true)
        }
        return
      }

      self.captureSession.addOutput(metadataOutput)
      metadataOutput.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
      metadataOutput.metadataObjectTypes = [.qr]
      self.captureSession.commitConfiguration()
      self.captureSession.startRunning()
    }
  }

  private func stopSession() {
    sessionQueue.async { [weak self] in
      guard let self, self.captureSession.isRunning else { return }
      self.captureSession.stopRunning()
    }
  }

  @objc private func handleCancel() {
    finish(with: nil, dismiss: true)
  }

  func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
    finish(with: nil, dismiss: false)
  }

  func metadataOutput(
    _ output: AVCaptureMetadataOutput,
    didOutput metadataObjects: [AVMetadataObject],
    from connection: AVCaptureConnection
  ) {
    guard !didFinish,
          let readable = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
          readable.type == .qr,
          let payload = readable.stringValue else {
      return
    }
    finish(with: payload, dismiss: true)
  }

  private func finish(with value: String?, dismiss: Bool) {
    guard !didFinish else { return }
    didFinish = true
    stopSession()
    let callback = onComplete
    onComplete = nil
    if dismiss {
      dismiss(animated: true) {
        callback?(value)
      }
    } else {
      callback?(value)
    }
  }
}
