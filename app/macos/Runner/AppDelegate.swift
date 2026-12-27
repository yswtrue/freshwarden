import Cocoa
import FlutterMacOS
import LocalAuthentication

@main
class AppDelegate: FlutterAppDelegate {
  private static let biometricsChannelName = "com.freshwarden/biometrics"
  private var biometricsChannel: FlutterMethodChannel?

  override func applicationDidFinishLaunching(_ notification: Notification) {
    super.applicationDidFinishLaunching(notification)

    if let controller = mainFlutterWindow?.contentViewController as? FlutterViewController {
      let channel = FlutterMethodChannel(
        name: Self.biometricsChannelName,
        binaryMessenger: controller.engine.binaryMessenger
      )
      channel.setMethodCallHandler { [weak self] call, result in
        self?.handleBiometricsCall(call, result: result)
      }
      self.biometricsChannel = channel
    }
  }

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    // Keep the app alive in the tray when the user closes the window with Cmd+W.
    return false
  }

  override func applicationShouldHandleReopen(
    _ sender: NSApplication,
    hasVisibleWindows flag: Bool
  ) -> Bool {
    if !flag {
      mainFlutterWindow?.makeKeyAndOrderFront(self)
      sender.activate(ignoringOtherApps: true)
    }
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }

  private func handleBiometricsCall(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "isAvailable":
      let args = call.arguments as? [String: Any]
      let allowDevicePasscode = (args?["allowDevicePasscode"] as? Bool) ?? true
      let policy: LAPolicy = allowDevicePasscode
        ? .deviceOwnerAuthentication
        : .deviceOwnerAuthenticationWithBiometrics
      let context = LAContext()
      var error: NSError?
      let available = context.canEvaluatePolicy(policy, error: &error)
      result(available)

    case "capability":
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
        notice = "Touch ID or macOS login password available."
      } else if ownerAvailable {
        available = true
        assurance = "softwareGated"
        notice = "macOS login password authentication available (biometrics not enrolled)."
      } else {
        available = false
        assurance = "unavailable"
        notice = ownerError?.localizedDescription
          ?? bioError?.localizedDescription
          ?? "System authentication is unavailable."
      }

      var payload: [String: Any] = [
        "available": available,
        "assurance": assurance,
      ]
      if let notice {
        payload["notice"] = notice
      }
      result(payload)

    case "authenticate":
      let args = call.arguments as? [String: Any]
      let trimmedReason = (args?["reason"] as? String)?
        .trimmingCharacters(in: .whitespacesAndNewlines)
      let reason = (trimmedReason?.isEmpty == false)
        ? trimmedReason!
        : "Unlock FreshWarden vault"
      let allowDevicePasscode = (args?["allowDevicePasscode"] as? Bool) ?? true
      let policy: LAPolicy = allowDevicePasscode
        ? .deviceOwnerAuthentication
        : .deviceOwnerAuthenticationWithBiometrics

      let context = LAContext()
      var canEvaluateError: NSError?
      guard context.canEvaluatePolicy(policy, error: &canEvaluateError) else {
        result(
          FlutterError(
            code: "biometrics_unavailable",
            message: canEvaluateError?.localizedDescription ?? "Biometric authentication is unavailable.",
            details: nil
          )
        )
        return
      }

      context.evaluatePolicy(policy, localizedReason: reason) { success, authError in
        DispatchQueue.main.async {
          if success {
            result(true)
            return
          }
          if let laError = authError as? LAError {
            switch laError.code {
            case .userCancel, .systemCancel, .appCancel:
              result(false)
              return
            default:
              break
            }
          }
          result(
            FlutterError(
              code: "biometrics_failed",
              message: authError?.localizedDescription ?? "Biometric authentication failed.",
              details: nil
            )
          )
        }
      }

    default:
      result(FlutterMethodNotImplemented)
    }
  }
}
