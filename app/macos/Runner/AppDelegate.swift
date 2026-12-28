import ApplicationServices
import Cocoa
import FlutterMacOS
import LocalAuthentication
import UserNotifications

@main
class AppDelegate: FlutterAppDelegate {
  override func applicationDidFinishLaunching(_ notification: Notification) {
    super.applicationDidFinishLaunching(notification)

    if let controller = mainFlutterWindow?.contentViewController as? FlutterViewController {
      MacOsPlatformBridge.shared.register(with: controller, window: mainFlutterWindow)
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
      (MacOsPlatformBridge.shared.flutterWindow ?? mainFlutterWindow)?.makeKeyAndOrderFront(self)
      sender.activate(ignoringOtherApps: true)
    }
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}

/// Shared macOS native channel bridge registered synchronously inside
/// `MainFlutterWindow.awakeFromNib()` (and idempotently in `applicationDidFinishLaunching`)
/// so `com.freshwarden/biometrics` and `com.freshwarden/desktop_native` are ready before
/// Dart executes `_bootstrap()`.
final class MacOsPlatformBridge: NSObject, UNUserNotificationCenterDelegate {
  static let shared = MacOsPlatformBridge()

  private static let biometricsChannelName = "com.freshwarden/biometrics"
  private static let desktopNativeChannelName = "com.freshwarden/desktop_native"
  private static let openAccessibilityAction = "open_accessibility_settings"

  weak var flutterWindow: NSWindow?
  private var biometricsChannel: FlutterMethodChannel?
  private var desktopNativeChannel: FlutterMethodChannel?

  private static var isAppBundle: Bool {
    Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil
  }

  func register(with controller: FlutterViewController, window: NSWindow? = nil) {
    if let window {
      flutterWindow = window
    }
    if Self.isAppBundle {
      UNUserNotificationCenter.current().delegate = self
    }

    let messenger = controller.engine.binaryMessenger
    if biometricsChannel == nil {
      let bioChannel = FlutterMethodChannel(
        name: Self.biometricsChannelName,
        binaryMessenger: messenger
      )
      bioChannel.setMethodCallHandler { [weak self] call, result in
        self?.handleBiometricsCall(call, result: result)
      }
      biometricsChannel = bioChannel
    }

    if desktopNativeChannel == nil {
      let nativeChannel = FlutterMethodChannel(
        name: Self.desktopNativeChannelName,
        binaryMessenger: messenger
      )
      nativeChannel.setMethodCallHandler { [weak self] call, result in
        self?.handleDesktopNativeCall(call, result: result)
      }
      desktopNativeChannel = nativeChannel
    }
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
        _ = context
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

  // MARK: - Native Desktop Notifications (UNUserNotificationCenter)

  private func handleDesktopNativeCall(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    switch call.method {
    case "showNotification":
      guard Self.isAppBundle else {
        result(
          FlutterError(
            code: "unbundled_app",
            message: "UNUserNotificationCenter requires a .app bundle.",
            details: nil
          )
        )
        return
      }
      let args = call.arguments as? [String: Any]
      let title = (args?["title"] as? String) ?? "FreshWarden"
      let body = (args?["body"] as? String) ?? ""
      let urgent = (args?["urgent"] as? Bool) ?? false
      let action = args?["action"] as? String

      let center = UNUserNotificationCenter.current()
      center.getNotificationSettings { settings in
        let enqueue: () -> Void = {
          let content = UNMutableNotificationContent()
          content.title = title
          content.body = body
          if let action, !action.isEmpty {
            content.userInfo = ["action": action]
          }
          if urgent {
            content.sound = .default
          }
          if #available(macOS 12.0, *) {
            content.interruptionLevel = urgent ? .timeSensitive : .active
          }
          let request = UNNotificationRequest(
            identifier: "freshwarden.\(UUID().uuidString)",
            content: content,
            trigger: nil
          )
          center.add(request) { error in
            DispatchQueue.main.async {
              if let error {
                result(
                  FlutterError(
                    code: "notification_failed",
                    message: error.localizedDescription,
                    details: nil
                  )
                )
              } else {
                result(nil)
              }
            }
          }
        }

        switch settings.authorizationStatus {
        case .authorized, .provisional:
          enqueue()
        case .notDetermined:
          center.requestAuthorization(options: [.alert, .sound]) { granted, error in
            if granted {
              enqueue()
            } else {
              DispatchQueue.main.async {
                result(
                  FlutterError(
                    code: "notification_denied",
                    message: error?.localizedDescription ?? "Notification permission was denied.",
                    details: nil
                  )
                )
              }
            }
          }
        default:
          DispatchQueue.main.async {
            result(
              FlutterError(
                code: "notification_denied",
                message: "Notification permission is not granted.",
                details: nil
              )
            )
          }
        }
      }

    case "dismissNotifications":
      if Self.isAppBundle {
        let center = UNUserNotificationCenter.current()
        center.removeAllDeliveredNotifications()
        center.removeAllPendingNotificationRequests()
      }
      result(nil)

    case "getAccessibilityStatus":
      result(["trusted": AXIsProcessTrusted()])

    case "openAccessibilitySettings":
      let args = call.arguments as? [String: Any]
      let prompt = (args?["prompt"] as? Bool) ?? true
      openAccessibilitySettings(prompt: prompt)
      result(AXIsProcessTrusted())

    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func openAccessibilitySettings(prompt: Bool) {
    if prompt {
      let key = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
      _ = AXIsProcessTrustedWithOptions([key: true] as CFDictionary)
    }
    if let url = URL(
      string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
    ) {
      NSWorkspace.shared.open(url)
    }
  }

  func userNotificationCenter(
    _ center: UNUserNotificationCenter,
    willPresent notification: UNNotification,
    withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
  ) {
    var options: UNNotificationPresentationOptions = [.banner, .list]
    if notification.request.content.sound != nil {
      options.insert(.sound)
    }
    completionHandler(options)
  }

  func userNotificationCenter(
    _ center: UNUserNotificationCenter,
    didReceive response: UNNotificationResponse,
    withCompletionHandler completionHandler: @escaping () -> Void
  ) {
    let action = response.notification.request.content.userInfo["action"] as? String
    DispatchQueue.main.async { [weak self] in
      if action == Self.openAccessibilityAction {
        self?.openAccessibilitySettings(prompt: true)
      } else {
        let targetWindow = self?.flutterWindow ?? (NSApp.delegate as? AppDelegate)?.mainFlutterWindow
        targetWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
      }
      completionHandler()
    }
  }
}
