import 'dart:io';

import 'package:flutter/services.dart';

import '../mobile/mobile_platform_channel.dart';

/// Shared native channel implemented by desktop runners (Linux GTK / macOS Swift).
const MethodChannel desktopNativeChannel =
    MethodChannel('com.freshwarden/desktop_native');

/// Notification action token that opens macOS Accessibility settings when clicked.
const String desktopNotificationActionOpenAccessibility =
    'open_accessibility_settings';

/// Thin injectable abstraction for OS desktop notifications.
abstract class DesktopNotificationHost {
  Future<void> showNotification({
    required String title,
    required String body,
    bool urgent = false,
    String? action,
  });

  /// Closes any active OS notifications previously shown by FreshWarden.
  Future<void> dismissNotifications();
}

/// Thin injectable abstraction for querying and opening OS permission settings.
abstract class DesktopPermissionHost {
  /// Returns `true`/`false` on macOS for Accessibility trust, or `null` on other platforms.
  Future<bool?> getAccessibilityTrusted();

  /// Opens OS Accessibility permission settings (macOS).
  Future<void> openAccessibilitySettings({bool prompt = true});
}

/// Production [DesktopPermissionHost] backed by `desktopNativeChannel` on macOS.
class NativeDesktopPermissionHost implements DesktopPermissionHost {
  const NativeDesktopPermissionHost({
    MethodChannel channel = desktopNativeChannel,
    this.isMacOsOverride,
  }) : _channel = channel;

  final MethodChannel _channel;
  final bool? isMacOsOverride;

  bool get _isMac =>
      isMacOsOverride ?? (isDesktopPlatform && Platform.isMacOS);

  @override
  Future<bool?> getAccessibilityTrusted() async {
    if (!_isMac) return null;
    try {
      final res = await _channel
          .invokeMapMethod<String, Object?>('getAccessibilityStatus');
      final trusted = res?['trusted'];
      return trusted is bool ? trusted : null;
    } catch (_) {
      return null;
    }
  }

  @override
  Future<void> openAccessibilitySettings({bool prompt = true}) async {
    if (!_isMac) return;
    try {
      await _channel.invokeMethod<bool>(
        'openAccessibilitySettings',
        <String, Object?>{'prompt': prompt},
      );
    } on MissingPluginException {
      await _openMacOsAccessibilityPane();
    } on PlatformException {
      await _openMacOsAccessibilityPane();
    }
  }

  Future<void> _openMacOsAccessibilityPane() async {
    try {
      await Process.run(
        'open',
        const [
          'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility',
        ],
      );
    } catch (_) {
      // Ignore if `open` is unavailable in headless environments.
    }
  }
}

/// Cross-platform native desktop notification host.
///
/// - **Linux**: invokes `org.freedesktop.Notifications.Notify` over D-Bus via
///   `desktopNativeChannel` (supports click-to-raise on the main window).
/// - **macOS**: invokes `UNUserNotificationCenter` via `desktopNativeChannel`
///   (click-to-raise + dismiss), falling back to `osascript` with argv
///   parameters (zero shell/AppleScript injection) when unbundled or denied.
/// - **Windows**: invokes a Toast notification via PowerShell reading
///   environment variables with XML escaping (zero script injection).
///
/// Security invariant: callers must never pass secrets, passwords, or private
/// keys in [title] or [body].
class NativeDesktopNotificationHost implements DesktopNotificationHost {
  const NativeDesktopNotificationHost({
    MethodChannel channel = desktopNativeChannel,
    this.isMacOsOverride,
    this.osascriptFallback,
  }) : _channel = channel;

  final MethodChannel _channel;
  final bool? isMacOsOverride;
  final Future<void> Function(String title, String body)? osascriptFallback;

  @override
  Future<void> showNotification({
    required String title,
    required String body,
    bool urgent = false,
    String? action,
  }) async {
    final isMac = isMacOsOverride ?? (!isDesktopPlatform ? false : Platform.isMacOS);
    if (!isDesktopPlatform && isMacOsOverride == null) return;
    try {
      if (isMacOsOverride == null && Platform.isLinux) {
        await _channel.invokeMethod<void>(
          'showNotification',
          <String, Object?>{
            'title': title,
            'body': body,
            'urgent': urgent,
          },
        );
      } else if (isMac) {
        try {
          await _channel.invokeMethod<void>(
            'showNotification',
            <String, Object?>{
              'title': title,
              'body': body,
              'urgent': urgent,
              if (action != null && action.isNotEmpty) 'action': action,
            },
          );
        } on MissingPluginException {
          await _runOsascriptFallback(title, body);
        } on PlatformException {
          await _runOsascriptFallback(title, body);
        }
      } else if (Platform.isWindows) {
        const script = r'''
$t = [System.Security.SecurityElement]::Escape($env:FW_NOTIF_TITLE)
$b = [System.Security.SecurityElement]::Escape($env:FW_NOTIF_BODY)
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual></toast>")
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("FreshWarden").Show($toast)
''';
        await Process.run(
          'powershell.exe',
          const [
            '-NoProfile',
            '-NonInteractive',
            '-WindowStyle',
            'Hidden',
            '-Command',
            script,
          ],
          environment: {
            'FW_NOTIF_TITLE': title,
            'FW_NOTIF_BODY': body,
          },
        );
      }
    } catch (_) {
      // Degrade gracefully on headless CI or desktops without notification daemons.
    }
  }

  Future<void> _runOsascriptFallback(String title, String body) async {
    final fallback = osascriptFallback;
    if (fallback != null) {
      await fallback(title, body);
      return;
    }
    await Process.run(
      'osascript',
      [
        '-e',
        'on run argv',
        '-e',
        'display notification (item 2 of argv) with title (item 1 of argv)',
        '-e',
        'end run',
        '--',
        title,
        body,
      ],
    );
  }

  @override
  Future<void> dismissNotifications() async {
    final isMac = isMacOsOverride ?? (isDesktopPlatform && Platform.isMacOS);
    final isLinux = isMacOsOverride == null && isDesktopPlatform && Platform.isLinux;
    if (!isLinux && !isMac) return;
    try {
      await _channel.invokeMethod<void>('dismissNotifications');
    } catch (_) {
      // Ignore on headless CI or unsupported runners.
    }
  }
}
