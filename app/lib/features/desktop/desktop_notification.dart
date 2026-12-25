import 'dart:io';

import 'package:flutter/services.dart';

import '../mobile/mobile_platform_channel.dart';

/// Shared native channel implemented by the Linux GTK runner (`my_application.cc`).
const MethodChannel desktopNativeChannel =
    MethodChannel('com.freshwarden/desktop_native');

/// Thin injectable abstraction for OS desktop notifications.
abstract class DesktopNotificationHost {
  Future<void> showNotification({
    required String title,
    required String body,
    bool urgent = false,
  });

  /// Closes any active OS notifications previously shown by FreshWarden.
  Future<void> dismissNotifications();
}

/// Cross-platform native desktop notification host.
///
/// - **Linux**: invokes `org.freedesktop.Notifications.Notify` over D-Bus via
///   `desktopNativeChannel` (supports click-to-raise on the main window).
/// - **macOS**: invokes `osascript` with argv parameters (zero shell/AppleScript
///   injection; works for ad-hoc signed `.app` bundles).
/// - **Windows**: invokes a Toast notification via PowerShell reading
///   environment variables with XML escaping (zero script injection).
///
/// Security invariant: callers must never pass secrets, passwords, or private
/// keys in [title] or [body].
class NativeDesktopNotificationHost implements DesktopNotificationHost {
  const NativeDesktopNotificationHost();

  @override
  Future<void> showNotification({
    required String title,
    required String body,
    bool urgent = false,
  }) async {
    if (!isDesktopPlatform) return;
    try {
      if (Platform.isLinux) {
        await desktopNativeChannel.invokeMethod<void>(
          'showNotification',
          <String, Object?>{
            'title': title,
            'body': body,
            'urgent': urgent,
          },
        );
      } else if (Platform.isMacOS) {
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

  @override
  Future<void> dismissNotifications() async {
    if (!isDesktopPlatform || !Platform.isLinux) return;
    try {
      await desktopNativeChannel.invokeMethod<void>('dismissNotifications');
    } catch (_) {
      // Ignore on headless CI or unsupported runners.
    }
  }
}
