import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:tray_manager/tray_manager.dart';

import '../../l10n/app_localizations.dart';
import '../mobile/mobile_platform_channel.dart';
import 'window_lifecycle.dart';

/// Menu action identifiers exposed by the system tray context menu.
abstract final class TrayActionId {
  static const String openWindow = 'open_window';
  static const String quickAccess = 'quick_access';
  static const String lockNow = 'lock_now';
  static const String quitApp = 'quit_app';
}

/// Immutable descriptor for a single system tray context menu item.
@immutable
class TrayMenuEntry {
  const TrayMenuEntry({
    required this.id,
    required this.label,
    this.isSeparator = false,
    this.enabled = true,
  });

  const TrayMenuEntry.separator()
      : id = '__separator__',
        label = '',
        isSeparator = true,
        enabled = false;

  final String id;
  final String label;
  final bool isSeparator;
  final bool enabled;
}

/// Thin injectable abstraction over the OS system tray.
abstract class TrayHost {
  Future<void> setIcon(String iconPath);
  Future<void> setToolTip(String toolTip);
  Future<void> setContextMenu(List<TrayMenuEntry> entries);
  void setCallbacks({
    VoidCallback? onTrayIconClick,
    ValueChanged<String>? onMenuItemClick,
  });
  Future<void> dispose();
}

/// Production [TrayHost] wrapping `tray_manager` (0.5.x CMake/AppIndicator plugin).
class TrayManagerHost with TrayListener implements TrayHost {
  TrayManagerHost();

  VoidCallback? _onTrayIconClick;
  ValueChanged<String>? _onMenuItemClick;
  bool _listenerRegistered = false;

  void _ensureListener() {
    if (!isDesktopPlatform || _listenerRegistered) return;
    try {
      trayManager.addListener(this);
      _listenerRegistered = true;
    } catch (_) {
      // Ignore unsupported platforms.
    }
  }

  @override
  Future<void> setIcon(String iconPath) async {
    if (!isDesktopPlatform) return;
    _ensureListener();
    try {
      await trayManager.setIcon(iconPath);
    } catch (_) {
      // Missing asset or unsupported tray backend degrades without crashing UI.
    }
  }

  @override
  Future<void> setToolTip(String toolTip) async {
    if (!isDesktopPlatform) return;
    _ensureListener();
    try {
      await trayManager.setToolTip(toolTip);
    } catch (_) {
      // Ignore unsupported tooltip updates.
    }
  }

  @override
  Future<void> setContextMenu(List<TrayMenuEntry> entries) async {
    if (!isDesktopPlatform) return;
    _ensureListener();
    try {
      final menu = Menu(
        items: [
          for (final entry in entries)
            entry.isSeparator
                ? MenuItem.separator()
                : MenuItem(
                    key: entry.id,
                    label: entry.label,
                    disabled: !entry.enabled,
                  ),
        ],
      );
      await trayManager.setContextMenu(menu);
    } catch (_) {
      // Ignore tray backend menu errors gracefully.
    }
  }

  @override
  void setCallbacks({
    VoidCallback? onTrayIconClick,
    ValueChanged<String>? onMenuItemClick,
  }) {
    _onTrayIconClick = onTrayIconClick;
    _onMenuItemClick = onMenuItemClick;
  }

  @override
  void onTrayIconMouseDown() {
    _onTrayIconClick?.call();
  }

  @override
  void onTrayIconRightMouseDown() {
    if (!isDesktopPlatform) return;
    unawaited(trayManager.popUpContextMenu());
  }

  @override
  void onTrayMenuItemClick(MenuItem menuItem) {
    final key = menuItem.key;
    if (key != null) {
      _onMenuItemClick?.call(key);
    }
  }

  @override
  Future<void> dispose() async {
    if (isDesktopPlatform && _listenerRegistered) {
      try {
        trayManager.removeListener(this);
        await trayManager.destroy();
      } catch (_) {}
      _listenerRegistered = false;
    }
  }
}

/// Manages the FreshWarden system tray icon and context menu actions.
///
/// The `"退出 FreshWarden"` action gracefully stops `fw-agent` and exits the app.
class TrayController {
  TrayController({
    required this.trayHost,
    required this.windowHost,
    required this.onOpenQuickAccess,
    required this.onLockVault,
    required this.onQuitApp,
    String? iconAssetPath,
  }) : iconAssetPath = iconAssetPath ?? defaultIconAssetPath;

  static String get defaultIconAssetPath =>
      defaultTargetPlatform == TargetPlatform.windows
          ? 'assets/icons/tray_icon.ico'
          : 'assets/icons/app_icon_256.png';

  final TrayHost trayHost;
  final DesktopWindowHost windowHost;
  final VoidCallback onOpenQuickAccess;
  final VoidCallback onLockVault;
  final VoidCallback onQuitApp;
  final String iconAssetPath;

  static const List<TrayMenuEntry> defaultMenuEntries = [
    TrayMenuEntry(id: TrayActionId.openWindow, label: '打开 FreshWarden'),
    TrayMenuEntry(id: TrayActionId.quickAccess, label: 'Quick Access'),
    TrayMenuEntry(id: TrayActionId.lockNow, label: '立即锁定'),
    TrayMenuEntry.separator(),
    TrayMenuEntry(
      id: TrayActionId.quitApp,
      label: '退出 FreshWarden',
    ),
  ];

  /// Builds locale-aware tray menu entries while preserving exact action IDs.
  static List<TrayMenuEntry> localizedMenuEntries(AppLocalizations l10n) => [
        TrayMenuEntry(id: TrayActionId.openWindow, label: l10n.trayOpenWindow),
        TrayMenuEntry(
          id: TrayActionId.quickAccess,
          label: l10n.trayQuickAccess,
        ),
        TrayMenuEntry(id: TrayActionId.lockNow, label: l10n.trayLockNow),
        const TrayMenuEntry.separator(),
        TrayMenuEntry(id: TrayActionId.quitApp, label: l10n.trayQuitApp),
      ];

  Future<void> initialize() async {
    trayHost.setCallbacks(
      onTrayIconClick: _openMainWindow,
      onMenuItemClick: handleMenuAction,
    );
    // tray_manager requires setIcon before setToolTip on desktop platforms.
    await trayHost.setIcon(iconAssetPath);
    await trayHost.setToolTip('FreshWarden');
    await trayHost.setContextMenu(defaultMenuEntries);
  }

  void _openMainWindow() {
    unawaited(() async {
      await windowHost.showWindow();
      await windowHost.focusWindow();
    }());
  }

  void handleMenuAction(String actionId) {
    switch (actionId) {
      case TrayActionId.openWindow:
        _openMainWindow();
      case TrayActionId.quickAccess:
        onOpenQuickAccess();
      case TrayActionId.lockNow:
        onLockVault();
      case TrayActionId.quitApp:
        onQuitApp();
    }
  }

  Future<void> dispose() => trayHost.dispose();
}
