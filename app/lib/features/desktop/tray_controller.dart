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

/// Production [TrayHost] wrapping `tray_manager` 0.9.x (`nativeapi`).
class TrayManagerHost implements TrayHost {
  TrayManagerHost();

  TrayIcon? _trayIcon;
  Image? _icon;
  Menu? _menu;
  final List<(MenuItem, ListenerId)> _menuItems = [];
  ListenerId? _trayListenerId;
  VoidCallback? _onTrayIconClick;
  ValueChanged<String>? _onMenuItemClick;

  TrayIcon? _ensureTrayIcon() {
    if (!isDesktopPlatform) return null;
    if (_trayIcon != null) return _trayIcon;
    try {
      final tray =
          TrayIcon.createWithIdentifier('com.freshwarden.FreshWarden') ??
              TrayIcon.create();
      if (tray == null) return null;
      _trayIcon = tray;
      _trayListenerId = tray.addListener(_onTrayEvent);
      return tray;
    } catch (_) {
      return null;
    }
  }

  void _onTrayEvent(TrayIconEvent event) {
    switch (event) {
      case TrayIconClickedEvent():
      case TrayIconDoubleClickedEvent():
        _onTrayIconClick?.call();
      case TrayIconRightClickedEvent():
        // Context menu display is handled natively via ContextMenuTrigger.rightClicked
        // (StatusNotifierItem DBusMenu on Linux Wayland/KDE, native tray on macOS/Windows).
        break;
    }
  }

  void _detachMenu() {
    for (final (item, listenerId) in _menuItems) {
      try {
        item.removeListener(listenerId);
        item.dispose();
      } catch (_) {}
    }
    _menuItems.clear();
    final menu = _menu;
    _menu = null;
    if (menu != null) {
      try {
        menu.dispose();
      } catch (_) {}
    }
  }

  @override
  Future<void> setIcon(String iconPath) async {
    final tray = _ensureTrayIcon();
    if (tray == null) return;
    try {
      final image = ImageAsset.fromAsset(iconPath) ?? Image.fromFile(iconPath);
      if (image != null) {
        final previous = _icon;
        _icon = image;
        tray.icon = image;
        previous?.dispose();
      }
      tray.setVisible(true);
    } catch (_) {
      // Missing asset or unsupported tray backend degrades without crashing UI.
    }
  }

  @override
  Future<void> setToolTip(String toolTip) async {
    final tray = _ensureTrayIcon();
    if (tray == null) return;
    try {
      tray.setTooltip(toolTip);
    } catch (_) {
      // Ignore unsupported tooltip updates.
    }
  }

  @override
  Future<void> setContextMenu(List<TrayMenuEntry> entries) async {
    final tray = _ensureTrayIcon();
    if (tray == null) return;
    try {
      final menu = Menu.create();
      if (menu == null) return;
      final newItems = <(MenuItem, ListenerId)>[];
      for (final entry in entries) {
        if (entry.isSeparator) {
          menu.addSeparator();
          continue;
        }
        final item = MenuItem.createWithLabelAndType(
          entry.label,
          MenuItemType.normal,
        );
        if (item == null) continue;
        item.isEnabled = entry.enabled;
        final actionId = entry.id;
        final listenerId = item.addListener((event) {
          if (event is MenuItemClickedEvent) {
            _onMenuItemClick?.call(actionId);
          }
        });
        newItems.add((item, listenerId));
        menu.addItem(item);
      }
      tray.setContextMenu(menu);
      tray.setContextMenuTrigger(ContextMenuTrigger.rightClicked);
      tray.setVisible(true);
      _detachMenu();
      _menu = menu;
      _menuItems.addAll(newItems);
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
  Future<void> dispose() async {
    if (!isDesktopPlatform) return;
    _detachMenu();
    final tray = _trayIcon;
    final id = _trayListenerId;
    if (tray != null) {
      try {
        if (id != null) {
          tray.removeListener(id);
        }
        tray.setVisible(false);
        tray.dispose();
      } catch (_) {}
    }
    _trayListenerId = null;
    _trayIcon = null;
    final icon = _icon;
    _icon = null;
    if (icon != null) {
      try {
        icon.dispose();
      } catch (_) {}
    }
  }
}

/// Manages the FreshWarden system tray icon and context menu actions.
///
/// The `Quit FreshWarden` action gracefully stops `fw-agent` and exits the app.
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
    TrayMenuEntry(id: TrayActionId.openWindow, label: 'Open FreshWarden'),
    TrayMenuEntry(id: TrayActionId.quickAccess, label: 'Quick Access'),
    TrayMenuEntry(id: TrayActionId.lockNow, label: 'Lock Vault'),
    TrayMenuEntry.separator(),
    TrayMenuEntry(
      id: TrayActionId.quitApp,
      label: 'Quit FreshWarden',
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

  Future<void> initialize({AppLocalizations? l10n}) async {
    trayHost.setCallbacks(
      onTrayIconClick: _openMainWindow,
      onMenuItemClick: handleMenuAction,
    );
    // tray_manager requires setIcon before setToolTip on desktop platforms.
    await trayHost.setIcon(iconAssetPath);
    await trayHost.setToolTip('FreshWarden');
    await trayHost.setContextMenu(
      l10n != null ? localizedMenuEntries(l10n) : defaultMenuEntries,
    );
  }

  Future<void> updateLocalization(AppLocalizations l10n) {
    return trayHost.setContextMenu(localizedMenuEntries(l10n));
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
