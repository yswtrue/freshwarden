import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:hotkey_manager/hotkey_manager.dart';
import 'package:window_manager/window_manager.dart';

import '../mobile/mobile_platform_channel.dart';
import 'desktop_notification.dart';

/// Thin injectable abstraction over the desktop window manager.
abstract class DesktopWindowHost {
  Future<void> ensureInitialized();
  Future<void> setPreventClose(bool preventClose);
  Future<void> showWindow({bool urgent = false});
  Future<void> hideWindow();
  Future<void> focusWindow();
  Future<bool> isVisible();
  void addCloseListener(VoidCallback onCloseRequested);
  void removeCloseListener(VoidCallback onCloseRequested);
  Future<void> dispose();
}

/// Thin injectable abstraction over global hotkey registration.
abstract class HotkeyHost {
  Future<void> ensureInitialized();
  Future<void> registerHotkey(String accelerator, VoidCallback onPressed);
  Future<void> unregisterAll();
  Future<void> dispose();
}

/// Thin injectable abstraction for exiting the desktop app process.
abstract class ProcessExitHost {
  void exitUiProcess([int code = 0]);
}

/// Production [ProcessExitHost] that terminates only the Flutter UI process.
class RealProcessExitHost implements ProcessExitHost {
  const RealProcessExitHost();

  @override
  void exitUiProcess([int code = 0]) {
    exit(code);
  }
}

/// Production [DesktopWindowHost] routing Linux window calls onto the GTK3 main
/// thread (`com.freshwarden/desktop_native`) to avoid `dart:ffi` GTK thread races
/// and Wayland/Impeller swapchain stalls, while using `window_manager` 0.7.x
/// (`nativeapi`) on macOS and Windows.
class WindowManagerDesktopHost implements DesktopWindowHost {
  WindowManagerDesktopHost();

  final List<VoidCallback> _closeListeners = [];
  Window? _window;
  ListenerId? _listenerId;
  bool _preventClose = false;

  Window? _resolveWindow() {
    final current = WindowManager.instance.getCurrent() ??
        WindowManager.instance.getAll().firstOrNull;
    if (current != null && (_window == null || _window!.id != current.id)) {
      _detachListener();
      _window = current;
      _listenerId = current.addListener(_onWindowEvent);
    }
    return _window;
  }

  void _detachListener() {
    final win = _window;
    final id = _listenerId;
    if (win != null && id != null) {
      try {
        win.removeListener(id);
      } catch (_) {}
    }
    _listenerId = null;
  }

  void _onWindowEvent(WindowEvent event) {
    if (event is WindowCloseRequestedEvent) {
      if (_preventClose) {
        event.request.cancel();
      }
      for (final listener in List<VoidCallback>.of(_closeListeners)) {
        listener();
      }
    }
  }

  Future<Object?> _onLinuxNativeCall(MethodCall call) async {
    if (call.method == 'onWindowClose') {
      for (final listener in List<VoidCallback>.of(_closeListeners)) {
        listener();
      }
    }
    return null;
  }

  @override
  Future<void> ensureInitialized() async {
    if (!isDesktopPlatform) return;
    if (Platform.isLinux) {
      desktopNativeChannel.setMethodCallHandler(_onLinuxNativeCall);
      return;
    }
    try {
      _resolveWindow();
    } catch (_) {
      // Headless tests or unsupported platforms degrade gracefully.
    }
  }

  @override
  Future<void> setPreventClose(bool preventClose) async {
    if (!isDesktopPlatform) return;
    _preventClose = preventClose;
    if (Platform.isLinux) {
      try {
        await desktopNativeChannel.invokeMethod<void>(
          'setPreventClose',
          <String, Object?>{'preventClose': preventClose},
        );
      } catch (_) {}
      return;
    }
    try {
      _resolveWindow();
    } catch (_) {
      // Ignore unsupported platforms.
    }
  }

  @override
  Future<void> showWindow({bool urgent = false}) async {
    if (!isDesktopPlatform) return;
    if (Platform.isLinux) {
      try {
        await desktopNativeChannel.invokeMethod<void>(
          'showWindow',
          <String, Object?>{'urgent': urgent},
        );
      } catch (_) {}
      return;
    }
    try {
      final window = _resolveWindow();
      if (window == null) return;
      if (window.isMinimized) {
        window.restore();
      }
      window.isVisibleInTaskbar = true;
      window.show();
      if (urgent) {
        bool wasAlwaysOnTop = false;
        try {
          wasAlwaysOnTop = window.isAlwaysOnTop;
          if (!wasAlwaysOnTop) {
            window.isAlwaysOnTop = true;
          }
        } catch (_) {}
        window.focus();
        if (!wasAlwaysOnTop) {
          try {
            window.isAlwaysOnTop = false;
          } catch (_) {}
        }
      } else {
        window.focus();
      }
    } catch (_) {}
  }

  @override
  Future<void> hideWindow() async {
    if (!isDesktopPlatform) return;
    if (Platform.isLinux) {
      try {
        await desktopNativeChannel.invokeMethod<void>('hideWindow');
      } catch (_) {}
      return;
    }
    try {
      _resolveWindow()?.hide();
    } catch (_) {}
  }

  @override
  Future<void> focusWindow() async {
    if (!isDesktopPlatform) return;
    if (Platform.isLinux) {
      try {
        await desktopNativeChannel.invokeMethod<void>('focusWindow');
      } catch (_) {}
      return;
    }
    try {
      final window = _resolveWindow();
      if (window == null) return;
      if (window.isMinimized) {
        window.restore();
      }
      window.focus();
    } catch (_) {}
  }

  @override
  Future<bool> isVisible() async {
    if (!isDesktopPlatform) return true;
    if (Platform.isLinux) {
      try {
        return await desktopNativeChannel.invokeMethod<bool>('isVisible') ??
            true;
      } catch (_) {
        return true;
      }
    }
    try {
      return _resolveWindow()?.isVisible ?? true;
    } catch (_) {
      return true;
    }
  }

  @override
  void addCloseListener(VoidCallback onCloseRequested) {
    _closeListeners.add(onCloseRequested);
  }

  @override
  void removeCloseListener(VoidCallback onCloseRequested) {
    _closeListeners.remove(onCloseRequested);
  }

  @override
  Future<void> dispose() async {
    if (isDesktopPlatform) {
      if (Platform.isLinux) {
        desktopNativeChannel.setMethodCallHandler(null);
      } else {
        _detachListener();
        _window = null;
      }
    }
    _closeListeners.clear();
  }
}

/// Parses a human-readable hotkey string such as `"Ctrl+Shift+Space"` into a [HotKey].
HotKey? parseHotkeyAccelerator(
  String accelerator, {
  String identifier = 'freshwarden_quick_access',
}) {
  final parts = accelerator
      .split('+')
      .map((part) => part.trim())
      .where((part) => part.isNotEmpty)
      .toList(growable: false);
  if (parts.isEmpty) return null;

  final modifiers = <HotKeyModifier>[];
  LogicalKeyboardKey? key;

  for (final part in parts) {
    final lower = part.toLowerCase();
    switch (lower) {
      case 'ctrl':
      case 'control':
        modifiers.add(HotKeyModifier.control);
      case 'shift':
        modifiers.add(HotKeyModifier.shift);
      case 'alt':
      case 'option':
        modifiers.add(HotKeyModifier.alt);
      case 'meta':
      case 'cmd':
      case 'command':
      case 'super':
      case 'win':
        modifiers.add(HotKeyModifier.meta);
      default:
        key = _parseLogicalKey(lower);
        if (key == null) return null;
    }
  }

  if (key == null) return null;
  return HotKey(
    identifier: identifier,
    key: key,
    modifiers: modifiers,
    scope: HotKeyScope.system,
  );
}

/// Returns `true` when [event] is a [KeyDownEvent] matching [accelerator]
/// (key + exact modifier set).
bool matchesHotkeyKeyEvent(KeyEvent event, String accelerator) {
  if (event is! KeyDownEvent) return false;
  final hotKey = parseHotkeyAccelerator(accelerator);
  if (hotKey == null) return false;
  if (event.logicalKey != hotKey.key) return false;
  final mods = hotKey.modifiers ?? const <HotKeyModifier>[];
  final hw = HardwareKeyboard.instance;
  return hw.isControlPressed == mods.contains(HotKeyModifier.control) &&
      hw.isShiftPressed == mods.contains(HotKeyModifier.shift) &&
      hw.isAltPressed == mods.contains(HotKeyModifier.alt) &&
      hw.isMetaPressed == mods.contains(HotKeyModifier.meta);
}

LogicalKeyboardKey? _parseLogicalKey(String lower) {
  switch (lower) {
    case 'space':
      return LogicalKeyboardKey.space;
    case 'enter':
    case 'return':
      return LogicalKeyboardKey.enter;
    case 'tab':
      return LogicalKeyboardKey.tab;
    case 'escape':
    case 'esc':
      return LogicalKeyboardKey.escape;
    case 'slash':
    case '/':
      return LogicalKeyboardKey.slash;
    case 'backslash':
    case '\\':
      return LogicalKeyboardKey.backslash;
    case 'semicolon':
    case ';':
      return LogicalKeyboardKey.semicolon;
    case 'quote':
    case "'":
      return LogicalKeyboardKey.quote;
    case 'comma':
    case ',':
      return LogicalKeyboardKey.comma;
    case 'period':
    case '.':
      return LogicalKeyboardKey.period;
  }

  if (lower.length == 1) {
    final code = lower.codeUnitAt(0);
    if (code >= 0x61 && code <= 0x7a) {
      return LogicalKeyboardKey(0x00000061 + (code - 0x61));
    }
    if (code >= 0x30 && code <= 0x39) {
      return LogicalKeyboardKey(0x00000030 + (code - 0x30));
    }
  }

  final fMatch = RegExp(r'^f([1-9]|1[0-2])$').firstMatch(lower);
  if (fMatch != null) {
    final num = int.parse(fMatch.group(1)!);
    // Flutter 3.50.4 LogicalKeyboardKey.f1..f12 are 0x00100000801..0x0010000080c.
    return LogicalKeyboardKey(0x00100000801 + num - 1);
  }

  return null;
}

/// Production [HotkeyHost] wrapping `hotkey_manager` (0.2.x CMake plugin).
class HotkeyManagerHost implements HotkeyHost {
  HotkeyManagerHost();

  @override
  Future<void> ensureInitialized() async {
    if (!isDesktopPlatform) return;
    try {
      await hotKeyManager.unregisterAll();
    } catch (_) {
      // Wayland compositors without GlobalShortcuts portal may not support this.
    }
  }

  @override
  Future<void> registerHotkey(String accelerator, VoidCallback onPressed) async {
    if (!isDesktopPlatform) return;
    final hotKey = parseHotkeyAccelerator(accelerator);
    if (hotKey == null) return;
    try {
      await hotKeyManager.unregisterAll();
      await hotKeyManager.register(
        hotKey,
        keyDownHandler: (_) => onPressed(),
      );
    } on PlatformException {
      // Degrade gracefully when OS compositor restricts global shortcuts.
    } catch (_) {
      // Ignore unsupported desktop backends.
    }
  }

  @override
  Future<void> unregisterAll() async {
    if (!isDesktopPlatform) return;
    try {
      await hotKeyManager.unregisterAll();
    } catch (_) {
      // Ignore teardown errors.
    }
  }

  @override
  Future<void> dispose() async {
    await unregisterAll();
  }
}

/// Coordinates close-to-tray vs full quit (stopping `fw-agent`) and global Quick Access hotkey.
///
/// Security & reliability invariants:
/// - Clicking window `[X]` hides the window to the system tray by default while
///   keeping the Flutter process, tray icon, global hotkey, Quick Access, and
///   clipboard auto-clear ownership alive.
/// - Triggering [quitApp] (from tray Quit or window `[X]` with close-to-tray disabled)
///   gracefully locks and shuts down `fw-agent` before exiting the app process.
class WindowLifecycleController {
  WindowLifecycleController({
    required this.windowHost,
    required this.hotkeyHost,
    required this.processExitHost,
    required this.closeToTrayReader,
    this.onShutdownAgent,
    this.onDisposeTray,
  });

  final DesktopWindowHost windowHost;
  final HotkeyHost hotkeyHost;
  final ProcessExitHost processExitHost;
  final bool Function() closeToTrayReader;
  final Future<void> Function()? onShutdownAgent;
  final Future<void> Function()? onDisposeTray;

  bool _initialized = false;
  bool _quitting = false;
  String? _currentHotkey;
  VoidCallback? _onQuickAccess;

  Future<void> initialize({
    required String globalHotkey,
    required VoidCallback onQuickAccess,
  }) async {
    if (_initialized) return;
    _initialized = true;
    _onQuickAccess = onQuickAccess;
    await windowHost.ensureInitialized();
    await windowHost.setPreventClose(true);
    windowHost.addCloseListener(_handleCloseRequested);
    await hotkeyHost.ensureInitialized();
    await updateHotkey(globalHotkey, onQuickAccess: onQuickAccess);
  }

  Future<void> updateHotkey(
    String globalHotkey, {
    VoidCallback? onQuickAccess,
  }) async {
    if (onQuickAccess != null) {
      _onQuickAccess = onQuickAccess;
    }
    final handler = _onQuickAccess;
    if (handler == null) return;
    final trimmed = globalHotkey.trim();
    if (trimmed.isEmpty) {
      _currentHotkey = '';
      await hotkeyHost.unregisterAll();
      return;
    }
    if (parseHotkeyAccelerator(trimmed) == null) {
      throw FormatException('Invalid global hotkey accelerator: "$trimmed".');
    }
    _currentHotkey = trimmed;
    await hotkeyHost.registerHotkey(trimmed, handler);
  }

  String? get currentHotkey => _currentHotkey;

  Future<void> showAndFocus({bool urgent = false}) async {
    await windowHost.showWindow(urgent: urgent);
    await windowHost.focusWindow();
  }

  void _handleCloseRequested() {
    if (closeToTrayReader()) {
      unawaited(windowHost.hideWindow());
    } else {
      unawaited(quitApp());
    }
  }

  /// Gracefully shuts down `fw-agent` (locking & zeroizing keys) and exits the app process.
  Future<void> quitApp() async {
    if (_quitting) return;
    _quitting = true;
    try {
      await onShutdownAgent?.call().timeout(const Duration(seconds: 2));
    } catch (_) {
      // Never block app exit if fw-agent is already stopped or unreachable.
    }
    try {
      await onDisposeTray?.call().timeout(const Duration(seconds: 2));
    } catch (_) {}
    try {
      await hotkeyHost.dispose();
    } catch (_) {}
    try {
      await windowHost.dispose();
    } catch (_) {}
    processExitHost.exitUiProcess(0);
  }

  Future<void> dispose() async {
    windowHost.removeCloseListener(_handleCloseRequested);
    await hotkeyHost.dispose();
    await windowHost.dispose();
    _initialized = false;
  }
}

/// Resets an idle countdown on user activity and locks the vault on expiry.
class IdleAutoLockTimer {
  IdleAutoLockTimer({
    required this.timeoutReader,
    required this.isUnlockedReader,
    required this.onLock,
  });

  final Duration Function() timeoutReader;
  final bool Function() isUnlockedReader;
  final VoidCallback onLock;

  Timer? _timer;

  void recordActivity() {
    _timer?.cancel();
    if (!isUnlockedReader()) return;
    final timeout = timeoutReader();
    if (timeout <= Duration.zero) return;
    _timer = Timer(timeout, () {
      if (isUnlockedReader()) {
        onLock();
      }
    });
  }

  void cancel() {
    _timer?.cancel();
    _timer = null;
  }

  void dispose() => cancel();
}
