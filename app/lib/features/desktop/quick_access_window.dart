// ignore_for_file: invalid_use_of_internal_member, implementation_imports

import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/src/foundation/_features.dart' as fw_features;
import 'package:flutter/src/widgets/_window.dart' as fw;
import 'package:flutter/src/widgets/_window_linux.dart' as fw_linux;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:window_manager/windowing.dart';

import '../../l10n/app_localizations.dart';
import '../../theme/desktop_theme.dart';
import '../mobile/mobile_platform_channel.dart';
import 'quick_access_overlay.dart';

/// Returns `true` when the platform supports Flutter's experimental standalone
/// Quick Access multi-window host.
///
/// macOS is excluded because Flutter 3.50.x `MainFlutterWindow` attaches a
/// single-view `FlutterViewController` before Dart starts; calling
/// `InternalFlutter_WindowController_CreateRegularWindow` triggers
/// `-[FlutterEngine enableMultiView]`, which aborts with
/// `NSInternalInconsistencyException` ("Multiview can only be enabled before
/// adding any view controllers."). macOS uses the in-window
/// [QuickAccessOverlay] dialog instead.
bool isStandaloneQuickAccessPlatformSupported({
  required bool isDesktop,
  required bool isMacOs,
}) =>
    isDesktop && !isMacOs;

/// Enables Flutter 3.50.x experimental multi-window APIs on desktop platforms.
///
/// Must be invoked in `main()` before `WidgetsFlutterBinding.ensureInitialized()`.
void enableDesktopMultiWindowIfSupported() {
  if (!isStandaloneQuickAccessPlatformSupported(
    isDesktop: isDesktopPlatform,
    isMacOs: Platform.isMacOS,
  )) {
    return;
  }
  try {
    fw_features.isWindowingEnabled = true;
  } catch (_) {
    // Gracefully stay on single-window modal dialog if unavailable.
  }
}

/// Returns `true` when the runtime can open a native standalone Quick Access window.
///
/// Returns `false` on mobile targets, macOS (single-view FlutterEngine), and in
/// headless `flutter test` environments where `platformDispatcher.engineId` is `null`.
bool canUseStandaloneQuickAccessWindow() {
  if (!isStandaloneQuickAccessPlatformSupported(
    isDesktop: isDesktopPlatform,
    isMacOs: Platform.isMacOS,
  )) {
    return false;
  }
  try {
    return fw_features.isWindowingEnabled &&
        WidgetsBinding.instance.platformDispatcher.engineId != null;
  } catch (_) {
    return false;
  }
}

class _QuickAccessWindowDelegate with fw.WindowControllerDelegate {
  _QuickAccessWindowDelegate({
    required this.onCloseRequested,
    required this.onDestroyed,
  });

  final VoidCallback onCloseRequested;
  final VoidCallback onDestroyed;

  @override
  void onWindowCloseRequested(fw.WindowController controller) {
    onCloseRequested();
  }

  @override
  void onWindowDestroyed() {
    onDestroyed();
  }
}

/// Manages a single native standalone Quick Access window backed by Flutter's
/// single-process multi-window API and bridged to `nativeapi` via `windowing.dart`.
class QuickAccessWindowHandle {
  QuickAccessWindowHandle._(this.controller, this._onCloseRequested) {
    try {
      _wasActivated = controller.isActivated;
    } catch (_) {}
    controller.addListener(_onControllerChanged);
  }

  final fw.WindowController controller;
  final VoidCallback _onCloseRequested;
  bool _wasActivated = false;
  Timer? _blurCloseTimer;
  bool _destroyed = false;

  void _onControllerChanged() {
    if (_destroyed) return;
    bool active;
    try {
      active = controller.isActivated;
    } catch (_) {
      return;
    }
    if (active) {
      _wasActivated = true;
      _blurCloseTimer?.cancel();
      _blurCloseTimer = null;
      return;
    }
    if (_wasActivated && _blurCloseTimer == null) {
      _blurCloseTimer = Timer(const Duration(milliseconds: 120), () {
        _blurCloseTimer = null;
        if (_destroyed) return;
        try {
          if (!controller.isActivated) {
            _onCloseRequested();
          }
        } catch (_) {}
      });
    }
  }

  static QuickAccessWindowHandle open({
    required VoidCallback onCloseRequested,
    required VoidCallback onDestroyed,
    String title = 'FreshWarden — Quick Access',
  }) {
    final controller = fw.WindowController(
      size: const Size(580, 480),
      constraints: const BoxConstraints(
        minWidth: 460,
        minHeight: 360,
        maxWidth: 760,
        maxHeight: 680,
      ),
      title: title,
      delegate: _QuickAccessWindowDelegate(
        onCloseRequested: onCloseRequested,
        onDestroyed: onDestroyed,
      ),
    );
    try {
      if (controller is fw_linux.WindowControllerLinux) {
        controller.setDecorated(false);
      }
    } catch (_) {}
    try {
      final nativeWin = nativeWindowOf(controller);
      nativeWin?.setFrameless(true);
      nativeWin?.isVisibleInTaskbar = false;
      nativeWin?.center();
      nativeWin?.isAlwaysOnTop = true;
    } catch (_) {
      // Wayland compositors may restrict centering, always-on-top, or taskbar hints.
    }
    return QuickAccessWindowHandle._(controller, onCloseRequested);
  }

  void startDragging() {
    if (_destroyed) return;
    try {
      nativeWindowOf(controller)?.startDragging();
    } catch (_) {}
  }

  void activate() {
    if (_destroyed) return;
    try {
      controller.activate();
    } catch (_) {}
  }

  void destroy() {
    if (_destroyed) return;
    _destroyed = true;
    _blurCloseTimer?.cancel();
    _blurCloseTimer = null;
    try {
      controller.removeListener(_onControllerChanged);
    } catch (_) {}
    try {
      controller.destroy();
    } catch (_) {}
  }
}

/// Standalone native window wrapping [QuickAccessOverlay] with shared Riverpod
/// state via [UncontrolledProviderScope].
class QuickAccessStandaloneWindow extends StatelessWidget {
  const QuickAccessStandaloneWindow({
    super.key,
    required this.handle,
    required this.container,
    required this.themeMode,
    required this.locale,
    required this.onDismiss,
    this.onHotkeyDismiss,
    this.onBeforeAutoType,
    this.onAutoTypeFailure,
    this.onUserActivity,
  });

  final QuickAccessWindowHandle handle;
  final ProviderContainer container;
  final ThemeMode themeMode;
  final Locale? locale;
  final VoidCallback onDismiss;
  final VoidCallback? onHotkeyDismiss;
  final Future<void> Function()? onBeforeAutoType;
  final void Function(String message, {bool isPermissionDenied})?
      onAutoTypeFailure;
  final VoidCallback? onUserActivity;

  @override
  Widget build(BuildContext context) {
    return fw.Window(
      controller: handle.controller,
      child: UncontrolledProviderScope(
        container: container,
        child: Listener(
          behavior: HitTestBehavior.translucent,
          onPointerDown: (_) => onUserActivity?.call(),
          onPointerSignal: (_) => onUserActivity?.call(),
          child: MaterialApp(
            title: 'FreshWarden — Quick Access',
            debugShowCheckedModeBanner: false,
            locale: locale,
            supportedLocales: AppLocalizations.supportedLocales,
            localizationsDelegates: const [
              AppLocalizations.delegate,
              ...GlobalMaterialLocalizations.delegates,
            ],
            theme: FreshWardenTheme.light(),
            darkTheme: FreshWardenTheme.dark(),
            themeMode: themeMode,
            home: CallbackShortcuts(
              bindings: <ShortcutActivator, VoidCallback>{
                const SingleActivator(LogicalKeyboardKey.escape): onDismiss,
              },
              child: Scaffold(
                body: Builder(
                  builder: (innerContext) => DecoratedBox(
                    decoration: BoxDecoration(
                      border: Border.all(
                        color:
                            Theme.of(innerContext).colorScheme.outlineVariant,
                      ),
                    ),
                    child: QuickAccessOverlay(
                      onDismiss: onDismiss,
                      onHotkeyDismiss: onHotkeyDismiss,
                      onStartDragging: handle.startDragging,
                      onBeforeAutoType: onBeforeAutoType,
                      onAutoTypeFailure: onAutoTypeFailure,
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
