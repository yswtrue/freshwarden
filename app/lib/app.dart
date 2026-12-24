import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'bridge/models.dart';
import 'features/auth/lock_screen.dart';
import 'features/auth/login_screen.dart';
import 'features/desktop/quick_access_overlay.dart';
import 'features/desktop/settings_screen.dart';
import 'features/desktop/tray_controller.dart';
import 'features/desktop/window_lifecycle.dart';
import 'features/vault/desktop_shell.dart';
import 'state/providers.dart';
import 'state/session_notifier.dart';
import 'state/settings_notifier.dart';
import 'theme/desktop_theme.dart';

/// Root FreshWarden desktop application routed by [sessionProvider], with
/// close-to-tray lifecycle, global Quick Access hotkey, and idle auto-lock.
class FreshWardenApp extends ConsumerStatefulWidget {
  const FreshWardenApp({
    super.key,
    this.windowHost,
    this.trayHost,
    this.hotkeyHost,
    this.processExitHost,
    this.enableDesktopHosts = false,
  });

  final DesktopWindowHost? windowHost;
  final TrayHost? trayHost;
  final HotkeyHost? hotkeyHost;
  final ProcessExitHost? processExitHost;
  final bool enableDesktopHosts;

  @override
  ConsumerState<FreshWardenApp> createState() => _FreshWardenAppState();
}

class _FreshWardenAppState extends ConsumerState<FreshWardenApp> {
  final _navigatorKey = GlobalKey<NavigatorState>();
  WindowLifecycleController? _lifecycle;
  TrayController? _tray;
  IdleAutoLockTimer? _idleTimer;
  bool _quickAccessOpen = false;

  bool get _hasDesktopHosts =>
      widget.enableDesktopHosts ||
      widget.windowHost != null ||
      widget.trayHost != null ||
      widget.hotkeyHost != null ||
      widget.processExitHost != null;

  @override
  void initState() {
    super.initState();
    _idleTimer = IdleAutoLockTimer(
      timeoutReader: () => ref.read(settingsProvider).autoLockTimeoutDuration,
      isUnlockedReader: () => ref.read(sessionProvider).isUnlocked,
      onLock: () {
        if (mounted) {
          unawaited(ref.read(sessionProvider.notifier).lock());
        }
      },
    );
    Future.microtask(_bootstrap);
  }

  Future<void> _bootstrap() async {
    if (!mounted) return;
    final settingsFuture = ref.read(settingsProvider.notifier).loadFromStorage();
    await ref.read(sessionProvider.notifier).initialize();
    if (!mounted) return;
    if (_hasDesktopHosts) {
      await settingsFuture;
      if (!mounted) return;
      await _initDesktopHosts();
    }
    _idleTimer?.recordActivity();
  }

  Future<void> _initDesktopHosts() async {
    final windowHost = widget.windowHost ?? WindowManagerDesktopHost();
    final trayHost = widget.trayHost ?? TrayManagerHost();
    final hotkeyHost = widget.hotkeyHost ?? HotkeyManagerHost();
    final exitHost = widget.processExitHost ?? const RealProcessExitHost();

    final lifecycle = WindowLifecycleController(
      windowHost: windowHost,
      hotkeyHost: hotkeyHost,
      processExitHost: exitHost,
      closeToTrayReader: () => ref.read(settingsProvider).closeToTray,
    );
    final tray = TrayController(
      trayHost: trayHost,
      windowHost: windowHost,
      onOpenQuickAccess: _openQuickAccessFromDesktop,
      onLockVault: () => unawaited(ref.read(sessionProvider.notifier).lock()),
      onQuitUiOnly: lifecycle.quitUiOnly,
    );

    _lifecycle = lifecycle;
    _tray = tray;

    await lifecycle.initialize(
      globalHotkey: ref.read(settingsProvider).globalHotkey,
      onQuickAccess: _openQuickAccessFromDesktop,
    );
    await tray.initialize();
  }

  void _openQuickAccessFromDesktop() {
    unawaited(() async {
      await _lifecycle?.showAndFocus();
      if (!mounted) return;
      _showQuickAccessOverlay();
    }());
  }

  void _showQuickAccessOverlay() {
    if (_quickAccessOpen) return;
    final navContext = _navigatorKey.currentContext;
    if (navContext == null) return;
    _quickAccessOpen = true;
    showQuickAccessDialog(navContext).whenComplete(() {
      _quickAccessOpen = false;
    });
  }

  void _openSettings() {
    _navigatorKey.currentState?.push(
      MaterialPageRoute<void>(
        builder: (_) => SettingsScreen(
          onHotkeyChanged: (hotkey) {
            unawaited(
              _lifecycle?.updateHotkey(
                hotkey,
                onQuickAccess: _openQuickAccessFromDesktop,
              ),
            );
          },
        ),
      ),
    );
  }

  @override
  void dispose() {
    _idleTimer?.dispose();
    final tray = _tray;
    final lifecycle = _lifecycle;
    if (tray != null) unawaited(tray.dispose());
    if (lifecycle != null) unawaited(lifecycle.dispose());
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final settings = ref.watch(settingsProvider);
    final session = ref.watch(sessionProvider);

    ref.listen<SessionState>(sessionProvider, (prev, next) {
      if (next.isUnlocked && !(prev?.isUnlocked ?? false)) {
        _idleTimer?.recordActivity();
      } else if ((prev?.isUnlocked ?? false) && !next.isUnlocked) {
        _idleTimer?.cancel();
        _navigatorKey.currentState?.popUntil((route) => route.isFirst);
      }
    });

    final themeMode = switch (settings.themeMode) {
      AppThemeMode.system => ThemeMode.system,
      AppThemeMode.light => ThemeMode.light,
      AppThemeMode.dark => ThemeMode.dark,
    };

    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => _idleTimer?.recordActivity(),
      onPointerSignal: (_) => _idleTimer?.recordActivity(),
      child: MaterialApp(
        navigatorKey: _navigatorKey,
        title: 'FreshWarden',
        debugShowCheckedModeBanner: false,
        theme: FreshWardenTheme.light(),
        darkTheme: FreshWardenTheme.dark(),
        themeMode: themeMode,
        home: switch (session.authState) {
          SessionAuthState.loggedOut => const LoginScreen(),
          SessionAuthState.locked => const LockScreen(),
          SessionAuthState.unlocked => DesktopShell(
              onOpenQuickAccess: _showQuickAccessOverlay,
              onOpenSettings: _openSettings,
            ),
        },
      ),
    );
  }
}
