import 'dart:async';
import 'dart:collection';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'bridge/models.dart';
import 'features/auth/lock_screen.dart';
import 'features/auth/login_screen.dart';
import 'features/desktop/passkey_uv_dialog.dart';
import 'features/desktop/quick_access_overlay.dart';
import 'features/desktop/settings_screen.dart';
import 'features/desktop/ssh_approval_dialog.dart';
import 'features/desktop/tray_controller.dart';
import 'features/desktop/window_lifecycle.dart';
import 'features/mobile/mobile_platform_channel.dart';
import 'features/mobile/mobile_shell.dart';
import 'features/vault/desktop_shell.dart';
import 'l10n/app_localizations.dart';
import 'state/providers.dart';
import 'state/session_notifier.dart';
import 'state/settings_notifier.dart';
import 'theme/desktop_theme.dart';

/// Root FreshWarden application routed by [sessionProvider], switching
/// adaptively between [DesktopShell] (wide desktop) and [MobileShell] (narrow
/// or Android/iOS), with desktop tray/hotkey lifecycle guards and mobile
/// background auto-lock.
class FreshWardenApp extends ConsumerStatefulWidget {
  const FreshWardenApp({
    super.key,
    this.windowHost,
    this.trayHost,
    this.hotkeyHost,
    this.processExitHost,
    this.enableDesktopHosts = false,
    this.forceMobileMode,
  });

  final DesktopWindowHost? windowHost;
  final TrayHost? trayHost;
  final HotkeyHost? hotkeyHost;
  final ProcessExitHost? processExitHost;
  final bool enableDesktopHosts;

  /// Optional platform-mode override for tests (defaults to [isMobilePlatform]).
  ///
  /// Visual shell switching (`MobileShell` vs `DesktopShell`) still adapts by
  /// viewport width independently of this flag.
  final bool? forceMobileMode;

  @override
  ConsumerState<FreshWardenApp> createState() => _FreshWardenAppState();
}

class _FreshWardenAppState extends ConsumerState<FreshWardenApp>
    with WidgetsBindingObserver {
  final _navigatorKey = GlobalKey<NavigatorState>();
  WindowLifecycleController? _lifecycle;
  TrayController? _tray;
  IdleAutoLockTimer? _idleTimer;
  bool _quickAccessOpen = false;
  final ListQueue<_PendingApproval> _approvalQueue = ListQueue();
  final Set<String> _knownApprovalKeys = {};
  bool _approvalDialogShowing = false;
  int _approvalEpoch = 0;
  bool _desktopUnlockDialogOpen = false;
  Route<void>? _desktopUnlockDialogRoute;

  bool get _hasDesktopHosts =>
      widget.enableDesktopHosts ||
      widget.windowHost != null ||
      widget.trayHost != null ||
      widget.hotkeyHost != null ||
      widget.processExitHost != null;

  bool get _isMobilePlatformMode => widget.forceMobileMode ?? isMobilePlatform;

  bool get _shouldInitDesktopHosts =>
      _hasDesktopHosts && isDesktopPlatform && !_isMobilePlatformMode;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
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

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (!_isMobilePlatformMode) return;
    if (!ref.read(mobileLockOnBackgroundProvider)) return;
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden) {
      if (ref.read(sessionProvider).isUnlocked) {
        unawaited(ref.read(sessionProvider.notifier).lock());
      }
    }
  }

  Future<void> _bootstrap() async {
    if (!mounted) return;
    final settingsFuture = ref.read(settingsProvider.notifier).loadFromStorage();
    await ref.read(sessionProvider.notifier).initialize();
    if (!mounted) return;
    if (_shouldInitDesktopHosts) {
      await settingsFuture;
      if (!mounted) return;
      await _initDesktopHosts();
    }
    _idleTimer?.recordActivity();
  }

  Future<void> _initDesktopHosts() async {
    if (!isDesktopPlatform || _isMobilePlatformMode) return;
    final windowHost = widget.windowHost ?? WindowManagerDesktopHost();
    final trayHost = widget.trayHost ?? TrayManagerHost();
    final hotkeyHost = widget.hotkeyHost ?? HotkeyManagerHost();
    final exitHost = widget.processExitHost ?? const RealProcessExitHost();

    final lifecycle = WindowLifecycleController(
      windowHost: windowHost,
      hotkeyHost: hotkeyHost,
      processExitHost: exitHost,
      closeToTrayReader: () => ref.read(settingsProvider).closeToTray,
      onShutdownAgent: () => ref.read(bridgeProvider).shutdownAgent(),
    );
    final tray = TrayController(
      trayHost: trayHost,
      windowHost: windowHost,
      onOpenQuickAccess: _openQuickAccessFromDesktop,
      onLockVault: () => unawaited(ref.read(sessionProvider.notifier).lock()),
      onQuitApp: () => unawaited(lifecycle.quitApp()),
    );

    _lifecycle = lifecycle;
    _tray = tray;

    await lifecycle.initialize(
      globalHotkey: ref.read(settingsProvider).globalHotkey,
      onQuickAccess: _openQuickAccessFromDesktop,
    );
    await tray.initialize();
  }

  Future<void> _showMainWindow() async {
    final lifecycle = _lifecycle;
    if (lifecycle != null) {
      await lifecycle.showAndFocus();
      return;
    }
    final windowHost = widget.windowHost;
    if (windowHost != null) {
      await windowHost.showWindow();
      await windowHost.focusWindow();
    }
  }

  void _openQuickAccessFromDesktop() {
    unawaited(() async {
      await _showMainWindow();
      if (!mounted) return;
      _showQuickAccessOverlay();
    }());
  }

  void _enqueueApproval(_PendingApproval item, {required int epoch}) {
    if (!mounted ||
        epoch != _approvalEpoch ||
        !ref.read(sessionProvider).isUnlocked) {
      return;
    }
    if (!_knownApprovalKeys.add(item.dedupKey)) return;
    _approvalQueue.addLast(item);
    if (!_approvalDialogShowing) {
      unawaited(_drainApprovalQueue());
    }
  }

  Future<void> _drainApprovalQueue() async {
    if (_approvalDialogShowing) return;
    _approvalDialogShowing = true;
    final epoch = _approvalEpoch;
    try {
      while (mounted &&
          epoch == _approvalEpoch &&
          _approvalQueue.isNotEmpty &&
          ref.read(sessionProvider).isUnlocked) {
        final next = _approvalQueue.removeFirst();
        await _showMainWindow();
        if (!mounted ||
            epoch != _approvalEpoch ||
            !ref.read(sessionProvider).isUnlocked) {
          if (epoch == _approvalEpoch) {
            _knownApprovalKeys.remove(next.dedupKey);
          }
          break;
        }
        final navContext = _navigatorKey.currentContext;
        if (navContext == null || !navContext.mounted) {
          if (epoch == _approvalEpoch) {
            _knownApprovalKeys.remove(next.dedupKey);
          }
          break;
        }
        try {
          switch (next) {
            case _PendingSshApproval(:final event):
              await showSshApprovalDialog(navContext, event: event);
            case _PendingPasskeyUvApproval(:final event):
              await showPasskeyUvDialog(navContext, event: event);
          }
        } finally {
          if (epoch == _approvalEpoch) {
            _knownApprovalKeys.remove(next.dedupKey);
          }
        }
      }
    } finally {
      if (epoch == _approvalEpoch) {
        _approvalDialogShowing = false;
      }
    }
  }

  void _handleSshApprovalRequested(
    SshApprovalRequestedEvent event, {
    required int epoch,
  }) {
    if (!mounted) return;
    ref.read(sessionProvider.notifier).consumePendingSshApproval();
    _enqueueApproval(_PendingSshApproval(event), epoch: epoch);
  }

  void _handlePasskeyUvRequested(
    PasskeyUvRequestedEvent event, {
    required int epoch,
  }) {
    if (!mounted) return;
    ref.read(sessionProvider.notifier).consumePendingPasskeyUv();
    _enqueueApproval(_PendingPasskeyUvApproval(event), epoch: epoch);
  }

  Future<void> _handleDesktopUnlockRequested(String reason) async {
    if (!mounted) return;
    final initialAuthState = ref.read(sessionProvider).authState;
    if (initialAuthState == SessionAuthState.loggedOut) {
      ref.read(sessionProvider.notifier).consumePendingDesktopUnlockReason();
      if (_desktopUnlockDialogOpen) return;
      _desktopUnlockDialogOpen = true;
      Route<void>? pushedRoute;
      try {
        await _showMainWindow();
        if (!mounted ||
            ref.read(sessionProvider).authState != SessionAuthState.loggedOut) {
          return;
        }
        final navState = _navigatorKey.currentState;
        final navContext = _navigatorKey.currentContext;
        if (navState == null || navContext == null || !navContext.mounted) {
          return;
        }
        final route = DialogRoute<void>(
          context: navContext,
          builder: (dialogContext) => AlertDialog(
            title: const Text('Unlock Requested'),
            content: Text(
              'Sign in to FreshWarden to continue.\n\nReason: $reason',
            ),
            actions: [
              FilledButton(
                onPressed: () {
                  final selfRoute = ModalRoute.of(dialogContext);
                  if (selfRoute == null || !selfRoute.isActive) return;
                  final nav = Navigator.of(dialogContext);
                  if (selfRoute.isCurrent) {
                    nav.pop();
                  } else {
                    nav.removeRoute(selfRoute);
                  }
                },
                child: const Text('OK'),
              ),
            ],
          ),
        );
        pushedRoute = route;
        _desktopUnlockDialogRoute = route;
        await navState.push(route);
      } finally {
        if (pushedRoute == null) {
          if (_desktopUnlockDialogRoute == null) {
            _desktopUnlockDialogOpen = false;
          }
        } else if (identical(_desktopUnlockDialogRoute, pushedRoute)) {
          _desktopUnlockDialogRoute = null;
          _desktopUnlockDialogOpen = false;
        }
      }
      return;
    }

    await _showMainWindow();
    if (!mounted) return;
    if (ref.read(sessionProvider).isUnlocked) {
      ref.read(sessionProvider.notifier).consumePendingDesktopUnlockReason();
    }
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
    WidgetsBinding.instance.removeObserver(this);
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
        final unlockRoute = _desktopUnlockDialogRoute;
        if (unlockRoute != null && unlockRoute.isActive) {
          _navigatorKey.currentState?.removeRoute(unlockRoute);
        }
        _desktopUnlockDialogRoute = null;
        _desktopUnlockDialogOpen = false;
        _idleTimer?.recordActivity();
      } else if ((prev?.isUnlocked ?? false) && !next.isUnlocked) {
        _idleTimer?.cancel();
        _approvalEpoch++;
        _approvalQueue.clear();
        _knownApprovalKeys.clear();
        _approvalDialogShowing = false;
        _navigatorKey.currentState?.popUntil((route) => route.isFirst);
      }

      final sshEvent = next.pendingSshApproval;
      if (sshEvent != null && sshEvent != prev?.pendingSshApproval) {
        final epoch = _approvalEpoch;
        unawaited(
          Future.microtask(
            () => _handleSshApprovalRequested(sshEvent, epoch: epoch),
          ),
        );
      }
      final uvEvent = next.pendingPasskeyUv;
      if (uvEvent != null && uvEvent != prev?.pendingPasskeyUv) {
        final epoch = _approvalEpoch;
        unawaited(
          Future.microtask(
            () => _handlePasskeyUvRequested(uvEvent, epoch: epoch),
          ),
        );
      }
      final unlockReason = next.pendingDesktopUnlockReason;
      if (unlockReason != null &&
          unlockReason != prev?.pendingDesktopUnlockReason) {
        unawaited(
          Future.microtask(() => _handleDesktopUnlockRequested(unlockReason)),
        );
      }
      final editDraft = next.pendingDesktopEditDraftJson;
      if (editDraft != null && editDraft != prev?.pendingDesktopEditDraftJson) {
        unawaited(Future.microtask(_showMainWindow));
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
        locale: settings.language.toLocale(),
        supportedLocales: AppLocalizations.supportedLocales,
        localizationsDelegates: const [
          AppLocalizations.delegate,
          ...GlobalMaterialLocalizations.delegates,
        ],
        theme: FreshWardenTheme.light(),
        darkTheme: FreshWardenTheme.dark(),
        themeMode: themeMode,
        home: switch (session.authState) {
          SessionAuthState.loggedOut => const LoginScreen(),
          SessionAuthState.locked => const LockScreen(),
          SessionAuthState.unlocked => LayoutBuilder(
              builder: (context, constraints) {
                if (isMobilePlatform ||
                    constraints.maxWidth < kMobileBreakpointWidth) {
                  return const MobileShell();
                }
                return DesktopShell(
                  onOpenQuickAccess: _showQuickAccessOverlay,
                  onOpenSettings: _openSettings,
                );
              },
            ),
        },
      ),
    );
  }
}

sealed class _PendingApproval {
  const _PendingApproval();

  String get dedupKey;
}

final class _PendingSshApproval extends _PendingApproval {
  const _PendingSshApproval(this.event);

  final SshApprovalRequestedEvent event;

  @override
  String get dedupKey => 'ssh:${event.requestId}';
}

final class _PendingPasskeyUvApproval extends _PendingApproval {
  const _PendingPasskeyUvApproval(this.event);

  final PasskeyUvRequestedEvent event;

  @override
  String get dedupKey => 'uv:${event.requestId}';
}
