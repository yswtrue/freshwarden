import 'dart:async';
import 'dart:collection';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'bridge/frb_bridge.dart';
import 'bridge/bridge.dart';
import 'bridge/models.dart';
import 'features/auth/lock_screen.dart';
import 'features/auth/login_screen.dart';
import 'features/desktop/approval_dialog_scaffold.dart';
import 'features/desktop/desktop_notification.dart';
import 'features/desktop/passkey_uv_dialog.dart';
import 'features/desktop/quick_access_overlay.dart';
import 'features/desktop/quick_access_window.dart';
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
    this.notificationHost,
    this.enableDesktopHosts = false,
    this.forceMobileMode,
  });

  final DesktopWindowHost? windowHost;
  final TrayHost? trayHost;
  final HotkeyHost? hotkeyHost;
  final ProcessExitHost? processExitHost;
  final DesktopNotificationHost? notificationHost;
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
  DialogRoute<void>? _quickAccessDialogRoute;
  DateTime? _lastInAppQuickAccessHotkeyDismissAt;
  QuickAccessWindowHandle? _quickAccessHandle;
  final ListQueue<_PendingApproval> _approvalQueue = ListQueue();
  final Set<String> _knownApprovalKeys = {};
  StreamSubscription<VaultUiEvent>? _approvalCancelSub;
  FreshWardenBridge? _subscribedBridge;
  bool _approvalDialogShowing = false;
  int _approvalEpoch = 0;
  bool _desktopUnlockDialogOpen = false;
  Route<void>? _desktopUnlockDialogRoute;
  bool _wasBackgrounded = false;
  AppLifecycleState? _lastLifecycleState;

  bool get _hasDesktopHosts =>
      widget.enableDesktopHosts ||
      widget.windowHost != null ||
      widget.trayHost != null ||
      widget.hotkeyHost != null ||
      widget.processExitHost != null ||
      widget.notificationHost != null;

  bool get _isMobilePlatformMode => widget.forceMobileMode ?? isMobilePlatform;

  bool get _shouldInitDesktopHosts =>
      _hasDesktopHosts && isDesktopPlatform && !_isMobilePlatformMode;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    HardwareKeyboard.instance.addHandler(_handleHardwareKeyEvent);
    _ensureApprovalCancelSubscription();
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

  bool _handleHardwareKeyEvent(KeyEvent event) {
    _idleTimer?.recordActivity();
    return false;
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final prevState = _lastLifecycleState;
    _lastLifecycleState = state;
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden) {
      final returningFromPaused = prevState == AppLifecycleState.paused &&
          state == AppLifecycleState.hidden;
      _wasBackgrounded = true;
      final suppressAutoLock =
          ref.read(backgroundAutoLockSuppressionProvider).isSuppressed;
      if (!returningFromPaused &&
          _isMobilePlatformMode &&
          !suppressAutoLock &&
          !ref.read(settingsProvider).autoLockOnExitOnly &&
          ref.read(mobileLockOnBackgroundProvider) &&
          ref.read(sessionProvider).isUnlocked) {
        // Suppress immediate auto-prompt while pausing; resume triggers it.
        unawaited(ref.read(sessionProvider.notifier).lock(manual: true));
      }
      return;
    }
    if (state == AppLifecycleState.resumed && _wasBackgrounded) {
      _wasBackgrounded = false;
      final session = ref.read(sessionProvider);
      if (session.isLocked) {
        ref.read(sessionProvider.notifier).requestSystemAuthAutoPrompt();
      } else if (session.isUnlocked) {
        unawaited(
          ref.read(vaultProvider.notifier).syncPendingMobileAutofillUsage(),
        );
      }
    }
  }

  Future<void> _bootstrap() async {
    if (!mounted) return;
    final settingsFuture = ref.read(settingsProvider.notifier).loadFromStorage();
    await ref.read(sessionProvider.notifier).initialize();
    if (!mounted) return;
    await settingsFuture;
    if (!mounted) return;
    _syncLocalizedBiometricPrompts();
    unawaited(ref.read(settingsProvider.notifier).syncAutoLockTimeout());
    if (_shouldInitDesktopHosts) {
      await _initDesktopHosts();
    }
    _idleTimer?.recordActivity();
  }

  void _syncLocalizedBiometricPrompts([AppLocalizations? l10n]) {
    final bridge = ref.read(bridgeProvider);
    if (bridge is FrbFreshWardenBridge) {
      final effective = l10n ?? _currentL10n();
      bridge.setLocalizedBiometricReasons(
        unlockReason: effective.biometricUnlockPromptReason,
        enrollReason: effective.biometricEnrollPromptReason,
      );
    }
  }

  Future<void> _initDesktopHosts() async {
    if (!isDesktopPlatform || _isMobilePlatformMode) return;
    final windowHost = widget.windowHost ?? WindowManagerDesktopHost();
    final trayHost = widget.trayHost ?? TrayManagerHost();
    final hotkeyHost = widget.hotkeyHost ?? HotkeyManagerHost();
    final exitHost = widget.processExitHost ?? const RealProcessExitHost();

    late final TrayController tray;
    final lifecycle = WindowLifecycleController(
      windowHost: windowHost,
      hotkeyHost: hotkeyHost,
      processExitHost: exitHost,
      closeToTrayReader: () => ref.read(settingsProvider).closeToTray,
      onShutdownAgent: () => ref.read(bridgeProvider).shutdownAgent(),
      onDisposeTray: () => tray.dispose(),
    );
    tray = TrayController(
      trayHost: trayHost,
      windowHost: windowHost,
      onOpenQuickAccess: _openQuickAccessFromDesktop,
      onLockVault: () =>
          unawaited(ref.read(sessionProvider.notifier).lock(manual: true)),
      onQuitApp: () => unawaited(lifecycle.quitApp()),
    );

    _lifecycle = lifecycle;
    _tray = tray;

    await lifecycle.initialize(
      globalHotkey: ref.read(settingsProvider).globalHotkey,
      onQuickAccess: _toggleQuickAccessFromDesktop,
    );
    await tray.initialize(l10n: _currentL10n());
  }

  DesktopNotificationHost? get _effectiveNotificationHost {
    if (widget.notificationHost != null) return widget.notificationHost;
    if (_shouldInitDesktopHosts) return const NativeDesktopNotificationHost();
    return null;
  }

  AppLocalizations _currentL10n() {
    final navContext = _navigatorKey.currentContext;
    if (navContext != null && navContext.mounted) {
      return AppLocalizations.of(navContext);
    }
    return AppLocalizations(
      ref.read(settingsProvider).language.toLocale() ?? const Locale('en'),
    );
  }

  Future<void> _notifyDesktop({
    required String title,
    required String body,
    bool urgent = false,
    String? action,
  }) async {
    final host = _effectiveNotificationHost;
    if (host == null) return;
    await host.showNotification(
      title: title,
      body: body,
      urgent: urgent,
      action: action,
    );
  }

  Future<void> _showMainWindow({bool urgent = false}) async {
    final lifecycle = _lifecycle;
    if (lifecycle != null) {
      await lifecycle.showAndFocus(urgent: urgent);
      WidgetsBinding.instance.scheduleForcedFrame();
      return;
    }
    final windowHost = widget.windowHost;
    if (windowHost != null) {
      await windowHost.showWindow(urgent: urgent);
      await windowHost.focusWindow();
      WidgetsBinding.instance.scheduleForcedFrame();
    }
  }

  void _toggleQuickAccessFromDesktop() {
    if (!mounted) return;
    if (_quickAccessHandle != null) {
      _closeStandaloneQuickAccess();
      return;
    }
    if (_quickAccessOpen || _quickAccessDialogRoute != null) {
      _closeQuickAccessOverlay();
      return;
    }
    final lastDismiss = _lastInAppQuickAccessHotkeyDismissAt;
    if (lastDismiss != null &&
        DateTime.now().difference(lastDismiss) <
            const Duration(milliseconds: 250)) {
      return;
    }
    _openQuickAccessFromDesktop();
  }

  void _dismissQuickAccessByInAppHotkey() {
    _lastInAppQuickAccessHotkeyDismissAt = DateTime.now();
    if (_quickAccessHandle != null) {
      _closeStandaloneQuickAccess();
    } else {
      _closeQuickAccessOverlay();
    }
  }

  void _openQuickAccessFromDesktop() {
    unawaited(() async {
      if (!mounted) return;
      if (!ref.read(sessionProvider).isUnlocked) {
        await _showMainWindow(urgent: true);
        return;
      }
      if (canUseStandaloneQuickAccessWindow()) {
        _openStandaloneQuickAccess();
        return;
      }
      await _showMainWindow();
      if (!mounted) return;
      _showQuickAccessOverlay();
    }());
  }

  void _openStandaloneQuickAccess() {
    if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
    final existing = _quickAccessHandle;
    if (existing != null) {
      existing.activate();
      return;
    }
    try {
      final handle = QuickAccessWindowHandle.open(
        onCloseRequested: _closeStandaloneQuickAccess,
        onDestroyed: _handleQuickAccessDestroyed,
        title: 'FreshWarden — ${_currentL10n().trayQuickAccess}',
      );
      setState(() {
        _quickAccessHandle = handle;
      });
    } catch (_) {
      unawaited(() async {
        await _showMainWindow();
        if (!mounted) return;
        _showQuickAccessOverlay();
      }());
    }
  }

  void _closeStandaloneQuickAccess() {
    final handle = _quickAccessHandle;
    if (handle == null) return;
    if (mounted) {
      setState(() {
        _quickAccessHandle = null;
      });
      WidgetsBinding.instance.addPostFrameCallback((_) {
        handle.destroy();
      });
      WidgetsBinding.instance.scheduleForcedFrame();
    } else {
      _quickAccessHandle = null;
      handle.destroy();
    }
  }

  Future<void> _prepareStandaloneQuickAccessForAutoType() async {
    _closeStandaloneQuickAccess();
    await WidgetsBinding.instance.endOfFrame;
    await Future<void>.delayed(const Duration(milliseconds: 220));
  }

  void _handleQuickAccessAutoTypeFailure(
    String message, {
    bool isPermissionDenied = false,
  }) {
    if (Platform.isMacOS && isPermissionDenied) {
      unawaited(
        _notifyDesktop(
          title: 'FreshWarden',
          body: _currentL10n().macOsAccessibilityNotificationBody,
          urgent: true,
          action: desktopNotificationActionOpenAccessibility,
        ),
      );
      return;
    }
    unawaited(_notifyDesktop(title: 'FreshWarden', body: message));
  }

  void _handleQuickAccessDestroyed() {
    if (mounted && _quickAccessHandle != null) {
      setState(() {
        _quickAccessHandle = null;
      });
    } else {
      _quickAccessHandle = null;
    }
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
        await _showMainWindow(urgent: true);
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
    final l10n = _currentL10n();
    unawaited(
      _notifyDesktop(
        title: l10n.sshApprovalTitle,
        body: l10n.sshNotificationBody(event.keyName, event.host),
        urgent: true,
      ),
    );
    _enqueueApproval(_PendingSshApproval(event), epoch: epoch);
  }

  void _handlePasskeyUvCancelled(String requestId) {
    final key = 'uv:$requestId';
    _approvalQueue.removeWhere((item) => item.dedupKey == key);
    _knownApprovalKeys.remove(key);
  }

  void _ensureApprovalCancelSubscription() {
    final bridge = ref.read(bridgeProvider);
    if (identical(_subscribedBridge, bridge)) return;
    final prev = _approvalCancelSub;
    if (prev != null) unawaited(prev.cancel());
    _subscribedBridge = bridge;
    _approvalCancelSub = bridge.events.listen((event) {
      if (event is PasskeyUvCancelledEvent && mounted) {
        _handlePasskeyUvCancelled(event.requestId);
      }
    });
  }

  void _handlePasskeyUvRequested(
    PasskeyUvRequestedEvent event, {
    required int epoch,
  }) {
    if (!mounted) return;
    ref.read(sessionProvider.notifier).consumePendingPasskeyUv();
    final l10n = _currentL10n();
    unawaited(
      _notifyDesktop(
        title: l10n.passkeyNotificationTitle,
        body: event.rpId,
        urgent: true,
      ),
    );
    _enqueueApproval(_PendingPasskeyUvApproval(event), epoch: epoch);
  }

  Future<void> _handleDesktopUnlockRequested(String reason) async {
    if (!mounted) return;
    final l10n = _currentL10n();
    unawaited(
      _notifyDesktop(
        title: l10n.unlockNotificationTitle,
        body: reason,
        urgent: true,
      ),
    );
    final initialAuthState = ref.read(sessionProvider).authState;
    if (initialAuthState == SessionAuthState.loggedOut) {
      ref.read(sessionProvider.notifier).consumePendingDesktopUnlockReason();
      if (_desktopUnlockDialogOpen) {
        await _showMainWindow(urgent: true);
        return;
      }
      _desktopUnlockDialogOpen = true;
      Route<void>? pushedRoute;
      try {
        await _showMainWindow(urgent: true);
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
          builder: (dialogContext) {
            final dialogL10n = AppLocalizations.of(dialogContext);
            return AlertDialog(
              title: Text(dialogL10n.unlockRequestedTitle),
              content: Text(dialogL10n.unlockRequestedDialogBody(reason)),
              actions: [
                FilledButton(
                  onPressed: () => safeDismissRoute(dialogContext),
                  child: Text(dialogL10n.ok),
                ),
              ],
            );
          },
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

    await _showMainWindow(urgent: true);
    if (!mounted) return;
    final current = ref.read(sessionProvider);
    if (current.isUnlocked) {
      ref.read(sessionProvider.notifier).consumePendingDesktopUnlockReason();
    } else if (current.isLocked) {
      ref.read(sessionProvider.notifier).requestSystemAuthAutoPrompt(
            force: true,
          );
    }
  }

  void _showQuickAccessOverlay() {
    if (_quickAccessOpen || _quickAccessDialogRoute != null) return;
    final navState = _navigatorKey.currentState;
    final navContext = _navigatorKey.currentContext;
    if (navState == null || navContext == null || !navContext.mounted) return;
    _quickAccessOpen = true;
    final route = buildQuickAccessDialogRoute(
      navContext,
      onHotkeyDismiss: _dismissQuickAccessByInAppHotkey,
      onBeforeAutoType: () async {
        _closeQuickAccessOverlay();
        await (_lifecycle?.windowHost ?? widget.windowHost)?.hideWindow();
        await Future<void>.delayed(const Duration(milliseconds: 220));
      },
      onAutoTypeFailure: _handleQuickAccessAutoTypeFailure,
    );
    _quickAccessDialogRoute = route;
    navState.push(route).whenComplete(() {
      if (identical(_quickAccessDialogRoute, route)) {
        _quickAccessDialogRoute = null;
        _quickAccessOpen = false;
      }
    });
  }

  void _closeQuickAccessOverlay() {
    final route = _quickAccessDialogRoute;
    _quickAccessDialogRoute = null;
    _quickAccessOpen = false;
    if (route == null || !route.isActive) return;
    final navState = _navigatorKey.currentState;
    if (navState == null) return;
    if (route.isCurrent) {
      navState.pop();
    } else {
      navState.removeRoute(route);
    }
  }

  void _onHotkeyChanged(String hotkey) {
    unawaited(
      _lifecycle?.updateHotkey(
        hotkey,
        onQuickAccess: _toggleQuickAccessFromDesktop,
      ),
    );
  }

  void _openSettings() {
    _navigatorKey.currentState?.push(
      MaterialPageRoute<void>(
        builder: (_) => SettingsScreen(
          onHotkeyChanged: _onHotkeyChanged,
        ),
      ),
    );
  }

  @override
  void dispose() {
    _approvalCancelSub?.cancel();
    _approvalCancelSub = null;
    _subscribedBridge = null;
    HardwareKeyboard.instance.removeHandler(_handleHardwareKeyEvent);
    WidgetsBinding.instance.removeObserver(this);
    _idleTimer?.dispose();
    _quickAccessHandle?.destroy();
    _quickAccessHandle = null;
    final tray = _tray;
    final lifecycle = _lifecycle;
    if (tray != null) unawaited(tray.dispose());
    if (lifecycle != null) unawaited(lifecycle.dispose());
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final appThemeMode = ref.watch(settingsProvider.select((s) => s.themeMode));
    final language = ref.watch(settingsProvider.select((s) => s.language));
    final authState = ref.watch(sessionProvider.select((s) => s.authState));

    ref.listen<AppSettings>(settingsProvider, (prev, next) {
      if (prev?.autoLockOnExitOnly != next.autoLockOnExitOnly ||
          prev?.autoLockTimeoutSeconds != next.autoLockTimeoutSeconds) {
        if (next.autoLockOnExitOnly) {
          _idleTimer?.cancel();
        } else if (ref.read(sessionProvider).isUnlocked) {
          _idleTimer?.recordActivity();
        }
      }
      if (prev?.language != next.language) {
        final targetLocale = next.language.toLocale() ??
            WidgetsBinding.instance.platformDispatcher.locale;
        final resolvedLocale = targetLocale.languageCode == 'zh'
            ? const Locale('zh')
            : const Locale('en');
        final resolvedL10n = AppLocalizations(resolvedLocale);
        _syncLocalizedBiometricPrompts(resolvedL10n);
        unawaited(_tray?.updateLocalization(resolvedL10n));
      }
    });

    ref.listen<BackgroundAutoLockSuppressionState>(
      backgroundAutoLockSuppressionProvider,
      (prev, next) {
        if (next.timeoutSeq != (prev?.timeoutSeq ?? 0) &&
            !next.isSuppressed &&
            _wasBackgrounded &&
            _isMobilePlatformMode &&
            !ref.read(settingsProvider).autoLockOnExitOnly &&
            ref.read(mobileLockOnBackgroundProvider) &&
            ref.read(sessionProvider).isUnlocked) {
          unawaited(ref.read(sessionProvider.notifier).lock(manual: true));
        }
      },
    );

    ref.listen<SessionState>(sessionProvider, (prev, next) {
      if (next.isUnlocked && !(prev?.isUnlocked ?? false)) {
        final unlockRoute = _desktopUnlockDialogRoute;
        if (unlockRoute != null && unlockRoute.isActive) {
          _navigatorKey.currentState?.removeRoute(unlockRoute);
        }
        _desktopUnlockDialogRoute = null;
        _desktopUnlockDialogOpen = false;
        unawaited(ref.read(settingsProvider.notifier).syncAutoLockTimeout());
        _idleTimer?.recordActivity();
        unawaited(_effectiveNotificationHost?.dismissNotifications());
      } else if ((prev?.isUnlocked ?? false) && !next.isUnlocked) {
        _idleTimer?.cancel();
        _approvalEpoch++;
        _approvalQueue.clear();
        _knownApprovalKeys.clear();
        _approvalDialogShowing = false;
        _closeStandaloneQuickAccess();
        _closeQuickAccessOverlay();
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
          next.desktopUnlockRequestSeq !=
              (prev?.desktopUnlockRequestSeq ?? 0)) {
        unawaited(
          Future.microtask(() => _handleDesktopUnlockRequested(unlockReason)),
        );
      }
      final editDraft = next.pendingDesktopEditDraftJson;
      if (editDraft != null && editDraft != prev?.pendingDesktopEditDraftJson) {
        unawaited(
          Future.microtask(() async {
            final l10n = _currentL10n();
            unawaited(
              _notifyDesktop(
                title: l10n.saveCredentialNotificationTitle,
                body: l10n.saveCredentialNotificationBody,
              ),
            );
            await _showMainWindow(urgent: true);
          }),
        );
      }
    });

    final themeMode = switch (appThemeMode) {
      AppThemeMode.system => ThemeMode.system,
      AppThemeMode.light => ThemeMode.light,
      AppThemeMode.dark => ThemeMode.dark,
    };
    final locale = language.toLocale();

    return ViewAnchor(
      view: _quickAccessHandle != null
          ? QuickAccessStandaloneWindow(
              handle: _quickAccessHandle!,
              container: ProviderScope.containerOf(context, listen: false),
              themeMode: themeMode,
              locale: locale,
              onDismiss: _closeStandaloneQuickAccess,
              onHotkeyDismiss: _dismissQuickAccessByInAppHotkey,
              onBeforeAutoType: _prepareStandaloneQuickAccessForAutoType,
              onAutoTypeFailure: _handleQuickAccessAutoTypeFailure,
              onUserActivity: () => _idleTimer?.recordActivity(),
            )
          : null,
      child: Listener(
        behavior: HitTestBehavior.translucent,
        onPointerDown: (_) => _idleTimer?.recordActivity(),
        onPointerSignal: (_) => _idleTimer?.recordActivity(),
        child: MaterialApp(
          navigatorKey: _navigatorKey,
          title: 'FreshWarden',
          debugShowCheckedModeBanner: false,
          locale: locale,
          supportedLocales: AppLocalizations.supportedLocales,
          localizationsDelegates: const [
            AppLocalizations.delegate,
            ...GlobalMaterialLocalizations.delegates,
          ],
          theme: FreshWardenTheme.light(isMobile: _isMobilePlatformMode),
          darkTheme: FreshWardenTheme.dark(isMobile: _isMobilePlatformMode),
          themeMode: themeMode,
          home: switch (authState) {
            SessionAuthState.loggedOut => const LoginScreen(),
            SessionAuthState.locked => const LockScreen(),
            SessionAuthState.unlocked => LayoutBuilder(
                builder: (context, constraints) {
                  if (isMobilePlatform ||
                      constraints.maxWidth < kMobileBreakpointWidth) {
                    return MobileShell(
                      forceMobileMode: widget.forceMobileMode,
                      onHotkeyChanged:
                          _shouldInitDesktopHosts ? _onHotkeyChanged : null,
                    );
                  }
                  return DesktopShell(
                    onOpenQuickAccess: () {
                      if (canUseStandaloneQuickAccessWindow()) {
                        _openStandaloneQuickAccess();
                      } else {
                        _showQuickAccessOverlay();
                      }
                    },
                    onOpenSettings: _openSettings,
                  );
                },
              ),
          },
        ),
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
