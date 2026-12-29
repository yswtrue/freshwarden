import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/quick_access_overlay.dart';
import 'package:freshwarden_app/features/desktop/settings_screen.dart';
import 'package:freshwarden_app/features/desktop/tray_controller.dart';
import 'package:freshwarden_app/features/desktop/window_lifecycle.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:material_ui/material_ui.dart';

class _FakeDesktopWindowHost implements DesktopWindowHost {
  int initCalls = 0;
  int setPreventCloseCalls = 0;
  bool preventClose = false;
  int showCalls = 0;
  int hideCalls = 0;
  int focusCalls = 0;
  bool visible = true;
  final List<VoidCallback> _closeListeners = [];

  @override
  Future<void> ensureInitialized() async {
    initCalls++;
  }

  @override
  Future<void> setPreventClose(bool value) async {
    setPreventCloseCalls++;
    preventClose = value;
  }

  @override
  Future<void> showWindow({bool urgent = false}) async {
    showCalls++;
    visible = true;
  }

  @override
  Future<void> hideWindow() async {
    hideCalls++;
    visible = false;
  }

  @override
  Future<void> focusWindow() async {
    focusCalls++;
  }

  @override
  Future<bool> isVisible() async => visible;

  @override
  void addCloseListener(VoidCallback onCloseRequested) {
    _closeListeners.add(onCloseRequested);
  }

  @override
  void removeCloseListener(VoidCallback onCloseRequested) {
    _closeListeners.remove(onCloseRequested);
  }

  void simulateCloseButtonClick() {
    for (final listener in List<VoidCallback>.of(_closeListeners)) {
      listener();
    }
  }

  @override
  Future<void> dispose() async {
    _closeListeners.clear();
  }
}

class _FakeTrayHost implements TrayHost {
  String? iconPath;
  String? toolTip;
  List<TrayMenuEntry> entries = const [];
  VoidCallback? onTrayIconClick;
  ValueChanged<String>? onMenuItemClick;
  bool disposed = false;

  @override
  Future<void> setIcon(String path) async {
    iconPath = path;
  }

  @override
  Future<void> setToolTip(String tip) async {
    toolTip = tip;
  }

  @override
  Future<void> setContextMenu(List<TrayMenuEntry> menuEntries) async {
    entries = List.unmodifiable(menuEntries);
  }

  @override
  void setCallbacks({
    VoidCallback? onTrayIconClick,
    ValueChanged<String>? onMenuItemClick,
  }) {
    this.onTrayIconClick = onTrayIconClick;
    this.onMenuItemClick = onMenuItemClick;
  }

  void clickMenuByLabel(String label) {
    final entry = entries.firstWhere((e) => e.label == label);
    onMenuItemClick?.call(entry.id);
  }

  @override
  Future<void> dispose() async {
    disposed = true;
  }
}

class _FakeHotkeyHost implements HotkeyHost {
  int initCalls = 0;
  int unregisterAllCalls = 0;
  final Map<String, VoidCallback> registered = {};

  @override
  Future<void> ensureInitialized() async {
    initCalls++;
  }

  @override
  Future<void> registerHotkey(String accelerator, VoidCallback onPressed) async {
    registered
      ..clear()
      ..[accelerator] = onPressed;
  }

  @override
  Future<void> unregisterAll() async {
    unregisterAllCalls++;
    registered.clear();
  }

  @override
  Future<void> dispose() async {
    registered.clear();
  }
}

class _FakeProcessExitHost implements ProcessExitHost {
  int exitCalls = 0;
  int? lastExitCode;

  @override
  void exitUiProcess([int code = 0]) {
    exitCalls++;
    lastExitCode = code;
  }
}

class _SpyBridge extends FakeFreshWardenBridge {
  _SpyBridge._(FakeFreshWardenBridge inner)
      : _inner = inner,
        super();

  factory _SpyBridge.seededUnlocked() {
    return _SpyBridge._(
      FakeFreshWardenBridge.seeded(initialAuthState: SessionAuthState.unlocked),
    );
  }

  final FakeFreshWardenBridge _inner;
  int lockCalls = 0;
  int logoutCalls = 0;
  int stopAgentCalls = 0;
  int autoTypeCalls = 0;
  Object? nextAutoTypeError;
  Object? nextCopyError;
  VoidCallback? onAutoType;

  @override
  Stream<VaultUiEvent> get events => _inner.events;

  @override
  Future<SessionStatus> getStatus() => _inner.getStatus();

  @override
  Future<void> lock() async {
    lockCalls++;
    await _inner.lock();
  }

  @override
  Future<void> shutdownAgent() async {
    stopAgentCalls++;
    await _inner.shutdownAgent();
  }

  @override
  Future<void> logout() async {
    logoutCalls++;
    await _inner.logout();
  }

  @override
  Future<List<VaultItemSummary>> listItems() => _inner.listItems();

  @override
  Future<int> recordItemUse(String id, {int? usedAtMs}) =>
      _inner.recordItemUse(id, usedAtMs: usedAtMs);

  @override
  Future<VaultItem> getItem(String id) => _inner.getItem(id);

  @override
  Future<List<FolderDto>> listFolders() => _inner.listFolders();

  @override
  Future<List<CollectionDto>> listCollections() => _inner.listCollections();

  @override
  Future<List<OrganizationDto>> listOrganizations() => _inner.listOrganizations();

  @override
  Future<TotpCodeDto> computeTotp(String secretOrUri) =>
      _inner.computeTotp(secretOrUri);

  @override
  Future<void> copySensitive(
    String text, {
    Duration autoClearAfter = const Duration(seconds: 30),
  }) async {
    if (nextCopyError != null) {
      throw nextCopyError!;
    }
    await _inner.copySensitive(text, autoClearAfter: autoClearAfter);
  }

  @override
  Future<void> autoType({
    required String username,
    required String password,
    bool submit = false,
  }) async {
    autoTypeCalls++;
    onAutoType?.call();
    if (nextAutoTypeError != null) {
      throw nextAutoTypeError!;
    }
    await _inner.autoType(
      username: username,
      password: password,
      submit: submit,
    );
  }

  @override
  Future<BiometricCapabilityDto> getBiometricCapability() =>
      _inner.getBiometricCapability();

  @override
  Future<BiometricCapabilityDto> setBiometricEnabled(bool enabled) =>
      _inner.setBiometricEnabled(enabled);

  @override
  List<String> get copiedSensitiveHistory => _inner.copiedSensitiveHistory;

  @override
  Duration? get lastClipboardAutoClearAfter => _inner.lastClipboardAutoClearAfter;

  @override
  void dispose() {
    _inner.dispose();
  }
}

void main() {
  group('Desktop Lifecycle, Tray, Quick Access & Settings', () {
    test('test_close_hides_to_tray_and_quit_stops_agent', () async {
      final windowHost = _FakeDesktopWindowHost();
      final trayHost = _FakeTrayHost();
      final hotkeyHost = _FakeHotkeyHost();
      final exitHost = _FakeProcessExitHost();
      final bridge = _SpyBridge.seededUnlocked();
      addTearDown(bridge.dispose);

      var quickAccessOpened = 0;
      var closeToTray = true;
      final events = <String>[];

      final lifecycle = WindowLifecycleController(
        windowHost: windowHost,
        hotkeyHost: hotkeyHost,
        processExitHost: exitHost,
        closeToTrayReader: () => closeToTray,
        onShutdownAgent: () async {
          events.add('shutdownAgent');
          await bridge.shutdownAgent();
        },
      );
      final tray = TrayController(
        trayHost: trayHost,
        windowHost: windowHost,
        onOpenQuickAccess: () => quickAccessOpened++,
        onLockVault: () => bridge.lock(),
        onQuitApp: () => unawaited(lifecycle.quitApp()),
      );

      await lifecycle.initialize(globalHotkey: 'Ctrl+Shift+Space', onQuickAccess: () {
        quickAccessOpened++;
      });
      await tray.initialize();

      expect(windowHost.initCalls, 1);
      expect(windowHost.preventClose, isTrue);
      expect(hotkeyHost.registered.keys, contains('Ctrl+Shift+Space'));

      final labels =
          trayHost.entries.where((e) => !e.isSeparator).map((e) => e.label).toList();
      expect(labels, [
        'Open FreshWarden',
        'Quick Access',
        'Lock Vault',
        'Quit FreshWarden',
      ]);

      // Clicking window [X] hides to tray without exiting or stopping fw-agent.
      windowHost.simulateCloseButtonClick();
      await Future<void>.delayed(Duration.zero);

      expect(windowHost.hideCalls, 1);
      expect(windowHost.visible, isFalse);
      expect(exitHost.exitCalls, 0);
      expect(bridge.stopAgentCalls, 0);
      expect(bridge.lockCalls, 0);
      expect(trayHost.disposed, isFalse);

      // Tray menu actions work while window is hidden.
      trayHost.clickMenuByLabel('Quick Access');
      expect(quickAccessOpened, 1);

      trayHost.clickMenuByLabel('Open FreshWarden');
      await Future<void>.delayed(Duration.zero);
      expect(windowHost.showCalls, 1);
      expect(windowHost.focusCalls, 1);
      expect(windowHost.visible, isTrue);

      trayHost.clickMenuByLabel('Lock Vault');
      await Future<void>.delayed(Duration.zero);
      expect(bridge.lockCalls, 1);

      // Tray "Quit FreshWarden" shuts down fw-agent BEFORE exiting Flutter UI, without logging out.
      trayHost.clickMenuByLabel('Quit FreshWarden');
      await Future<void>.delayed(const Duration(milliseconds: 10));
      expect(events, ['shutdownAgent']);
      expect(bridge.stopAgentCalls, 1);
      expect(exitHost.exitCalls, 1);
      expect(exitHost.lastExitCode, 0);
      expect(bridge.logoutCalls, 0);

      await tray.dispose();
      await lifecycle.dispose();

      // Clicking window [X] when closeToTray is disabled also shuts down fw-agent and exits.
      final windowHost2 = _FakeDesktopWindowHost();
      final hotkeyHost2 = _FakeHotkeyHost();
      final exitHost2 = _FakeProcessExitHost();
      final bridge2 = _SpyBridge.seededUnlocked();
      addTearDown(bridge2.dispose);
      closeToTray = false;
      final lifecycle2 = WindowLifecycleController(
        windowHost: windowHost2,
        hotkeyHost: hotkeyHost2,
        processExitHost: exitHost2,
        closeToTrayReader: () => closeToTray,
        onShutdownAgent: () => bridge2.shutdownAgent(),
      );
      await lifecycle2.initialize(
        globalHotkey: 'Ctrl+Shift+Space',
        onQuickAccess: () {},
      );
      windowHost2.simulateCloseButtonClick();
      await Future<void>.delayed(const Duration(milliseconds: 10));
      expect(bridge2.stopAgentCalls, 1);
      expect(exitHost2.exitCalls, 1);
      expect(exitHost2.lastExitCode, 0);
      expect(bridge2.logoutCalls, 0);
      await lifecycle2.dispose();
    });

    testWidgets('test_quick_access_search_and_esc_hide', (tester) async {
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      addTearDown(bridge.dispose);

      var dismissCount = 0;

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
          ],
          child: MaterialApp(
            home: Scaffold(
              body: QuickAccessOverlay(
                onDismiss: () => dismissCount++,
              ),
            ),
          ),
        ),
      );
      final container = ProviderScope.containerOf(
        tester.element(find.byType(QuickAccessOverlay)),
      );
      await container.read(sessionProvider.notifier).initialize();
      await tester.pumpAndSettle();

      // Fuzzy search narrows down to GitHub login item.
      await tester.enterText(
        find.byKey(const Key('quick_access_search_field')),
        'gthb',
      );
      await tester.pumpAndSettle();

      expect(find.textContaining('GitHub'), findsOneWidget);

      // No Enter -> Auto-Type FilterChip toggle; Shift+Enter triggers Auto-Type directly.
      expect(find.byType(FilterChip), findsNothing);

      // Copy TOTP button fetches and copies code via guarded clipboard and shows toast.
      final totpFinder = find.byKey(const Key('quick_access_copy_totp_button'));
      expect(totpFinder, findsOneWidget);
      await tester.tap(totpFinder);
      await tester.pumpAndSettle();
      expect(bridge.copiedSensitiveHistory, isNotEmpty);
      final copiedTotp = bridge.copiedSensitiveHistory.last;
      expect(copiedTotp.length, 6);
      expect(find.byKey(const Key('quick_access_status_message')), findsOneWidget);

      // Pressing Enter copies the selected login password and updates toast.
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
      expect(bridge.copiedSensitiveHistory.length, 2);
      expect(bridge.copiedSensitiveHistory.last, isNot(equals(copiedTotp)));
      expect(find.byKey(const Key('quick_access_status_message')), findsOneWidget);

      // Pressing Escape hides the overlay.
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();
      expect(dismissCount, 1);
    });

    testWidgets('test_quick_access_shift_enter_triggers_autotype',
        (tester) async {
      final bridge = _SpyBridge.seededUnlocked();
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
          ],
          child: MaterialApp(
            home: Scaffold(
              body: QuickAccessOverlay(
                onDismiss: () {},
              ),
            ),
          ),
        ),
      );
      final container = ProviderScope.containerOf(
        tester.element(find.byType(QuickAccessOverlay)),
      );
      await container.read(sessionProvider.notifier).initialize();
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('quick_access_search_field')),
        'GitHub',
      );
      await tester.pumpAndSettle();

      // Holding Shift + Enter invokes Auto-Type without copying.
      await tester.sendKeyDownEvent(LogicalKeyboardKey.shiftLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.shiftLeft);
      await tester.pumpAndSettle();

      expect(bridge.autoTypeCalls, 1);
      expect(bridge.copiedSensitiveHistory, isEmpty);
      expect(find.byKey(const Key('quick_access_status_message')), findsOneWidget);
    });

    testWidgets('test_quick_access_copy_error_shows_toast', (tester) async {
      final bridge = _SpyBridge.seededUnlocked();
      addTearDown(bridge.dispose);
      bridge.nextCopyError = const FreshWardenException(
        code: FreshWardenErrorCode.platformUnavailable,
        message: 'clipboard unavailable',
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
          ],
          child: MaterialApp(
            home: Scaffold(
              body: QuickAccessOverlay(
                onDismiss: () {},
              ),
            ),
          ),
        ),
      );
      final container = ProviderScope.containerOf(
        tester.element(find.byType(QuickAccessOverlay)),
      );
      await container.read(sessionProvider.notifier).initialize();
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('quick_access_search_field')),
        'GitHub',
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('quick_access_copy_password_button')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('quick_access_status_message')), findsOneWidget);
      expect(find.text('clipboard unavailable'), findsOneWidget);
    });

    testWidgets('test_quick_access_autotype_hides_before_typing',
        (tester) async {
      final events = <String>[];
      final bridge = _SpyBridge.seededUnlocked();
      addTearDown(bridge.dispose);
      bridge.onAutoType = () => events.add('autoType');

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            autoTypeStatusProvider.overrideWithValue(
              const AutoTypeStatusInfo(available: true, session: 'wayland'),
            ),
          ],
          child: MaterialApp(
            home: Scaffold(
              body: QuickAccessOverlay(
                onDismiss: () {},
                onBeforeAutoType: () async {
                  events.add('beforeAutoType');
                },
              ),
            ),
          ),
        ),
      );
      final container = ProviderScope.containerOf(
        tester.element(find.byType(QuickAccessOverlay)),
      );
      await container.read(sessionProvider.notifier).initialize();
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('quick_access_search_field')),
        'GitHub',
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('quick_access_autotype_button')));
      await tester.pumpAndSettle();

      expect(events, ['beforeAutoType', 'autoType']);

      // When Wayland Auto-Type is unavailable, keep panel open and show fallback banner.
      final blockedEvents = <String>[];
      final blockedBridge = _SpyBridge.seededUnlocked();
      addTearDown(blockedBridge.dispose);
      blockedBridge.onAutoType = () => blockedEvents.add('autoType');

      await tester.pumpWidget(
        ProviderScope(
          key: UniqueKey(),
          overrides: [
            bridgeProvider.overrideWithValue(blockedBridge),
            autoTypeStatusProvider.overrideWithValue(
              const AutoTypeStatusInfo(
                available: false,
                session: 'wayland',
                notice: 'Wayland blocks synthetic input.',
              ),
            ),
          ],
          child: MaterialApp(
            home: Scaffold(
              body: QuickAccessOverlay(
                onDismiss: () {},
                onBeforeAutoType: () async {
                  blockedEvents.add('beforeAutoType');
                },
              ),
            ),
          ),
        ),
      );
      final blockedContainer = ProviderScope.containerOf(
        tester.element(find.byType(QuickAccessOverlay)),
      );
      await blockedContainer.read(sessionProvider.notifier).initialize();
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('quick_access_search_field')),
        'GitHub',
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('quick_access_autotype_button')));
      await tester.pumpAndSettle();

      expect(blockedEvents, isEmpty);
      expect(
        find.byKey(const Key('wayland_autotype_degradation_banner')),
        findsOneWidget,
      );
    });

    testWidgets(
        'test_clipboard_autoclear_skips_changed_content_and_wayland_autotype_degrades',
        (tester) async {
      final bridge = _SpyBridge.seededUnlocked();
      addTearDown(bridge.dispose);
      bridge.nextAutoTypeError = const AutoTypeError(
        code: AutoTypeErrorCode.waylandRestricted,
        message: 'Wayland compositor blocks cross-window synthetic input.',
      );

      // Unchanged-content clearing itself is tested in Rust core/crates/fw-frb/tests/platform_adapters_tests.rs.
      // Verify Quick Access forwards configured clipboard TTL and degrades on Wayland Auto-Type restriction.
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
          ],
          child: MaterialApp(
            home: Scaffold(
              body: QuickAccessOverlay(
                onDismiss: () {},
              ),
            ),
          ),
        ),
      );
      final container = ProviderScope.containerOf(
        tester.element(find.byType(QuickAccessOverlay)),
      );
      container.read(settingsProvider.notifier).setClipboardClearSeconds(20);
      await container.read(sessionProvider.notifier).initialize();
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('quick_access_search_field')),
        'GitHub',
      );
      await tester.pumpAndSettle();

      // Normal copy forwards the user's configured 20s TTL.
      await tester.tap(find.byKey(const Key('quick_access_copy_password_button')));
      await tester.pumpAndSettle();
      expect(bridge.copiedSensitiveHistory.length, 1);
      expect(bridge.lastClipboardAutoClearAfter, const Duration(seconds: 20));

      await tester.tap(find.byKey(const Key('quick_access_autotype_button')));
      await tester.pumpAndSettle();

      expect(
        find.byKey(const Key('wayland_autotype_degradation_banner')),
        findsOneWidget,
      );
      expect(find.textContaining('Wayland'), findsWidgets);

      final fallbackButton =
          find.byKey(const Key('quick_access_copy_fallback_button'));
      expect(fallbackButton, findsOneWidget);

      final priorCopies = bridge.copiedSensitiveHistory.length;
      await tester.tap(fallbackButton);
      await tester.pumpAndSettle();

      expect(bridge.copiedSensitiveHistory.length, priorCopies + 1);
      expect(bridge.lastClipboardAutoClearAfter, const Duration(seconds: 20));
    });

    testWidgets('test_settings_screen_persists_timeout_and_biometric_opt_in',
        (tester) async {
      final storage = InMemorySettingsStorage();
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: false,
          assurance: BiometricAssurance.softwareGated,
          notice:
              'Linux fingerprint/Polkit biometric unlock is software-gated and requires explicit opt-in.',
        ),
      );
      addTearDown(bridge.dispose);

      String? updatedHotkey;

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(storage),
            autoTypeStatusProvider.overrideWithValue(
              const AutoTypeStatusInfo(
                available: false,
                session: 'wayland',
                notice:
                    'Wayland restricts synthetic cross-window input; use copy fallback.',
              ),
            ),
          ],
          child: MaterialApp(
            home: SettingsScreen(
              onHotkeyChanged: (hk) => updatedHotkey = hk,
            ),
          ),
        ),
      );
      final container = ProviderScope.containerOf(
        tester.element(find.byType(SettingsScreen)),
      );
      await container.read(sessionProvider.notifier).initialize();
      await tester.pumpAndSettle();

      // Default restart-requires-master-password explanation is present.
      expect(find.textContaining('master password'), findsWidgets);

      // Linux software-gated biometric warning is visible.
      expect(
        find.byKey(const Key('settings_biometric_software_warning')),
        findsOneWidget,
      );

      // Wayland Auto-Type status card is visible.
      expect(
        find.byKey(const Key('settings_autotype_status_card')),
        findsOneWidget,
      );
      expect(find.textContaining('wayland'), findsWidgets);

      // Persist auto-lock timeout & clipboard clear timeout.
      await tester.ensureVisible(
        find.byKey(const Key('settings_auto_lock_field')),
      );
      await tester.enterText(
        find.byKey(const Key('settings_auto_lock_field')),
        '600',
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_clipboard_clear_field')),
      );
      await tester.enterText(
        find.byKey(const Key('settings_clipboard_clear_field')),
        '45',
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_save_timeouts_button')),
      );
      await tester.tap(find.byKey(const Key('settings_save_timeouts_button')));
      await tester.pumpAndSettle();

      // Update global hotkey.
      await tester.ensureVisible(
        find.byKey(const Key('settings_hotkey_field')),
      );
      await tester.enterText(
        find.byKey(const Key('settings_hotkey_field')),
        'Alt+Shift+Space',
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_hotkey_apply_button')),
      );
      await tester.tap(find.byKey(const Key('settings_hotkey_apply_button')));
      await tester.pumpAndSettle();
      expect(updatedHotkey, 'Alt+Shift+Space');

      // Auto-prompt sub-toggle is disabled until system auth is opted in.
      final autoPromptBefore = tester.widget<SwitchListTile>(
        find.byKey(const Key('settings_biometric_auto_prompt_toggle')),
      );
      expect(autoPromptBefore.onChanged, isNull);

      // Opt in to system authentication.
      await tester.ensureVisible(find.byKey(const Key('settings_biometric_toggle')));
      await tester.tap(find.byKey(const Key('settings_biometric_toggle')));
      await tester.pumpAndSettle();

      final bioAfter = await bridge.getBiometricCapability();
      expect(bioAfter.enabledByUser, isTrue);

      // Now enable auto-prompt on lock.
      await tester.ensureVisible(
        find.byKey(const Key('settings_biometric_auto_prompt_toggle')),
      );
      await tester.tap(
        find.byKey(const Key('settings_biometric_auto_prompt_toggle')),
      );
      await tester.pumpAndSettle();

      // Re-reading from a fresh container with the same storage restores persisted settings.
      final freshContainer = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(bridge),
          settingsStorageProvider.overrideWithValue(storage),
        ],
      );
      addTearDown(freshContainer.dispose);
      await freshContainer.read(settingsProvider.notifier).loadFromStorage();

      final persisted = freshContainer.read(settingsProvider);
      expect(persisted.autoLockTimeoutSeconds, 600);
      expect(persisted.clipboardClearSeconds, 45);
      expect(persisted.globalHotkey, 'Alt+Shift+Space');
      expect(persisted.autoPromptSystemAuthOnLock, isTrue);
    });

    test('parseHotkeyAccelerator maps F1-F12 to Flutter LogicalKeyboardKey constants', () {
      final f1 = parseHotkeyAccelerator('Ctrl+F1');
      final f12 = parseHotkeyAccelerator('Alt+F12');
      expect(f1, isNotNull);
      expect(f1!.logicalKey, LogicalKeyboardKey.f1);
      expect(f12, isNotNull);
      expect(f12!.logicalKey, LogicalKeyboardKey.f12);
      expect(parseHotkeyAccelerator('Ctrl+Foo'), isNull);
    });

    testWidgets('invalid hotkey is rejected and not persisted', (tester) async {
      final storage = InMemorySettingsStorage();
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      addTearDown(bridge.dispose);
      final windowHost = _FakeDesktopWindowHost();
      final hotkeyHost = _FakeHotkeyHost();
      final exitHost = _FakeProcessExitHost();
      final lifecycle = WindowLifecycleController(
        windowHost: windowHost,
        hotkeyHost: hotkeyHost,
        processExitHost: exitHost,
        closeToTrayReader: () => true,
      );
      addTearDown(lifecycle.dispose);
      await lifecycle.initialize(
        globalHotkey: 'Ctrl+Shift+Space',
        onQuickAccess: () {},
      );

      await expectLater(
        lifecycle.updateHotkey('Ctrl+Foo'),
        throwsA(isA<FormatException>()),
      );
      expect(lifecycle.currentHotkey, 'Ctrl+Shift+Space');

      String? callbackHotkey;
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(storage),
          ],
          child: MaterialApp(
            home: SettingsScreen(
              onHotkeyChanged: (hk) => callbackHotkey = hk,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.ensureVisible(
        find.byKey(const Key('settings_hotkey_field')),
      );
      await tester.enterText(
        find.byKey(const Key('settings_hotkey_field')),
        'Ctrl+Foo',
      );
      await tester.ensureVisible(
        find.byKey(const Key('settings_hotkey_apply_button')),
      );
      await tester.tap(find.byKey(const Key('settings_hotkey_apply_button')));
      await tester.pumpAndSettle();

      expect(callbackHotkey, isNull);
      expect(find.textContaining('Invalid hotkey'), findsOneWidget);
      expect(await storage.read(), isNull);
    });

    test('refreshStatus and sync preserve email and serverUrl when bridge omits them', () async {
      final bridge = _MinimalStatusBridge();
      addTearDown(bridge.dispose);
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(bridge),
        ],
      );
      addTearDown(container.dispose);

      await container.read(sessionProvider.notifier).loginPassword(
            serverUrl: 'https://vault.example.com',
            email: 'alice@example.com',
            password: 'correct-horse-battery-staple',
          );
      expect(container.read(sessionProvider).email, 'alice@example.com');
      expect(
        container.read(sessionProvider).serverUrl,
        'https://vault.example.com',
      );

      await container.read(sessionProvider.notifier).refreshStatus();
      expect(container.read(sessionProvider).email, 'alice@example.com');
      expect(
        container.read(sessionProvider).serverUrl,
        'https://vault.example.com',
      );

      await container.read(sessionProvider.notifier).sync();
      expect(container.read(sessionProvider).email, 'alice@example.com');
      expect(
        container.read(sessionProvider).serverUrl,
        'https://vault.example.com',
      );

      await container.read(sessionProvider.notifier).logout();
      expect(container.read(sessionProvider).email, isNull);
      expect(container.read(sessionProvider).serverUrl, isNull);
    });

    testWidgets('locking while SettingsScreen is open pops back to LockScreen', (tester) async {
      tester.view.physicalSize = const Size(1280, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(() {
        tester.view.resetPhysicalSize();
        tester.view.resetDevicePixelRatio();
      });

      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('appbar_settings_button')));
      await tester.pumpAndSettle();
      expect(find.byType(SettingsScreen), findsOneWidget);

      bridge.emitEvent(const VaultUiEvent.locked());
      await tester.pumpAndSettle();

      expect(find.byType(SettingsScreen), findsNothing);
      expect(find.text('FreshWarden — Locked'), findsOneWidget);
    });

    test('loadFromStorage falls back to default hotkey when persisted value is invalid', () async {
      final storage = InMemorySettingsStorage();
      await storage.write({
        'globalHotkey': 'Ctrl+Foo',
        'autoLockTimeoutSeconds': 600,
      });
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      addTearDown(bridge.dispose);
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(bridge),
          settingsStorageProvider.overrideWithValue(storage),
        ],
      );
      addTearDown(container.dispose);

      await container.read(settingsProvider.notifier).loadFromStorage();
      expect(container.read(settingsProvider).globalHotkey, 'Ctrl+Shift+Space');
      expect(container.read(settingsProvider).autoLockTimeoutSeconds, 600);
    });

    testWidgets(
      'autoLockOnExitOnly toggle disables timeout field, persists, syncs 0, and prevents idle lock',
      (tester) async {
        final storage = InMemorySettingsStorage();
        final bridge = FakeFreshWardenBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        addTearDown(bridge.dispose);

        final container = ProviderContainer(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(storage),
          ],
        );
        addTearDown(container.dispose);

        container.read(settingsProvider.notifier).setAutoLockTimeoutSeconds(30);

        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: const FreshWardenApp(),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byTooltip('Settings'));
        await tester.pumpAndSettle();

        final fieldBefore = tester.widget<TextField>(
          find.byKey(const Key('settings_auto_lock_field')),
        );
        expect(fieldBefore.enabled, isTrue);

        // Enable "Never auto-lock (lock only on app exit)".
        await tester.ensureVisible(
          find.byKey(const Key('settings_auto_lock_on_exit_only_toggle')),
        );
        await tester.tap(
          find.byKey(const Key('settings_auto_lock_on_exit_only_toggle')),
        );
        await tester.pumpAndSettle();

        final fieldDisabled = tester.widget<TextField>(
          find.byKey(const Key('settings_auto_lock_field')),
        );
        expect(fieldDisabled.enabled, isFalse);
        expect(bridge.lastAutoLockTimeoutSeconds, 0);

        // Advancing far past the previous 30s timeout must keep the vault unlocked.
        await tester.pump(const Duration(seconds: 60));
        expect(
          container.read(sessionProvider).authState,
          SessionAuthState.unlocked,
        );

        // Reloading storage preserves autoLockOnExitOnly and original timeout seconds.
        final reloaded = ProviderContainer(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(storage),
          ],
        );
        addTearDown(reloaded.dispose);
        await reloaded.read(settingsProvider.notifier).loadFromStorage();
        expect(reloaded.read(settingsProvider).autoLockOnExitOnly, isTrue);
        expect(reloaded.read(settingsProvider).autoLockTimeoutSeconds, 30);

        // Disabling the toggle re-enables the field and syncs preserved 30s timeout.
        await tester.tap(
          find.byKey(const Key('settings_auto_lock_on_exit_only_toggle')),
        );
        await tester.pumpAndSettle();
        final fieldReenabled = tester.widget<TextField>(
          find.byKey(const Key('settings_auto_lock_field')),
        );
        expect(fieldReenabled.enabled, isTrue);
        expect(bridge.lastAutoLockTimeoutSeconds, 30);
      },
    );

    testWidgets('disconnected event while loggedOut does not pop open dialog', (tester) async {
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.loggedOut,
      );
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      final navContext = tester.element(find.text('FreshWarden — Sign In'));
      unawaited(
        showDialog<void>(
          context: navContext,
          builder: (_) => const AlertDialog(title: Text('Two-Factor Prompt')),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Two-Factor Prompt'), findsOneWidget);

      bridge.emitEvent(const VaultUiEvent.disconnected());
      await tester.pumpAndSettle();

      expect(find.text('Two-Factor Prompt'), findsOneWidget);
    });

    testWidgets(
      'matchesHotkeyKeyEvent matches exact key and modifiers on KeyDownEvent only',
      (tester) async {
        expect(
          matchesHotkeyKeyEvent(
            const KeyDownEvent(
              physicalKey: PhysicalKeyboardKey.space,
              logicalKey: LogicalKeyboardKey.space,
              timeStamp: Duration.zero,
            ),
            'Ctrl+Shift+Space',
          ),
          isFalse,
        );

        await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await tester.sendKeyDownEvent(LogicalKeyboardKey.shiftLeft);
        try {
          expect(
            matchesHotkeyKeyEvent(
              const KeyDownEvent(
                physicalKey: PhysicalKeyboardKey.space,
                logicalKey: LogicalKeyboardKey.space,
                timeStamp: Duration.zero,
              ),
              'Ctrl+Shift+Space',
            ),
            isTrue,
          );
          expect(
            matchesHotkeyKeyEvent(
              const KeyRepeatEvent(
                physicalKey: PhysicalKeyboardKey.space,
                logicalKey: LogicalKeyboardKey.space,
                timeStamp: Duration.zero,
              ),
              'Ctrl+Shift+Space',
            ),
            isFalse,
          );
          expect(
            matchesHotkeyKeyEvent(
              const KeyUpEvent(
                physicalKey: PhysicalKeyboardKey.space,
                logicalKey: LogicalKeyboardKey.space,
                timeStamp: Duration.zero,
              ),
              'Ctrl+Shift+Space',
            ),
            isFalse,
          );
          expect(
            matchesHotkeyKeyEvent(
              const KeyDownEvent(
                physicalKey: PhysicalKeyboardKey.space,
                logicalKey: LogicalKeyboardKey.space,
                timeStamp: Duration.zero,
              ),
              'Ctrl+Space',
            ),
            isFalse,
          );
        } finally {
          await tester.sendKeyUpEvent(LogicalKeyboardKey.shiftLeft);
          await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
        }
      },
    );

    testWidgets(
      'triggering global hotkey or in-app hotkey closes open Quick Access overlay',
      (tester) async {
        final bridge = FakeFreshWardenBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        addTearDown(bridge.dispose);
        final windowHost = _FakeDesktopWindowHost();
        final trayHost = _FakeTrayHost();
        final hotkeyHost = _FakeHotkeyHost();
        final exitHost = _FakeProcessExitHost();

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              bridgeProvider.overrideWithValue(bridge),
              settingsStorageProvider.overrideWithValue(
                InMemorySettingsStorage(),
              ),
            ],
            child: FreshWardenApp(
              enableDesktopHosts: true,
              windowHost: windowHost,
              trayHost: trayHost,
              hotkeyHost: hotkeyHost,
              processExitHost: exitHost,
            ),
          ),
        );
        await tester.pumpAndSettle();

        final triggerHotkey = hotkeyHost.registered['Ctrl+Shift+Space'];
        expect(triggerHotkey, isNotNull);

        // 1. Trigger opens Quick Access.
        triggerHotkey!();
        await tester.pumpAndSettle();
        expect(find.byType(QuickAccessOverlay), findsOneWidget);

        // 2. Trigger again closes Quick Access.
        triggerHotkey();
        await tester.pumpAndSettle();
        expect(find.byType(QuickAccessOverlay), findsNothing);

        // 3. Trigger a third time opens it again.
        triggerHotkey();
        await tester.pumpAndSettle();
        expect(find.byType(QuickAccessOverlay), findsOneWidget);

        // 4. In-app hotkey press while focused closes Quick Access, and an
        // immediate system hotkey echo within 250ms does not re-open it.
        await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await tester.sendKeyDownEvent(LogicalKeyboardKey.shiftLeft);
        try {
          await tester.sendKeyDownEvent(LogicalKeyboardKey.space);
          await tester.pumpAndSettle();
        } finally {
          await tester.sendKeyUpEvent(LogicalKeyboardKey.space);
          await tester.sendKeyUpEvent(LogicalKeyboardKey.shiftLeft);
          await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
        }
        expect(find.byType(QuickAccessOverlay), findsNothing);

        triggerHotkey();
        await tester.pumpAndSettle();
        expect(find.byType(QuickAccessOverlay), findsNothing);
      },
    );
  });
}

class _MinimalStatusBridge extends FakeFreshWardenBridge {
  _MinimalStatusBridge() : super();

  @override
  Future<SessionStatus> getStatus() async => const SessionStatus(
        authState: SessionAuthState.unlocked,
        accountId: 'acct-1',
        email: null,
        serverUrl: null,
      );

  @override
  Future<SessionStatus> sync() async => SessionStatus(
        authState: SessionAuthState.unlocked,
        accountId: 'acct-1',
        email: null,
        serverUrl: null,
        lastSyncUtc: DateTime.now().toUtc(),
      );
}
