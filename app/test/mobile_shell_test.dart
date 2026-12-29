import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/frb_bridge.dart';
import 'package:freshwarden_app/bridge/generated/dto.dart' as ffi_dto;
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/settings_screen.dart';
import 'package:freshwarden_app/features/desktop/tray_controller.dart';
import 'package:freshwarden_app/features/desktop/window_lifecycle.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/features/mobile/mobile_platform_channel.dart';
import 'package:freshwarden_app/features/mobile/mobile_qr_scanner_sheet.dart';
import 'package:freshwarden_app/features/mobile/mobile_shell.dart';
import 'package:freshwarden_app/features/vault/desktop_shell.dart';
import 'package:freshwarden_app/features/vault/item_detail_pane.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:material_ui/material_ui.dart';

class _SpyWindowHost implements DesktopWindowHost {
  int initCalls = 0;
  int setPreventCloseCalls = 0;
  int showCalls = 0;
  int hideCalls = 0;
  int focusCalls = 0;

  @override
  Future<void> ensureInitialized() async => initCalls++;

  @override
  Future<void> setPreventClose(bool preventClose) async =>
      setPreventCloseCalls++;

  @override
  Future<void> showWindow({bool urgent = false}) async => showCalls++;

  @override
  Future<void> hideWindow() async => hideCalls++;

  @override
  Future<void> focusWindow() async => focusCalls++;

  @override
  Future<bool> isVisible() async => true;

  @override
  void addCloseListener(VoidCallback onCloseRequested) {}

  @override
  void removeCloseListener(VoidCallback onCloseRequested) {}

  @override
  Future<void> dispose() async {}
}

class _SpyTrayHost implements TrayHost {
  int setIconCalls = 0;
  int setToolTipCalls = 0;
  int setContextMenuCalls = 0;

  @override
  Future<void> setIcon(String iconPath) async => setIconCalls++;

  @override
  Future<void> setToolTip(String toolTip) async => setToolTipCalls++;

  @override
  Future<void> setContextMenu(List<TrayMenuEntry> entries) async =>
      setContextMenuCalls++;

  @override
  void setCallbacks({
    VoidCallback? onTrayIconClick,
    ValueChanged<String>? onMenuItemClick,
  }) {}

  @override
  Future<void> dispose() async {}
}

class _SpyHotkeyHost implements HotkeyHost {
  int initCalls = 0;
  int registerCalls = 0;
  int unregisterCalls = 0;

  @override
  Future<void> ensureInitialized() async => initCalls++;

  @override
  Future<void> registerHotkey(String accelerator, VoidCallback onPressed) async =>
      registerCalls++;

  @override
  Future<void> unregisterAll() async => unregisterCalls++;

  @override
  Future<void> dispose() async {}
}

class _SpyProcessExitHost implements ProcessExitHost {
  int exitCalls = 0;

  @override
  void exitUiProcess([int code = 0]) => exitCalls++;
}

class _FakeMobilePlatformHost implements MobilePlatformHost {
  String? nextScanResult;
  int scanCalls = 0;
  int capabilityCalls = 0;
  final List<String> authReasons = [];
  final List<(String, int)> clipboardCopies = [];
  BiometricCapabilityDto nextCapability = const BiometricCapabilityDto(
    available: true,
    enabledByUser: false,
    assurance: BiometricAssurance.hardwareBound,
  );
  bool nextAuthResult = true;
  bool nextEnrollResult = true;
  String? noBackupDir = '/data/user/10/com.freshwarden/no_backup';
  final List<String?> drainedAccountIds = [];
  final List<({String accountId, String reason})> enrollCalls = [];
  final List<String> clearCalls = [];

  @override
  Future<BiometricCapabilityDto> biometricCapability() async {
    capabilityCalls++;
    return nextCapability;
  }

  @override
  Future<bool> authenticateBiometrics({required String reason}) async {
    authReasons.add(reason);
    return nextAuthResult;
  }

  @override
  Future<void> copySensitiveClipboard({
    required String text,
    required int ttlSeconds,
  }) async {
    clipboardCopies.add((text, ttlSeconds));
  }

  @override
  Future<String?> scanQrCode() async {
    scanCalls++;
    return nextScanResult;
  }

  List<Map<String, Object?>> pendingAutofillUsage = [];

  @override
  Future<List<Map<String, Object?>>> drainPendingAutofillUsage({
    String? accountId,
  }) async {
    drainedAccountIds.add(accountId);
    final drained = List<Map<String, Object?>>.from(pendingAutofillUsage);
    pendingAutofillUsage.clear();
    return drained;
  }

  @override
  Future<String?> getNoBackupDir() async => noBackupDir;

  @override
  Future<bool> enrollBiometricUserKey({
    required String accountId,
    required String reason,
  }) async {
    enrollCalls.add((accountId: accountId, reason: reason));
    return nextEnrollResult;
  }

  @override
  Future<void> clearBiometricUserKey({required String accountId}) async {
    clearCalls.add(accountId);
  }
}

void _setViewport(WidgetTester tester, Size size) {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1.0;
  addTearDown(() {
    tester.view.resetPhysicalSize();
    tester.view.resetDevicePixelRatio();
  });
}

void main() {
  testWidgets(
    'test_mobile_shell_switches_at_narrow_width_locks_on_background_and_skips_desktop_plugins',
    (tester) async {
      _setViewport(tester, const Size(390, 844));

      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      addTearDown(bridge.dispose);

      final windowHost = _SpyWindowHost();
      final trayHost = _SpyTrayHost();
      final hotkeyHost = _SpyHotkeyHost();
      final exitHost = _SpyProcessExitHost();

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: FreshWardenApp(
            windowHost: windowHost,
            trayHost: trayHost,
            hotkeyHost: hotkeyHost,
            processExitHost: exitHost,
            enableDesktopHosts: true,
            forceMobileMode: true,
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Adaptive mobile shell rendered without overflow.
      expect(find.byType(MobileShell), findsOneWidget);
      expect(find.byType(DesktopShell), findsNothing);
      expect(find.byKey(const Key('mobile_navigation_bar')), findsOneWidget);
      expect(find.text('Vault'), findsOneWidget);
      expect(find.text('Generator'), findsOneWidget);
      expect(find.text('Settings'), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Zero desktop plugin/host calls in mobile mode.
      expect(windowHost.initCalls, 0);
      expect(windowHost.setPreventCloseCalls, 0);
      expect(trayHost.setIconCalls, 0);
      expect(trayHost.setContextMenuCalls, 0);
      expect(hotkeyHost.initCalls, 0);
      expect(hotkeyHost.registerCalls, 0);

      // Tapping an item pushes ItemDetailPane cleanly at 390x844.
      await tester.tap(find.byKey(const Key('mobile_vault_item_item-github')));
      await tester.pumpAndSettle();
      expect(find.byType(ItemDetailPane), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Pop back to list and switch to Generator tab without overflow.
      await tester.pageBack();
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('mobile_nav_generator')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('mobile_generator_output')), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Returning to Vault and backgrounding (paused) locks the vault immediately.
      final container = ProviderScope.containerOf(
        tester.element(find.byType(FreshWardenApp)),
      );
      await tester.tap(find.byKey(const Key('mobile_nav_vault')));
      await tester.pumpAndSettle();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pump();
      expect(container.read(sessionProvider).authState, SessionAuthState.locked);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(find.text('FreshWarden — Locked'), findsOneWidget);
      expect(find.byType(MobileShell), findsNothing);

      // Unlock again, verify background lock can be disabled, and that paused locks directly.
      await container.read(sessionProvider.notifier).unlockWithPassword(
            accountId: 'acct-1',
            password: 'correct-horse-battery-staple',
          );
      await tester.pumpAndSettle();
      expect(find.byType(MobileShell), findsOneWidget);

      container.read(mobileLockOnBackgroundProvider.notifier).setEnabled(false);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      await tester.pump();
      expect(container.read(sessionProvider).authState, SessionAuthState.unlocked);

      container.read(mobileLockOnBackgroundProvider.notifier).setEnabled(true);
      container.read(settingsProvider.notifier).setAutoLockOnExitOnly(true);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pump();
      expect(container.read(sessionProvider).authState, SessionAuthState.unlocked);
      container.read(settingsProvider.notifier).setAutoLockOnExitOnly(false);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pump();
      expect(container.read(sessionProvider).authState, SessionAuthState.locked);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(find.text('FreshWarden — Locked'), findsOneWidget);
      expect(find.byType(MobileShell), findsNothing);

      // Unlock and resize to desktop widths (800x600 and 1200x800).
      await container.read(sessionProvider.notifier).unlockWithPassword(
            accountId: 'acct-1',
            password: 'correct-horse-battery-staple',
          );
      tester.view.physicalSize = const Size(800, 600);
      await tester.pumpAndSettle();
      expect(find.byType(DesktopShell), findsOneWidget);
      expect(find.byType(MobileShell), findsNothing);
      expect(tester.takeException(), isNull);

      tester.view.physicalSize = const Size(1200, 800);
      await tester.pumpAndSettle();
      expect(find.byType(DesktopShell), findsOneWidget);
      expect(find.byType(MobileShell), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'test_narrow_desktop_window_keeps_hosts_and_skips_background_lock',
    (tester) async {
      _setViewport(tester, const Size(390, 844));

      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      addTearDown(bridge.dispose);

      final windowHost = _SpyWindowHost();
      final trayHost = _SpyTrayHost();
      final hotkeyHost = _SpyHotkeyHost();
      final exitHost = _SpyProcessExitHost();

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: FreshWardenApp(
            windowHost: windowHost,
            trayHost: trayHost,
            hotkeyHost: hotkeyHost,
            processExitHost: exitHost,
            enableDesktopHosts: true,
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Visual layout adapts to MobileShell at narrow width...
      expect(find.byType(MobileShell), findsOneWidget);
      expect(find.byType(DesktopShell), findsNothing);
      // ...while desktop platform hosts remain initialized.
      expect(windowHost.initCalls, 1);
      expect(trayHost.setIconCalls, 1);
      expect(hotkeyHost.initCalls, 1);

      // Minimizing / hiding a narrow desktop window must NOT lock the vault.
      final container = ProviderScope.containerOf(
        tester.element(find.byType(FreshWardenApp)),
      );
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pump();
      expect(container.read(sessionProvider).authState, SessionAuthState.unlocked);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(find.byType(MobileShell), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'test_mobile_qr_sheet_parses_otpauth_and_rejects_invalid_payload',
    (tester) async {
      _setViewport(tester, const Size(390, 844));

      // Unit checks for parseOtpAuthUri.
      final parsed = parseOtpAuthUri(
        'otpauth://totp/Acme:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme&algorithm=SHA256&digits=8&period=60',
      );
      expect(parsed.issuer, 'Acme');
      expect(parsed.accountName, 'alice@example.com');
      expect(parsed.algorithm, OtpAlgorithm.sha256);
      expect(parsed.digits, 8);
      expect(parsed.period, 60);
      expect(parsed.isHotp, isFalse);

      expect(
        () => parseOtpAuthUri('https://example.com/not-otp'),
        throwsFormatException,
      );
      expect(
        () => parseOtpAuthUri('otpauth://totp/Acme:alice@example.com?secret=!!!'),
        throwsFormatException,
      );
      expect(
        () => parseOtpAuthUri(
          'otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&period=0',
        ),
        throwsFormatException,
      );
      expect(
        () => parseOtpAuthUri(
          'otpauth://totp/Acme%ZZ:alice?secret=JBSWY3DPEHPK3PXP',
        ),
        throwsFormatException,
      );
      expect(
        () => parseOtpAuthUri(
          'otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&issuer=Ac%ZZ',
        ),
        throwsFormatException,
      );

      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      addTearDown(bridge.dispose);
      final mobileHost = _FakeMobilePlatformHost();

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
            mobilePlatformHostProvider.overrideWithValue(mobileHost),
          ],
          child: MaterialApp(
            home: Scaffold(
              body: ItemEditorPane(
                isMobile: true,
                onCancel: () {},
                onSaved: (_) {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Open mobile QR scanner sheet from editor.
      await tester.ensureVisible(find.byKey(const Key('editor_scan_qr_button')));
      await tester.tap(find.byKey(const Key('editor_scan_qr_button')));
      await tester.pumpAndSettle();
      expect(find.byType(MobileQrScannerSheet), findsOneWidget);

      // Invalid scanned payload surfaces inline error and keeps sheet open.
      mobileHost.nextScanResult = 'not-an-otpauth-uri';
      await tester.tap(find.byKey(const Key('mobile_qr_scan_button')));
      await tester.pumpAndSettle();
      expect(mobileHost.scanCalls, 1);
      expect(find.byType(MobileQrScannerSheet), findsOneWidget);
      expect(find.byKey(const Key('mobile_qr_error_text')), findsOneWidget);

      // Invalid manual paste fallback (including malformed percent-encoding) surfaces inline error.
      await tester.enterText(
        find.byKey(const Key('mobile_qr_manual_input')),
        'ftp://wrong',
      );
      await tester.tap(find.byKey(const Key('mobile_qr_apply_button')));
      await tester.pumpAndSettle();
      expect(find.byType(MobileQrScannerSheet), findsOneWidget);
      expect(find.byKey(const Key('mobile_qr_error_text')), findsOneWidget);

      await tester.enterText(
        find.byKey(const Key('mobile_qr_manual_input')),
        'otpauth://totp/Acme%ZZ:alice?secret=JBSWY3DPEHPK3PXP',
      );
      await tester.tap(find.byKey(const Key('mobile_qr_apply_button')));
      await tester.pumpAndSettle();
      expect(find.byType(MobileQrScannerSheet), findsOneWidget);
      expect(find.byKey(const Key('mobile_qr_error_text')), findsOneWidget);

      // Valid scanned otpauth:// URI populates editor TOTP field and closes sheet.
      const validUri =
          'otpauth://totp/Acme:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme&digits=6&period=30';
      mobileHost.nextScanResult = validUri;
      await tester.tap(find.byKey(const Key('mobile_qr_scan_button')));
      await tester.pumpAndSettle();
      expect(mobileHost.scanCalls, 2);
      expect(find.byType(MobileQrScannerSheet), findsNothing);

      final totpField = tester.widget<TextField>(
        find.byKey(const Key('editor_login_totp_field')),
      );
      expect(totpField.controller?.text, validUri);
    },
  );

  testWidgets(
    'test_mobile_settings_hides_desktop_hotkey_and_ssh_agent_sections',
    (tester) async {
      _setViewport(tester, const Size(390, 844));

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
          child: const MaterialApp(
            home: SettingsScreen(isMobile: true),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Desktop-only sections must be hidden on mobile.
      expect(find.byKey(const Key('settings_close_to_tray_toggle')), findsNothing);
      expect(find.byKey(const Key('settings_hotkey_field')), findsNothing);
      expect(find.byKey(const Key('settings_hotkey_apply_button')), findsNothing);
      expect(find.byKey(const Key('settings_autotype_status_card')), findsNothing);
      expect(find.byKey(const Key('settings_ssh_agent_card')), findsNothing);

      // Mobile-relevant sections remain visible with no overflow.
      expect(find.byKey(const Key('settings_auto_lock_field')), findsOneWidget);
      expect(find.byKey(const Key('settings_clipboard_clear_field')), findsOneWidget);
      expect(
        find.byKey(const Key('settings_restart_master_password_notice')),
        findsOneWidget,
      );
      expect(find.byKey(const Key('settings_biometric_toggle')), findsOneWidget);
      expect(
        find.byKey(const Key('settings_mobile_lock_background_toggle')),
        findsOneWidget,
      );
      expect(find.text('Appearance'), findsOneWidget);
      expect(tester.takeException(), isNull);

      final container = ProviderScope.containerOf(
        tester.element(find.byType(SettingsScreen)),
      );
      expect(container.read(mobileLockOnBackgroundProvider), isTrue);
      await tester.ensureVisible(
        find.byKey(const Key('settings_mobile_lock_background_toggle')),
      );
      await tester.tap(
        find.byKey(const Key('settings_mobile_lock_background_toggle')),
      );
      await tester.pumpAndSettle();
      expect(container.read(mobileLockOnBackgroundProvider), isFalse);
    },
  );

  test(
    'test_mobile_platform_channel_invokes_expected_methods',
    () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      const channel = MethodChannel('com.freshwarden/mobile_platform');
      final recorded = <MethodCall>[];

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        recorded.add(call);
        return switch (call.method) {
          'biometricCapability' => <String, Object?>{
              'available': true,
              'assurance': 'hardwareBound',
              'enabledByUser': true,
            },
          'authenticateBiometrics' => true,
          'copySensitiveClipboard' => null,
          'scanQrCode' =>
            'otpauth://totp/Test:a@b.com?secret=JBSWY3DPEHPK3PXP',
          'drainPendingAutofillUsage' => <Map<String, Object?>>[
              {
                'accountId': 'acct-1',
                'cipherId': 'cipher-1',
                'usedAtMs': 1766570000000,
              },
            ],
          'getNoBackupDir' => '/data/user/10/com.freshwarden/no_backup',
          'enrollBiometricUserKey' => true,
          'clearBiometricUserKey' => null,
          _ => null,
        };
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });

      const mobile = MobilePlatformChannel();
      final cap = await mobile.biometricCapability();
      expect(cap.available, isTrue);
      expect(cap.assurance, BiometricAssurance.hardwareBound);
      expect(cap.enabledByUser, isTrue);

      expect(await mobile.authenticateBiometrics(reason: 'Unlock'), isTrue);
      await mobile.copySensitiveClipboard(text: 's3cr3t', ttlSeconds: 30);
      expect(
        await mobile.scanQrCode(),
        'otpauth://totp/Test:a@b.com?secret=JBSWY3DPEHPK3PXP',
      );
      final drained =
          await mobile.drainPendingAutofillUsage(accountId: 'acct-1');
      expect(drained, hasLength(1));
      expect(drained.single['cipherId'], 'cipher-1');
      expect(
        await mobile.getNoBackupDir(),
        '/data/user/10/com.freshwarden/no_backup',
      );
      expect(
        await mobile.enrollBiometricUserKey(
          accountId: 'acct-1',
          reason: 'Enroll biometrics',
        ),
        isTrue,
      );
      await mobile.clearBiometricUserKey(accountId: 'acct-1');

      expect(
        recorded.map((c) => c.method).toList(),
        [
          'biometricCapability',
          'authenticateBiometrics',
          'copySensitiveClipboard',
          'scanQrCode',
          'drainPendingAutofillUsage',
          'getNoBackupDir',
          'enrollBiometricUserKey',
          'clearBiometricUserKey',
        ],
      );
      expect(recorded[1].arguments, {'reason': 'Unlock'});
      expect(recorded[2].arguments, {'text': 's3cr3t', 'ttlSeconds': 30});
      expect(recorded[4].arguments, {'accountId': 'acct-1'});
      expect(recorded[6].arguments, {
        'accountId': 'acct-1',
        'reason': 'Enroll biometrics',
      });
      expect(recorded[7].arguments, {'accountId': 'acct-1'});

      // Fail-closed assurance parsing when assurance is missing or unrecognized.
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        return <String, Object?>{'available': true};
      });
      final missingAssurance = await mobile.biometricCapability();
      expect(missingAssurance.available, isTrue);
      expect(missingAssurance.assurance, BiometricAssurance.softwareGated);

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        return <String, Object?>{
          'available': true,
          'assurance': 'unknown_level',
        };
      });
      final unknownAssurance = await mobile.biometricCapability();
      expect(unknownAssurance.available, isTrue);
      expect(unknownAssurance.assurance, BiometricAssurance.softwareGated);

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        return <String, Object?>{
          'available': false,
          'assurance': 'hardwareBound',
        };
      });
      final unavailableCap = await mobile.biometricCapability();
      expect(unavailableCap.available, isFalse);
      expect(unavailableCap.assurance, BiometricAssurance.unavailable);
    },
  );

  test(
    'test_frb_bridge_mobile_mode_configures_embedded_client',
    () async {
      final host = _FakeMobilePlatformHost()
        ..noBackupDir = '/data/user/10/com.freshwarden/no_backup';
      final calls = <({String dbPath, String? serverUrl, BigInt idleSecs})>[];
      final defaultBridge = FrbFreshWardenBridge(
        forceMobileMode: true,
        mobilePlatformHost: host,
        embeddedIdleTimeoutSecs: 0,
        initRustLibFn: () async {},
        configureEmbeddedClientFn: ({
          required dbPath,
          serverUrl,
          required idleTimeoutSecs,
        }) async {
          calls.add((
            dbPath: dbPath,
            serverUrl: serverUrl,
            idleSecs: idleTimeoutSecs,
          ));
        },
      );
      addTearDown(defaultBridge.dispose);

      // getStatus runs _guard -> _doInitialize (configureEmbeddedClient) before
      // touching uninitialized native FRB symbols on Linux.
      await expectLater(
        defaultBridge.getStatus(),
        throwsA(isA<FreshWardenException>()),
      );
      expect(calls, hasLength(1));
      expect(calls.single.dbPath, '/data/user/10/com.freshwarden/no_backup/vault.db');
      expect(calls.single.serverUrl, isNull);
      expect(calls.single.idleSecs, BigInt.one);

      final customBridge = FrbFreshWardenBridge(
        forceMobileMode: true,
        embeddedDbPath: '/custom/no_backup/vault.db',
        embeddedIdleTimeoutSecs: 300,
        initRustLibFn: () async {},
        configureEmbeddedClientFn: ({
          required dbPath,
          serverUrl,
          required idleTimeoutSecs,
        }) async {
          calls.add((
            dbPath: dbPath,
            serverUrl: serverUrl,
            idleSecs: idleTimeoutSecs,
          ));
        },
      );
      addTearDown(customBridge.dispose);

      await expectLater(
        customBridge.getStatus(),
        throwsA(isA<FreshWardenException>()),
      );
      expect(calls, hasLength(2));
      expect(calls.last.dbPath, '/custom/no_backup/vault.db');
      expect(calls.last.serverUrl, isNull);
      expect(calls.last.idleSecs, BigInt.from(300));
    },
  );

  test(
    'test_frb_bridge_mobile_mode_routes_clipboard_and_biometrics_to_host',
    () async {
      final host = _FakeMobilePlatformHost()
        ..nextCapability = const BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.hardwareBound,
          notice: 'BiometricPrompt ready',
        )
        ..nextAuthResult = false;
      final bridge = FrbFreshWardenBridge(
        forceMobileMode: true,
        mobilePlatformHost: host,
        initRustLibFn: () async {},
        configureEmbeddedClientFn: ({
          required String dbPath,
          String? serverUrl,
          required BigInt idleTimeoutSecs,
        }) async {},
        getBiometricStatusFn: () async => const ffi_dto.BiometricStatusDto(
          available: true,
          enabledByUser: true,
          accountId: 'acct-1',
        ),
      );
      addTearDown(bridge.dispose);

      await bridge.copySensitive(
        's3cr3t',
        autoClearAfter: const Duration(seconds: 45),
      );
      await bridge.copySensitive(
        'ephemeral',
        autoClearAfter: Duration.zero,
      );
      expect(host.clipboardCopies, [('s3cr3t', 45), ('ephemeral', 1)]);

      final cap = await bridge.getBiometricCapability();
      expect(host.capabilityCalls, 1);
      expect(cap.available, isTrue);
      expect(cap.enabledByUser, isTrue);
      expect(cap.assurance, BiometricAssurance.hardwareBound);
      expect(cap.notice, 'BiometricPrompt ready');

      final ok = await bridge.authenticateBiometrics(reason: 'Unlock vault');
      expect(ok, isFalse);
      expect(host.authReasons, ['Unlock vault']);
    },
  );

  testWidgets(
    'MobileQrScannerSheet localizes OTP errors in zh and disables IME learning',
    (tester) async {
      _setViewport(tester, const Size(390, 844));
      final mobileHost = _FakeMobilePlatformHost();

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            mobilePlatformHostProvider.overrideWithValue(mobileHost),
          ],
          child: const MaterialApp(
            locale: Locale('zh'),
            supportedLocales: AppLocalizations.supportedLocales,
            localizationsDelegates: [
              AppLocalizations.delegate,
              ...GlobalMaterialLocalizations.delegates,
            ],
            home: Scaffold(body: MobileQrScannerSheet()),
          ),
        ),
      );
      await tester.pumpAndSettle();

      final inputFinder = find.byKey(const Key('mobile_qr_manual_input'));
      final field = tester.widget<TextField>(inputFinder);
      expect(field.autocorrect, isFalse);
      expect(field.enableSuggestions, isFalse);
      expect(field.enableIMEPersonalizedLearning, isFalse);

      await tester.enterText(inputFinder, 'https://example.com/not-otp');
      await tester.tap(find.byKey(const Key('mobile_qr_apply_button')));
      await tester.pumpAndSettle();

      expect(find.text('请输入 otpauth:// 格式的链接。'), findsOneWidget);
    },
  );
}
