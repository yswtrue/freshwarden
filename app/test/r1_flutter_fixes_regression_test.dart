import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/auth/lock_screen.dart';
import 'package:freshwarden_app/features/auth/login_screen.dart';
import 'package:freshwarden_app/features/desktop/quick_access_overlay.dart';
import 'package:freshwarden_app/features/desktop/settings/account_action_dialogs.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/features/mobile/mobile_platform_channel.dart';
import 'package:freshwarden_app/features/mobile/mobile_qr_scanner_sheet.dart';
import 'package:freshwarden_app/features/vault/desktop_shell.dart';
import 'package:freshwarden_app/features/vault/totp_tile.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:material_ui/material_ui.dart';

class _ControllableMobileHost implements MobilePlatformHost {
  Future<String?> Function()? onScanQrCode;
  int scanCalls = 0;

  @override
  Future<BiometricCapabilityDto> biometricCapability() async =>
      const BiometricCapabilityDto(
        available: true,
        enabledByUser: true,
        assurance: BiometricAssurance.hardwareBound,
      );

  @override
  Future<bool> authenticateBiometrics({required String reason}) async => true;

  @override
  Future<void> copySensitiveClipboard({
    required String text,
    required int ttlSeconds,
  }) async {}

  @override
  Future<String?> scanQrCode() {
    scanCalls += 1;
    final hook = onScanQrCode;
    if (hook != null) return hook();
    return Future<String?>.value(null);
  }

  @override
  Future<List<Map<String, Object?>>> drainPendingAutofillUsage({
    String? accountId,
  }) async =>
      const [];

  @override
  Future<String?> getNoBackupDir() async => null;

  @override
  Future<bool> enrollBiometricUserKey({
    required String accountId,
    required String reason,
  }) async =>
      true;

  @override
  Future<void> clearBiometricUserKey({required String accountId}) async {}
}

class _HookedFakeBridge extends FakeFreshWardenBridge {
  _HookedFakeBridge({
    super.initialAuthState = SessionAuthState.unlocked,
    super.accountId = 'acct-1',
    super.email = 'alice@example.com',
    super.serverUrl = 'https://vault.example.com',
    super.biometricCapability,
  });

  SessionStatus? statusOverride;
  Future<void> Function()? onChangeMasterPassword;
  Future<void> Function()? onDeleteAccount;
  Future<ExportVaultResult> Function()? onExportVault;
  Future<SessionStatus> Function()? onGetStatus;
  Future<List<CollectionDto>> Function()? onListCollections;
  Future<List<VaultItemSummary>> Function()? onListItems;
  Future<SessionStatus> Function(String accountId, String password)?
      onUnlockWithPassword;
  Future<SessionStatus> Function(String accountId)? onUnlockWithBiometrics;
  Future<void> Function()? onLock;
  Future<TotpCodeDto> Function(String secret)? onComputeTotp;

  int copySensitiveCalls = 0;
  int autoTypeCalls = 0;
  int computeTotpCalls = 0;
  int biometricUnlockCalls = 0;
  final List<String> callLog = <String>[];

  @override
  Future<void> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
    String? newHint,
  }) async {
    final hook = onChangeMasterPassword;
    if (hook != null) {
      await hook();
      return;
    }
    await super.changeMasterPassword(
      currentPassword: currentPassword,
      newPassword: newPassword,
      newHint: newHint,
    );
  }

  @override
  Future<void> deleteAccount({required String masterPassword}) async {
    final hook = onDeleteAccount;
    if (hook != null) {
      await hook();
      return;
    }
    await super.deleteAccount(masterPassword: masterPassword);
  }

  @override
  Future<ExportVaultResult> exportVault({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
  }) async {
    final hook = onExportVault;
    if (hook != null) {
      return hook();
    }
    return super.exportVault(
      masterPassword: masterPassword,
      format: format,
      exportPassword: exportPassword,
    );
  }

  @override
  Future<void> copySensitive(
    String value, {
    Duration autoClearAfter = const Duration(seconds: 30),
  }) async {
    copySensitiveCalls += 1;
    await super.copySensitive(value, autoClearAfter: autoClearAfter);
  }

  @override
  Future<void> autoType({
    required String username,
    required String password,
    bool submit = false,
  }) async {
    autoTypeCalls += 1;
    await super.autoType(
      username: username,
      password: password,
      submit: submit,
    );
  }

  @override
  Future<SessionStatus> getStatus() async {
    callLog.add('getStatus');
    final hook = onGetStatus;
    if (hook != null) return hook();
    if (statusOverride != null) return statusOverride!;
    return super.getStatus();
  }

  @override
  Future<List<CollectionDto>> listCollections() async {
    callLog.add('listCollections');
    final hook = onListCollections;
    if (hook != null) return hook();
    return super.listCollections();
  }

  @override
  Future<List<VaultItemSummary>> listItems() async {
    callLog.add('listItems');
    final hook = onListItems;
    if (hook != null) return hook();
    return super.listItems();
  }

  @override
  Future<SessionStatus> unlockWithPassword({
    required String accountId,
    required String password,
  }) async {
    final hook = onUnlockWithPassword;
    if (hook != null) return hook(accountId, password);
    return super.unlockWithPassword(accountId: accountId, password: password);
  }

  @override
  Future<SessionStatus> unlockWithBiometrics({
    required String accountId,
  }) async {
    biometricUnlockCalls += 1;
    final hook = onUnlockWithBiometrics;
    if (hook != null) return hook(accountId);
    return super.unlockWithBiometrics(accountId: accountId);
  }

  @override
  Future<void> lock() async {
    final hook = onLock;
    if (hook != null) {
      await hook();
      return;
    }
    await super.lock();
  }

  @override
  Future<TotpCodeDto> computeTotp(String secretOrUri) async {
    computeTotpCalls += 1;
    final hook = onComputeTotp;
    if (hook != null) return hook(secretOrUri);
    return super.computeTotp(secretOrUri);
  }
}

Widget _wrapWithLocale(
  ProviderContainer container,
  Widget child, {
  Locale locale = const Locale('en'),
}) {
  return UncontrolledProviderScope(
    container: container,
    child: MaterialApp(
      locale: locale,
      supportedLocales: AppLocalizations.supportedLocales,
      localizationsDelegates: const [
        AppLocalizations.delegate,
        ...GlobalMaterialLocalizations.delegates,
      ],
      home: Scaffold(body: child),
    ),
  );
}

void main() {
  group('R1 Flutter audit fixes regression tests', () {
    testWidgets(
      '[#105-1] FreshWardenApp changeMasterPassword resets biometric state even when VaultLockedEvent pops dialog before RPC resolves',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 860);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final storage = InMemorySettingsStorage();
        await storage.write(
          const AppSettings(autoPromptSystemAuthOnLock: true).toJson(),
        );
        final rpcGate = Completer<void>();
        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
          biometricCapability: const BiometricCapabilityDto(
            available: true,
            enabledByUser: true,
            assurance: BiometricAssurance.hardwareBound,
          ),
        )..seedItem(
            const VaultItem(
              id: 'item-1',
              name: 'Secret Login',
              data: LoginData(username: 'alice', password: 'pw'),
            ),
          );
        fake.onChangeMasterPassword = () async {
          fake.statusOverride = const SessionStatus(
            authState: SessionAuthState.locked,
            accountId: 'acct-1',
            email: 'alice@example.com',
            serverUrl: 'https://vault.example.com',
            online: true,
          );
          fake.emitEvent(const VaultLockedEvent());
          await rpcGate.future;
        };

        final container = ProviderContainer(
          overrides: [
            bridgeProvider.overrideWithValue(fake),
            settingsStorageProvider.overrideWithValue(storage),
          ],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });

        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: const FreshWardenApp(forceMobileMode: false),
          ),
        );
        await tester.pumpAndSettle();
        await container
            .read(settingsProvider.notifier)
            .setBiometricUnlockEnabled(true);
        await tester.pumpAndSettle();

        expect(find.byType(DesktopShell), findsOneWidget);
        expect(container.read(settingsProvider).biometricUnlockEnabled, isTrue);
        expect(
          container.read(sessionProvider).biometricCapability?.enabledByUser,
          isTrue,
        );

        await tester.tap(find.byKey(const Key('appbar_settings_button')));
        await tester.pumpAndSettle();

        final changeBtn =
            find.byKey(const Key('settings_change_password_button'));
        await tester.ensureVisible(changeBtn);
        await tester.tap(changeBtn);
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('change_password_current_field')),
          'old-pw',
        );
        await tester.enterText(
          find.byKey(const Key('change_password_new_field')),
          'new-pw',
        );
        await tester.enterText(
          find.byKey(const Key('change_password_confirm_field')),
          'new-pw',
        );
        await tester.tap(
          find.byKey(const Key('change_password_confirm_button')),
        );
        // Pump to deliver VaultLockedEvent and run FreshWardenApp's popUntil
        // BEFORE the RPC completes.
        await tester.pump();
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('change_password_dialog')), findsNothing);
        expect(find.byType(LockScreen), findsOneWidget);

        // Now complete the RPC after the dialog and SettingsScreen are gone.
        rpcGate.complete();
        await tester.pumpAndSettle();

        expect(find.byType(LockScreen), findsOneWidget);
        expect(
          container.read(settingsProvider).biometricUnlockEnabled,
          isFalse,
        );
        expect(container.read(sessionProvider).biometricCapability, isNull);
        expect(container.read(vaultProvider).items, isEmpty);
        expect(find.byKey(const Key('biometric_unlock_button')), findsNothing);
        expect(fake.biometricUnlockCalls, 0);
      },
    );

    testWidgets(
      '[#105-1] FreshWardenApp deleteAccount transitions to LoginScreen and resets biometric opt-in even when VaultLockedEvent pops dialog early',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 860);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final storage = InMemorySettingsStorage();
        final rpcGate = Completer<void>();
        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
          biometricCapability: const BiometricCapabilityDto(
            available: true,
            enabledByUser: true,
            assurance: BiometricAssurance.hardwareBound,
          ),
        )..seedItem(
            const VaultItem(
              id: 'item-1',
              name: 'Secret Login',
              data: LoginData(username: 'alice', password: 'pw'),
            ),
          );
        fake.onDeleteAccount = () async {
          // Simulate backend emitting VaultLockedEvent before RPC finishes.
          fake.emitEvent(const VaultLockedEvent());
          await rpcGate.future;
          fake.statusOverride = const SessionStatus(
            authState: SessionAuthState.loggedOut,
            online: true,
          );
        };

        final container = ProviderContainer(
          overrides: [
            bridgeProvider.overrideWithValue(fake),
            settingsStorageProvider.overrideWithValue(storage),
          ],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });

        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: const FreshWardenApp(forceMobileMode: false),
          ),
        );
        await tester.pumpAndSettle();
        await container
            .read(settingsProvider.notifier)
            .setBiometricUnlockEnabled(true);
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('appbar_settings_button')));
        await tester.pumpAndSettle();

        final deleteBtn =
            find.byKey(const Key('settings_delete_account_button'));
        await tester.ensureVisible(deleteBtn);
        await tester.tap(deleteBtn);
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('delete_account_password_field')),
          'master-pw',
        );
        await tester.enterText(
          find.byKey(const Key('delete_account_confirm_field')),
          'DELETE',
        );
        await tester.tap(
          find.byKey(const Key('delete_account_confirm_button')),
        );
        await tester.pump();
        await tester.pumpAndSettle();

        // Dialog and SettingsScreen were popped by VaultLockedEvent -> popUntil.
        expect(find.byKey(const Key('delete_account_dialog')), findsNothing);

        // Complete deleteAccount RPC; app must transition to LoginScreen.
        rpcGate.complete();
        await tester.pumpAndSettle();

        expect(find.byType(LoginScreen), findsOneWidget);
        expect(find.byType(LockScreen), findsNothing);
        expect(
          container.read(sessionProvider).authState,
          SessionAuthState.loggedOut,
        );
        expect(container.read(sessionProvider).accountId, isNull);
        expect(container.read(sessionProvider).email, isNull);
        expect(container.read(sessionProvider).serverUrl, isNull);
        expect(container.read(sessionProvider).biometricCapability, isNull);
        expect(
          container.read(settingsProvider).biometricUnlockEnabled,
          isFalse,
        );
        expect(container.read(vaultProvider).items, isEmpty);
      },
    );

    testWidgets(
      '[#105-2] Mobile camera QR scan suppresses background auto-lock and preserves unsaved editor state',
      (tester) async {
        tester.view.physicalSize = const Size(420, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final scanCompleter = Completer<String?>();
        final mobileHost = _ControllableMobileHost()
          ..onScanQrCode = () => scanCompleter.future;
        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        );
        final container = ProviderContainer(
          overrides: [
            bridgeProvider.overrideWithValue(fake),
            mobilePlatformHostProvider.overrideWithValue(mobileHost),
            settingsStorageProvider.overrideWithValue(
              InMemorySettingsStorage(),
            ),
          ],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });

        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: const FreshWardenApp(forceMobileMode: true),
          ),
        );
        await tester.pumpAndSettle();

        expect(container.read(mobileLockOnBackgroundProvider), isTrue);

        // Open new item editor on mobile and enter unsaved text.
        await tester.tap(find.byKey(const Key('mobile_new_item_fab')));
        await tester.pumpAndSettle();
        expect(find.byType(ItemEditorPane), findsOneWidget);

        await tester.enterText(
          find.byKey(const Key('editor_name_field')),
          'Unsaved Bank Account',
        );
        await tester.pump();

        // Open QR scanner sheet and start native camera scan.
        final scanBtn = find.byKey(const Key('editor_scan_qr_button'));
        await tester.ensureVisible(scanBtn);
        await tester.tap(scanBtn);
        await tester.pumpAndSettle();
        expect(find.byType(MobileQrScannerSheet), findsOneWidget);

        await tester.tap(find.byKey(const Key('mobile_qr_scan_button')));
        await tester.pump();
        expect(mobileHost.scanCalls, 1);

        // External camera Activity backgrounds MainActivity.
        tester.binding
            .handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        await tester.pump();

        // Vault must NOT lock and editor/sheet must remain mounted.
        expect(container.read(sessionProvider).isUnlocked, isTrue);
        expect(find.byType(MobileQrScannerSheet), findsOneWidget);
        expect(find.byType(ItemEditorPane), findsOneWidget);

        // Return scanned otpauth:// URI (Android onActivityResult fires before
        // onResume) and resume app.
        const scannedUri =
            'otpauth://totp/Bank:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Bank';
        scanCompleter.complete(scannedUri);
        await tester.pump();
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
        tester.binding
            .handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        tester.binding
            .handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();

        expect(container.read(sessionProvider).isUnlocked, isTrue);
        expect(find.byType(ItemEditorPane), findsOneWidget);
        final nameField = tester.widget<TextField>(
          find.byKey(const Key('editor_name_field')),
        );
        expect(nameField.controller?.text, 'Unsaved Bank Account');
        final totpField = tester.widget<TextField>(
          find.byKey(const Key('editor_login_totp_field')),
        );
        expect(totpField.controller?.text, scannedUri);

        // Subsequent background transition AFTER scan finishes must auto-lock.
        tester.binding
            .handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        await tester.pump();
        expect(container.read(sessionProvider).isLocked, isTrue);
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
        tester.binding
            .handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        tester.binding
            .handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();
        expect(find.byType(LockScreen), findsOneWidget);
      },
    );

    testWidgets(
      '[#105-2] Hung camera QR scan suppression expires after safety timeout and locks backgrounded vault',
      (tester) async {
        tester.view.physicalSize = const Size(420, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final hungScan = Completer<String?>();
        final mobileHost = _ControllableMobileHost()
          ..onScanQrCode = () => hungScan.future;
        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        );
        final container = ProviderContainer(
          overrides: [
            bridgeProvider.overrideWithValue(fake),
            mobilePlatformHostProvider.overrideWithValue(mobileHost),
            settingsStorageProvider.overrideWithValue(
              InMemorySettingsStorage(),
            ),
            backgroundAutoLockSuppressionTimeoutProvider
                .overrideWithValue(const Duration(seconds: 5)),
          ],
        );
        addTearDown(() {
          if (!hungScan.isCompleted) hungScan.complete(null);
          container.dispose();
          fake.dispose();
        });

        await tester.pumpWidget(
          UncontrolledProviderScope(
            container: container,
            child: const FreshWardenApp(forceMobileMode: true),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('mobile_new_item_fab')));
        await tester.pumpAndSettle();
        final scanBtn = find.byKey(const Key('editor_scan_qr_button'));
        await tester.ensureVisible(scanBtn);
        await tester.tap(scanBtn);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('mobile_qr_scan_button')));
        await tester.pump();

        // App backgrounds during QR scan -> initially suppressed.
        tester.binding
            .handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        await tester.pump(const Duration(seconds: 2));
        expect(container.read(sessionProvider).isUnlocked, isTrue);

        // Once safety timeout elapses while still backgrounded, vault locks.
        await tester.pump(const Duration(seconds: 4));
        expect(container.read(sessionProvider).isLocked, isTrue);

        // Returning to foreground displays LockScreen (never the editor).
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
        tester.binding
            .handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        tester.binding
            .handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();
        expect(find.byType(LockScreen), findsOneWidget);
      },
    );

    testWidgets(
      '[#105-3] ExportVaultDialog skips copySensitive when vault locks while exportVault is in flight',
      (tester) async {
        final exportGate = Completer<ExportVaultResult>();
        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        )..onExportVault = () => exportGate.future;
        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(fake)],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        await tester.pumpWidget(
          _wrapWithLocale(
            container,
            const ExportVaultDialog(
              clipboardClearDuration: Duration(seconds: 30),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('export_master_password_field')),
          'master-pw',
        );
        await tester.tap(find.byKey(const Key('export_confirm_button')));
        await tester.pump();

        // Vault locks before exportVault resolves.
        await container.read(sessionProvider.notifier).lock(manual: true);
        await tester.pump();

        exportGate.complete(
          const ExportVaultResult(
            format: 'json',
            data: '{"items":[{"password":"super-secret"}]}',
          ),
        );
        await tester.pumpAndSettle();

        expect(fake.copySensitiveCalls, 0);
      },
    );

    test(
      '[#105-4] External VaultUnlockedEvent hydrates sequentially so account switch does not wipe newly loaded items',
      () async {
        var currentAccount = 'acct-1';
        final statusGate = Completer<void>();
        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.locked,
          accountId: 'acct-1',
          email: 'acct1@example.com',
        )..seedItem(
            const VaultItem(
              id: 'item-acct-2',
              name: 'Account 2 Item',
              data: LoginData(username: 'bob', password: 'pw2'),
            ),
          );
        fake.onGetStatus = () async {
          if (currentAccount == 'acct-2') {
            await statusGate.future;
            return const SessionStatus(
              authState: SessionAuthState.unlocked,
              accountId: 'acct-2',
              email: 'acct2@example.com',
              serverUrl: 'https://vault.example.com',
              online: true,
            );
          }
          return const SessionStatus(
            authState: SessionAuthState.locked,
            accountId: 'acct-1',
            email: 'acct1@example.com',
            serverUrl: 'https://vault.example.com',
            online: true,
          );
        };

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(fake)],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });

        await container.read(sessionProvider.notifier).initialize();
        expect(container.read(sessionProvider).accountId, 'acct-1');
        expect(container.read(sessionProvider).isLocked, isTrue);
        fake.callLog.clear();

        // Switch account externally and emit VaultUnlockedEvent.
        currentAccount = 'acct-2';
        fake.emitEvent(const VaultUnlockedEvent());
        await Future<void>.delayed(const Duration(milliseconds: 10));

        // loadAll (listCollections/listItems) must NOT have started while
        // refreshStatus (getStatus) is still in flight.
        expect(fake.callLog, ['getStatus']);

        statusGate.complete();
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(container.read(sessionProvider).accountId, 'acct-2');
        expect(container.read(sessionProvider).isUnlocked, isTrue);
        expect(
          container.read(vaultProvider).items.map((i) => i.id),
          ['item-acct-2'],
        );
        expect(
          fake.callLog.indexOf('getStatus'),
          lessThan(fake.callLog.indexOf('listCollections')),
        );
      },
    );

    test(
      '[#105-4] Concurrent failing unlockWithPassword and unlockWithBiometrics hydrate vault when external VaultUnlockedEvent succeeds',
      () async {
        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.locked,
        )..seedItem(
            const VaultItem(
              id: 'item-1',
              name: 'Hydrated Item',
              data: LoginData(username: 'alice', password: 'pw'),
            ),
          );

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(fake)],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });

        await container.read(sessionProvider.notifier).initialize();
        expect(container.read(sessionProvider).isLocked, isTrue);

        // Case 1: unlockWithPassword fails while external unlock succeeds.
        fake.onUnlockWithPassword = (accountId, password) async {
          fake.statusOverride = const SessionStatus(
            authState: SessionAuthState.unlocked,
            accountId: 'acct-1',
            email: 'alice@example.com',
            serverUrl: 'https://vault.example.com',
            online: true,
          );
          fake.emitEvent(const VaultUnlockedEvent());
          await Future<void>.delayed(Duration.zero);
          throw const FreshWardenException(
            code: FreshWardenErrorCode.unauthorized,
            message: 'Invalid master password',
          );
        };

        await expectLater(
          container.read(sessionProvider.notifier).unlockWithPassword(
                accountId: 'acct-1',
                password: 'wrong-password',
              ),
          throwsA(isA<FreshWardenException>()),
        );
        expect(container.read(sessionProvider).isUnlocked, isTrue);
        expect(container.read(sessionProvider).isBusy, isFalse);
        expect(container.read(sessionProvider).error, isNull);
        expect(
          container.read(vaultProvider).items.map((i) => i.id),
          ['item-1'],
        );

        // Lock again and verify Case 2: unlockWithBiometrics fails while
        // external unlock succeeds.
        fake.statusOverride = null;
        await container.read(sessionProvider.notifier).lock(manual: true);
        expect(container.read(vaultProvider).items, isEmpty);

        fake.onUnlockWithBiometrics = (accountId) async {
          fake.statusOverride = const SessionStatus(
            authState: SessionAuthState.unlocked,
            accountId: 'acct-1',
            email: 'alice@example.com',
            serverUrl: 'https://vault.example.com',
            online: true,
          );
          fake.emitEvent(const VaultUnlockedEvent());
          await Future<void>.delayed(Duration.zero);
          throw const FreshWardenException(
            code: FreshWardenErrorCode.platformUnavailable,
            message: 'Biometric prompt cancelled',
          );
        };

        await expectLater(
          container
              .read(sessionProvider.notifier)
              .unlockWithBiometrics(accountId: 'acct-1'),
          throwsA(isA<FreshWardenException>()),
        );
        expect(container.read(sessionProvider).isUnlocked, isTrue);
        expect(container.read(sessionProvider).isBusy, isFalse);
        expect(container.read(sessionProvider).error, isNull);
        expect(
          container.read(vaultProvider).items.map((i) => i.id),
          ['item-1'],
        );
      },
    );

    testWidgets(
      '[#105-5] QuickAccessOverlay._triggerAutoType re-checks live vaultProvider.items for hidePasswords reassignment, trash, and deletion',
      (tester) async {
        Future<void> runScenario({
          required Future<void> Function(
            _HookedFakeBridge fake,
            ProviderContainer container,
          ) mutateDuringBeforeAutoType,
        }) async {
          final fake = _HookedFakeBridge(
            initialAuthState: SessionAuthState.unlocked,
          )
            ..seedOrganization(const OrganizationDto(id: 'org-1', name: 'Org'))
            ..seedCollection(
              const CollectionDto(
                id: 'col-open',
                organizationId: 'org-1',
                name: 'Open',
              ),
            )
            ..seedCollection(
              const CollectionDto(
                id: 'col-hidden',
                organizationId: 'org-1',
                name: 'Hidden',
                hidePasswords: true,
              ),
            )
            ..seedItem(
              const VaultItem(
                id: 'item-1',
                name: 'Prod Admin',
                organizationId: 'org-1',
                collectionIds: ['col-open'],
                data: LoginData(username: 'admin', password: 'secret'),
              ),
            );
          final container = ProviderContainer(
            overrides: [bridgeProvider.overrideWithValue(fake)],
          );
          addTearDown(() {
            container.dispose();
            fake.dispose();
          });
          await container.read(sessionProvider.notifier).initialize();

          await tester.pumpWidget(
            _wrapWithLocale(
              container,
              QuickAccessOverlay(
                onDismiss: () {},
                onBeforeAutoType: () =>
                    mutateDuringBeforeAutoType(fake, container),
              ),
            ),
          );
          await tester.pumpAndSettle();

          await tester.tap(
            find.byKey(const Key('quick_access_autotype_button')),
          );
          await tester.pumpAndSettle();

          expect(fake.autoTypeCalls, 0);
        }

        // Scenario A: item reassigned into an existing hidePasswords collection.
        await runScenario(
          mutateDuringBeforeAutoType: (fake, container) async {
            fake.seedItem(
              const VaultItem(
                id: 'item-1',
                name: 'Prod Admin',
                organizationId: 'org-1',
                collectionIds: ['col-hidden'],
                data: LoginData(username: 'admin', password: 'secret'),
              ),
            );
            await container.read(vaultProvider.notifier).loadAll();
          },
        );

        // Scenario B: item moved to trash during delay.
        await runScenario(
          mutateDuringBeforeAutoType: (fake, container) async {
            await fake.trashItem('item-1');
            await container.read(vaultProvider.notifier).loadAll();
          },
        );

        // Scenario C: item permanently deleted during delay.
        await runScenario(
          mutateDuringBeforeAutoType: (fake, container) async {
            await fake.deleteItem('item-1');
            await container.read(vaultProvider.notifier).loadAll();
          },
        );
      },
    );

    testWidgets(
      '[#105-6] DesktopShell gates + New, Ctrl+N, and DesktopEditRequested behind discard confirmation when editor is dirty',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 860);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        );
        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(fake)],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        await tester.pumpWidget(
          _wrapWithLocale(container, const DesktopShell()),
        );
        await tester.pumpAndSettle();

        // Open editor and make it dirty.
        await tester.tap(find.byKey(const Key('new_item_button')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('editor_name_field')),
          'Unsaved Secret',
        );
        await tester.pump();

        // 1. Clicking + New prompts discard confirmation; keeping preserves edit.
        await tester.tap(find.byKey(const Key('new_item_button')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('editor_discard_confirm_dialog')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('editor_discard_keep_button')));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(find.byKey(const Key('editor_name_field')))
              .controller
              ?.text,
          'Unsaved Secret',
        );

        // 2. Pressing Ctrl+N prompts discard confirmation; keeping preserves edit.
        await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await tester.sendKeyDownEvent(LogicalKeyboardKey.keyN);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.keyN);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('editor_discard_confirm_dialog')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('editor_discard_keep_button')));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(find.byKey(const Key('editor_name_field')))
              .controller
              ?.text,
          'Unsaved Secret',
        );

        // 3. Incoming DesktopEditRequested prompts discard confirmation; keeping preserves edit.
        fake.emitEvent(
          DesktopEditRequestedEvent(
            jsonEncode({'type': 'login', 'name': 'Browser Draft'}),
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('editor_discard_confirm_dialog')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const Key('editor_discard_keep_button')));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(find.byKey(const Key('editor_name_field')))
              .controller
              ?.text,
          'Unsaved Secret',
        );

        // 4. Confirming Discard on + New opens a fresh clean editor.
        await tester.tap(find.byKey(const Key('new_item_button')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const Key('editor_discard_confirm_button')),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(find.byKey(const Key('editor_name_field')))
              .controller
              ?.text,
          isEmpty,
        );
      },
    );

    test(
      '[#105-6] SessionNotifier.lock() finally does not clobber concurrent prompt transition or in-flight unlock',
      () async {
        final lockGate1 = Completer<void>();
        final lockGate2 = Completer<void>();
        final unlockGate = Completer<SessionStatus>();
        var lockCall = 0;

        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        );
        fake.onLock = () async {
          lockCall += 1;
          if (lockCall == 1) {
            await lockGate1.future;
          } else {
            await lockGate2.future;
          }
        };
        fake.onUnlockWithPassword = (accountId, password) => unlockGate.future;

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(fake)],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        // Case 1: requestSystemAuthAutoPrompt(force: true) arrives while lock() awaits IPC.
        final lockFuture1 =
            container.read(sessionProvider.notifier).lock(manual: true);
        expect(
          container.read(sessionProvider).suppressAutoPromptOnLock,
          isTrue,
        );
        container
            .read(sessionProvider.notifier)
            .requestSystemAuthAutoPrompt(force: true);
        expect(
          container.read(sessionProvider).suppressAutoPromptOnLock,
          isFalse,
        );
        expect(container.read(sessionProvider).systemAuthPromptForce, isTrue);

        lockGate1.complete();
        await lockFuture1;

        expect(
          container.read(sessionProvider).suppressAutoPromptOnLock,
          isFalse,
        );
        expect(container.read(sessionProvider).systemAuthPromptForce, isTrue);

        // Case 2: unlockWithPassword starts while lock() awaits IPC.
        final lockFuture2 =
            container.read(sessionProvider.notifier).lock(manual: true);
        final unlockFuture = container
            .read(sessionProvider.notifier)
            .unlockWithPassword(accountId: 'acct-1', password: 'pw');
        expect(container.read(sessionProvider).isBusy, isTrue);

        lockGate2.complete();
        await lockFuture2;

        // lock() finally must NOT clear isBusy while unlock is in flight.
        expect(container.read(sessionProvider).isBusy, isTrue);

        unlockGate.complete(
          const SessionStatus(
            authState: SessionAuthState.unlocked,
            accountId: 'acct-1',
            email: 'alice@example.com',
            serverUrl: 'https://vault.example.com',
            online: true,
          ),
        );
        await unlockFuture;
        expect(container.read(sessionProvider).isUnlocked, isTrue);
        expect(container.read(sessionProvider).isBusy, isFalse);
      },
    );

    testWidgets(
      '[#105-6] TotpTile._onTick does not poll invalid secrets every second and recovers when secret changes',
      (tester) async {
        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        );
        fake.onComputeTotp = (secret) async {
          if (secret == 'INVALID_SECRET') {
            throw const FreshWardenException(
              code: FreshWardenErrorCode.invalidInput,
              message: 'Invalid TOTP secret',
            );
          }
          return const TotpCodeDto(
            code: '123456',
            period: 30,
            remainingSecs: 25,
          );
        };
        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(fake)],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });

        await tester.pumpWidget(
          _wrapWithLocale(
            container,
            const TotpTile(totpSecretOrUri: 'INVALID_SECRET'),
          ),
        );
        await tester.pump();
        await tester.pump();
        expect(fake.computeTotpCalls, 1);
        expect(find.text('Invalid TOTP secret'), findsOneWidget);

        // Advance 5 seconds across periodic 1s ticks: must stay at 1 call.
        await tester.pump(const Duration(seconds: 5));
        expect(fake.computeTotpCalls, 1);

        // Switching to a valid secret clears _error and fetches again.
        await tester.pumpWidget(
          _wrapWithLocale(
            container,
            const TotpTile(totpSecretOrUri: 'JBSWY3DPEHPK3PXP'),
          ),
        );
        await tester.pump();
        await tester.pump();
        expect(fake.computeTotpCalls, 2);
        expect(find.text('123 456'), findsOneWidget);
      },
    );

    testWidgets(
      '[#105-6] LoginScreen and LockScreen render all validation and banner messages via AppLocalizations in zh',
      (tester) async {
        tester.view.physicalSize = const Size(1280, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        const zhL10n = AppLocalizations(Locale('zh'));
        final fake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.loggedOut,
          accountId: null,
          email: null,
          serverUrl: null,
        );
        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(fake)],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        await tester.pumpWidget(
          _wrapWithLocale(
            container,
            const LoginScreen(),
            locale: const Locale('zh'),
          ),
        );
        await tester.pumpAndSettle();

        // 1. Self-hosted empty server URL -> localized zh error.
        await tester.tap(find.text(zhL10n.serverSelfHosted));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('login_submit_button')));
        await tester.pumpAndSettle();
        expect(find.text(zhL10n.enterServerUrlError), findsOneWidget);

        // 2. Self-hosted Custom CA PEM clear tooltip -> localized zh tooltip.
        await tester.enterText(
          find.byKey(const Key('login_custom_ca_field')),
          '-----BEGIN CERTIFICATE-----',
        );
        await tester.pumpAndSettle();
        expect(find.byTooltip(zhL10n.clearCaPemTooltip), findsOneWidget);

        // 3. Password login empty email/password -> localized zh error.
        await tester.tap(find.text(zhL10n.serverUs));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('login_submit_button')));
        await tester.pumpAndSettle();
        expect(
          find.text(zhL10n.emailAndMasterPasswordRequiredError),
          findsOneWidget,
        );

        // 4. API Key login empty client ID/secret -> localized zh error.
        await tester.tap(find.text(zhL10n.authMethodApiKey));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('login_submit_button')));
        await tester.pumpAndSettle();
        expect(
          find.text(zhL10n.clientIdAndSecretRequiredError),
          findsOneWidget,
        );

        // 5-7. LockScreen zh strings: empty password, desktop unlock reason,
        // and missing active account.
        final lockFake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.locked,
          accountId: 'acct-1',
        );
        final lockContainer = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(lockFake)],
        );
        addTearDown(() {
          lockContainer.dispose();
          lockFake.dispose();
        });
        await lockContainer.read(sessionProvider.notifier).initialize();
        lockFake.emitEvent(
          const DesktopUnlockRequestedEvent(reason: 'Browser autofill'),
        );

        await tester.pumpWidget(
          _wrapWithLocale(
            lockContainer,
            const LockScreen(),
            locale: const Locale('zh'),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.text(zhL10n.unlockRequestedBanner('Browser autofill')),
          findsOneWidget,
        );

        await tester.tap(find.byKey(const Key('lock_unlock_button')));
        await tester.pumpAndSettle();
        expect(find.text(zhL10n.enterMasterPasswordError), findsOneWidget);

        // Missing active account -> localized zh error.
        final noAccountFake = _HookedFakeBridge(
          initialAuthState: SessionAuthState.locked,
          accountId: null,
          email: null,
        );
        final noAccountContainer = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(noAccountFake)],
        );
        addTearDown(() {
          noAccountContainer.dispose();
          noAccountFake.dispose();
        });
        await noAccountContainer.read(sessionProvider.notifier).initialize();

        await tester.pumpWidget(
          _wrapWithLocale(
            noAccountContainer,
            const LockScreen(),
            locale: const Locale('zh'),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('lock_unlock_button')));
        await tester.pumpAndSettle();
        expect(
          find.text(zhL10n.noActiveAccountToUnlockError),
          findsOneWidget,
        );
      },
    );
  });
}
