import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/auth/lock_screen.dart';
import 'package:freshwarden_app/features/auth/login_screen.dart';
import 'package:freshwarden_app/features/auth/new_device_otp_dialog.dart';
import 'package:freshwarden_app/features/auth/two_factor_dialog.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:freshwarden_app/widgets/offline_banner.dart';
import 'package:material_ui/material_ui.dart';

class _RecordingAuthFakeBridge extends FakeFreshWardenBridge {
  _RecordingAuthFakeBridge({
    super.initialAuthState,
    super.accountId,
    super.email,
    super.serverUrl,
    super.online,
    super.biometricCapability,
  });

  String? lastServerUrl;
  String? lastCustomCaPem;
  String? lastClientId;
  FreshWardenException? nextSyncError;
  FreshWardenException? nextBiometricUnlockError;
  int biometricUnlockCalls = 0;

  @override
  Future<SessionStatus> unlockWithBiometrics({required String accountId}) {
    biometricUnlockCalls++;
    final err = nextBiometricUnlockError;
    if (err != null) {
      nextBiometricUnlockError = null;
      return Future.error(err);
    }
    return super.unlockWithBiometrics(accountId: accountId);
  }

  @override
  Future<SessionStatus> sync() {
    final err = nextSyncError;
    if (err != null) {
      nextSyncError = null;
      return Future.error(err);
    }
    return super.sync();
  }

  @override
  Future<SessionStatus> loginPassword({
    required String serverUrl,
    String? customCaPem,
    required String email,
    required String password,
    TwoFactorSubmission? twoFactor,
    String? newDeviceOtp,
  }) {
    lastServerUrl = serverUrl;
    lastCustomCaPem = customCaPem;
    return super.loginPassword(
      serverUrl: serverUrl,
      customCaPem: customCaPem,
      email: email,
      password: password,
      twoFactor: twoFactor,
      newDeviceOtp: newDeviceOtp,
    );
  }

  @override
  Future<SessionStatus> loginApiKey({
    required String serverUrl,
    String? customCaPem,
    required String clientId,
    required String clientSecret,
  }) {
    lastServerUrl = serverUrl;
    lastCustomCaPem = customCaPem;
    lastClientId = clientId;
    return super.loginApiKey(
      serverUrl: serverUrl,
      customCaPem: customCaPem,
      clientId: clientId,
      clientSecret: clientSecret,
    );
  }
}

void main() {
  group('Auth, Lock Screen, Biometrics, and Offline Banner', () {
    testWidgets('test_login_supports_self_hosted_2fa_and_new_device_otp',
        (tester) async {
      final fakeBridge = _RecordingAuthFakeBridge();
      fakeBridge.setTwoFactorChallenge(
        providers: const [
          TwoFactorProvider.authenticator,
          TwoFactorProvider.email,
        ],
        expectedCode: '123456',
      );
      fakeBridge.setNewDeviceOtpChallenge(
        required: true,
        expectedOtp: '654321',
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(fakeBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(LoginScreen), findsOneWidget);

      // Select Self-hosted / Vaultwarden preset.
      await tester.tap(find.text('Self-hosted'));
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('login_server_url_field')),
        'https://vault.selfhosted.test',
      );
      await tester.enterText(
        find.byKey(const Key('login_custom_ca_field')),
        '-----BEGIN CERTIFICATE-----\nMOCK-CA\n-----END CERTIFICATE-----',
      );
      await tester.enterText(
        find.byKey(const Key('login_email_field')),
        'alice@example.com',
      );
      await tester.enterText(
        find.byKey(const Key('login_password_field')),
        'hunter2-secret-pw',
      );

      final pwField = tester.widget<TextField>(
        find.byKey(const Key('login_password_field')),
      );
      expect(pwField.obscureText, isTrue);
      expect(pwField.enableSuggestions, isFalse);
      expect(pwField.autocorrect, isFalse);

      await tester.ensureVisible(find.byKey(const Key('login_submit_button')));
      await tester.tap(find.byKey(const Key('login_submit_button')));
      await tester.pumpAndSettle();

      // Master password controller must be cleared immediately after submission.
      expect(pwField.controller?.text, isEmpty);

      // 2FA challenge dialog must appear.
      expect(find.byType(TwoFactorDialog), findsOneWidget);
      await tester.enterText(
        find.byKey(const Key('two_factor_code_field')),
        '123456',
      );
      await tester.tap(find.byKey(const Key('two_factor_verify_button')));
      await tester.pumpAndSettle();

      // New-device OTP challenge dialog must appear next.
      expect(find.byType(NewDeviceOtpDialog), findsOneWidget);
      await tester.enterText(
        find.byKey(const Key('new_device_otp_field')),
        '654321',
      );
      await tester.tap(find.byKey(const Key('new_device_otp_verify_button')));
      await tester.pumpAndSettle();

      expect(find.text('FreshWarden — Vault Unlocked'), findsOneWidget);
      expect(fakeBridge.lastServerUrl, 'https://vault.selfhosted.test');
      expect(
        fakeBridge.lastCustomCaPem,
        '-----BEGIN CERTIFICATE-----\nMOCK-CA\n-----END CERTIFICATE-----',
      );
    });

    testWidgets('test_login_supports_api_key_and_clears_secret',
        (tester) async {
      final fakeBridge = _RecordingAuthFakeBridge();

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(fakeBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.text('API Key'));
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('login_client_id_field')),
        'user.client-123',
      );
      await tester.enterText(
        find.byKey(const Key('login_client_secret_field')),
        'super-secret-api-key',
      );

      final secretField = tester.widget<TextField>(
        find.byKey(const Key('login_client_secret_field')),
      );
      expect(secretField.obscureText, isTrue);
      expect(secretField.enableSuggestions, isFalse);
      expect(secretField.autocorrect, isFalse);

      await tester.ensureVisible(find.byKey(const Key('login_submit_button')));
      await tester.tap(find.byKey(const Key('login_submit_button')));
      await tester.pumpAndSettle();

      expect(secretField.controller?.text, isEmpty);
      expect(fakeBridge.lastClientId, 'user.client-123');
      expect(find.text('FreshWarden — Vault Unlocked'), findsOneWidget);
    });

    testWidgets('test_offline_readonly_banner_and_write_guard',
        (tester) async {
      final fakeBridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
        online: false,
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(fakeBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(OfflineBanner), findsOneWidget);
      expect(find.textContaining('Offline Read-Only'), findsOneWidget);
      expect(find.textContaining('writes disabled'), findsOneWidget);

      // Write button must be disabled in offline read-only mode.
      final newItemBtn = tester.widget<ButtonStyleButton>(
        find.byKey(const Key('new_item_button')),
      );
      expect(newItemBtn.onPressed, isNull);

      // Browsing and viewing items still works offline.
      await tester.tap(find.text('GitHub'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('reveal_password_button')), findsOneWidget);
      expect(find.text('alice@example.com'), findsAtLeastNWidgets(1));
    });

    testWidgets('test_locked_event_clears_state_and_returns_to_lock_screen',
        (tester) async {
      final fakeBridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(fakeBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      // Select GitHub item and reveal its password in the unlocked UI.
      await tester.tap(find.text('GitHub'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('reveal_password_button')));
      await tester.pumpAndSettle();

      expect(find.text('gh-super-secret-password'), findsOneWidget);

      // Trigger lock event from agent/bridge.
      fakeBridge.emitEvent(const VaultUiEvent.locked());
      await tester.pumpAndSettle();

      // Secret must be gone from widget tree and state, and LockScreen shown.
      expect(find.text('gh-super-secret-password'), findsNothing);
      expect(find.byType(LockScreen), findsOneWidget);

      final container = ProviderScope.containerOf(
        tester.element(find.byType(FreshWardenApp)),
      );
      expect(container.read(vaultProvider).items, isEmpty);
      expect(container.read(vaultProvider).selectedItem, isNull);
    });

    testWidgets('test_linux_biometric_shows_software_gated_notice',
        (tester) async {
      // 1. When biometrics are available (softwareGated) but disabled by user,
      // button is hidden and master password field has default focus.
      final disabledBioBridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.locked,
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: false,
          assurance: BiometricAssurance.softwareGated,
          notice:
              'Linux biometric unlock uses local fprintd/Polkit gating and is not hardware-bound.',
        ),
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(disabledBioBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(LockScreen), findsOneWidget);
      expect(
        find.byKey(const Key('biometric_unlock_button')),
        findsNothing,
      );

      final disabledPwField = tester.widget<TextField>(
        find.byKey(const Key('lock_password_field')),
      );
      expect(disabledPwField.obscureText, isTrue);
      expect(disabledPwField.enableSuggestions, isFalse);
      expect(disabledPwField.autocorrect, isFalse);
      expect(disabledPwField.focusNode?.hasFocus, isTrue);

      // 2. When enabled by user on Linux (softwareGated), button is shown,
      // master password field still holds default focus, and software-gated
      // security notice is prominently displayed.
      final enabledBioBridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.locked,
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.softwareGated,
          notice:
              'Linux biometric unlock uses local fprintd/Polkit gating and is not hardware-bound.',
        ),
      );

      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('enabled_bio_app'),
          overrides: [
            bridgeProvider.overrideWithValue(enabledBioBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(LockScreen), findsOneWidget);
      final enabledPwField = tester.widget<TextField>(
        find.byKey(const Key('lock_password_field')),
      );
      expect(enabledPwField.focusNode?.hasFocus, isTrue);

      expect(
        find.byKey(const Key('biometric_unlock_button')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('biometric_software_gated_notice')),
        findsOneWidget,
      );
      expect(find.textContaining('software-gated'), findsOneWidget);

      await tester.tap(find.byKey(const Key('biometric_unlock_button')));
      await tester.pumpAndSettle();
      expect(find.text('FreshWarden — Vault Unlocked'), findsOneWidget);
    });

    testWidgets('test_eu_preset_and_lock_screen_password_unlock_hygiene',
        (tester) async {
      final fakeBridge = _RecordingAuthFakeBridge();

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(fakeBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.text('EU'));
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byKey(const Key('login_email_field')),
        'alice@example.eu',
      );
      await tester.enterText(
        find.byKey(const Key('login_password_field')),
        'correct-horse-battery-staple',
      );
      await tester.ensureVisible(find.byKey(const Key('login_submit_button')));
      await tester.tap(find.byKey(const Key('login_submit_button')));
      await tester.pumpAndSettle();

      expect(fakeBridge.lastServerUrl, 'https://vault.bitwarden.eu');
      expect(find.text('FreshWarden — Vault Unlocked'), findsOneWidget);

      // Lock the vault via UI lock button.
      await tester.tap(find.byKey(const Key('lock_vault_button')));
      await tester.pumpAndSettle();
      expect(find.byType(LockScreen), findsOneWidget);

      // Wrong password clears controller immediately and shows error.
      await tester.enterText(
        find.byKey(const Key('lock_password_field')),
        'wrong-password',
      );
      final lockPwField = tester.widget<TextField>(
        find.byKey(const Key('lock_password_field')),
      );
      expect(lockPwField.autocorrect, isFalse);
      expect(lockPwField.enableSuggestions, isFalse);
      expect(lockPwField.enableIMEPersonalizedLearning, isFalse);
      await tester.tap(find.byKey(const Key('lock_unlock_button')));
      await tester.pumpAndSettle();

      expect(lockPwField.controller?.text, isEmpty);
      expect(find.text('Invalid master password'), findsOneWidget);
      expect(find.byType(LockScreen), findsOneWidget);

      // Correct password unlocks.
      await tester.enterText(
        find.byKey(const Key('lock_password_field')),
        'correct-horse-battery-staple',
      );
      await tester.tap(find.byKey(const Key('lock_unlock_button')));
      await tester.pumpAndSettle();

      expect(lockPwField.controller?.text, isEmpty);
      expect(find.text('FreshWarden — Vault Unlocked'), findsOneWidget);
    });

    testWidgets('hardware_bound_biometrics_omits_software_gated_notice',
        (tester) async {
      final hardwareBridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.locked,
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.hardwareBound,
        ),
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(hardwareBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(
        find.byKey(const Key('biometric_unlock_button')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('biometric_software_gated_notice')),
        findsNothing,
      );
    });

    testWidgets(
        'test_retry_sync_hidden_when_locked_or_logged_out_and_catches_errors',
        (tester) async {
      // 1. Offline on LoginScreen -> OfflineBanner hidden (only shown after unlock).
      final loggedOutOfflineBridge = FakeFreshWardenBridge(
        initialAuthState: SessionAuthState.loggedOut,
        online: false,
      );

      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('offline_logged_out'),
          overrides: [
            bridgeProvider.overrideWithValue(loggedOutOfflineBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(LoginScreen), findsOneWidget);
      expect(find.byType(OfflineBanner), findsNothing);
      expect(find.text('Offline Read-Only Mode'), findsNothing);
      expect(find.text('Retry Sync'), findsNothing);

      // 2. Offline on LockScreen -> OfflineBanner hidden (only shown after unlock).
      final lockedOfflineBridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.locked,
        online: false,
      );

      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('offline_locked'),
          overrides: [
            bridgeProvider.overrideWithValue(lockedOfflineBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(LockScreen), findsOneWidget);
      expect(find.byType(OfflineBanner), findsNothing);
      expect(find.text('Offline Read-Only Mode'), findsNothing);
      expect(find.text('Retry Sync'), findsNothing);

      // 3. Offline when unlocked -> Retry Sync visible and catches FreshWardenException cleanly.
      final unlockedOfflineBridge = _RecordingAuthFakeBridge(
        initialAuthState: SessionAuthState.unlocked,
        accountId: 'acct-1',
        email: 'alice@example.com',
        serverUrl: 'https://vault.example.com',
        online: false,
      );

      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('offline_unlocked'),
          overrides: [
            bridgeProvider.overrideWithValue(unlockedOfflineBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(OfflineBanner), findsOneWidget);
      expect(
        find.byKey(const Key('offline_retry_sync_button')),
        findsOneWidget,
      );

      unlockedOfflineBridge.nextSyncError = const FreshWardenException(
        code: FreshWardenErrorCode.internal,
        message: 'Transient server failure',
      );
      await tester.tap(find.byKey(const Key('offline_retry_sync_button')));
      await tester.pumpAndSettle();

      // Exception must be caught cleanly (no unhandled widget/test exception)
      // and recorded in sessionProvider.error.
      final container = ProviderScope.containerOf(
        tester.element(find.byType(FreshWardenApp)),
      );
      expect(
        container.read(sessionProvider).error?.code,
        FreshWardenErrorCode.internal,
      );

      // Also verify AppBar Sync button catches FreshWardenException cleanly.
      unlockedOfflineBridge.nextSyncError = const FreshWardenException(
        code: FreshWardenErrorCode.internal,
        message: 'AppBar sync failure',
      );
      await tester.tap(find.byKey(const Key('sync_vault_button')));
      await tester.pumpAndSettle();
      expect(
        container.read(sessionProvider).error?.message,
        'AppBar sync failure',
      );

      // When back online, Retry Sync succeeds and hides OfflineBanner.
      unlockedOfflineBridge.setOffline(false);
      await tester.tap(find.byKey(const Key('offline_retry_sync_button')));
      await tester.pumpAndSettle();
      expect(find.text('Retry Sync'), findsNothing);
      expect(container.read(sessionProvider).online, isTrue);
    });

    testWidgets(
        'auto-prompt unlocks once on startup lock when opted in and never loops on cancel',
        (tester) async {
      final storage = InMemorySettingsStorage();
      await storage.write({'autoPromptSystemAuthOnLock': true});

      final unlockBridge = _RecordingAuthFakeBridge(
        initialAuthState: SessionAuthState.locked,
        accountId: 'acct-1',
        email: 'alice@example.com',
        serverUrl: 'https://vault.example.com',
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.softwareGated,
          notice: 'Polkit system auth available.',
        ),
      );
      addTearDown(unlockBridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('auto_prompt_success'),
          overrides: [
            bridgeProvider.overrideWithValue(unlockBridge),
            settingsStorageProvider.overrideWithValue(storage),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(unlockBridge.biometricUnlockCalls, 1);
      expect(find.text('FreshWarden — Vault Unlocked'), findsOneWidget);

      // Cancelled/failed auto-prompt must stay on LockScreen and not re-prompt.
      final cancelBridge = _RecordingAuthFakeBridge(
        initialAuthState: SessionAuthState.locked,
        accountId: 'acct-1',
        email: 'alice@example.com',
        serverUrl: 'https://vault.example.com',
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.softwareGated,
          notice: 'Polkit system auth available.',
        ),
      )..nextBiometricUnlockError = const FreshWardenException(
          code: FreshWardenErrorCode.platformUnavailable,
          message: 'System authentication was cancelled or not approved.',
        );
      addTearDown(cancelBridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('auto_prompt_cancel'),
          overrides: [
            bridgeProvider.overrideWithValue(cancelBridge),
            settingsStorageProvider.overrideWithValue(storage),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(cancelBridge.biometricUnlockCalls, 1);
      expect(find.byType(LockScreen), findsOneWidget);
      expect(find.byKey(const Key('lock_password_field')), findsOneWidget);
    });

    testWidgets(
        'manual lock suppresses immediate prompt; paused->resumed triggers once; inactive->resumed does not',
        (tester) async {
      final storage = InMemorySettingsStorage();
      await storage.write({'autoPromptSystemAuthOnLock': true});

      final bridge = _RecordingAuthFakeBridge(
        initialAuthState: SessionAuthState.unlocked,
        accountId: 'acct-1',
        email: 'alice@example.com',
        serverUrl: 'https://vault.example.com',
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.hardwareBound,
        ),
      );
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(storage),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      final container = ProviderScope.containerOf(
        tester.element(find.byType(FreshWardenApp)),
      );
      await container.read(sessionProvider.notifier).lock(manual: true);
      await tester.pumpAndSettle();

      expect(find.byType(LockScreen), findsOneWidget);
      expect(bridge.biometricUnlockCalls, 0);

      // inactive -> resumed (e.g. dismissing OS auth dialog) must NOT trigger.
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(bridge.biometricUnlockCalls, 0);

      // Full background cycle (inactive -> hidden -> paused -> hidden -> inactive -> resumed) triggers once.
      bridge.nextBiometricUnlockError = const FreshWardenException(
        code: FreshWardenErrorCode.platformUnavailable,
        message: 'Cancelled',
      );
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(bridge.biometricUnlockCalls, 1);
      expect(find.byType(LockScreen), findsOneWidget);
    });

    testWidgets('logged out state never triggers system auth auto-prompt',
        (tester) async {
      final storage = InMemorySettingsStorage();
      await storage.write({'autoPromptSystemAuthOnLock': true});

      final bridge = _RecordingAuthFakeBridge(
        initialAuthState: SessionAuthState.loggedOut,
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.hardwareBound,
        ),
      );
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(storage),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(LoginScreen), findsOneWidget);
      expect(bridge.biometricUnlockCalls, 0);
    });
  });
}
