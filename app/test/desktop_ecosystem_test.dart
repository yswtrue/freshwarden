import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/desktop_notification.dart';
import 'package:freshwarden_app/features/desktop/passkey_uv_dialog.dart';
import 'package:freshwarden_app/features/desktop/settings_screen.dart';
import 'package:freshwarden_app/features/desktop/ssh_approval_dialog.dart';
import 'package:freshwarden_app/features/desktop/tray_controller.dart';
import 'package:freshwarden_app/features/desktop/window_lifecycle.dart';
import 'package:freshwarden_app/features/vault/sidebar_nav.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:material_ui/material_ui.dart';

class _SpyNotificationHost implements DesktopNotificationHost {
  final List<({String title, String body, bool urgent, String? action})> calls =
      [];
  int dismissCalls = 0;

  @override
  Future<void> showNotification({
    required String title,
    required String body,
    bool urgent = false,
    String? action,
  }) async {
    calls.add((title: title, body: body, urgent: urgent, action: action));
  }

  @override
  Future<void> dismissNotifications() async {
    dismissCalls++;
  }
}

class _FakePermissionHost implements DesktopPermissionHost {
  _FakePermissionHost({required this.trusted});

  bool? trusted;
  int openCalls = 0;
  bool? lastPrompt;

  @override
  Future<bool?> getAccessibilityTrusted() async => trusted;

  @override
  Future<void> openAccessibilitySettings({bool prompt = true}) async {
    openCalls++;
    lastPrompt = prompt;
  }
}

class _SpyWindowHost implements DesktopWindowHost {
  int showCalls = 0;
  int urgentShowCalls = 0;
  int hideCalls = 0;
  int focusCalls = 0;
  bool visible = false;
  final List<VoidCallback> _closeListeners = [];

  @override
  Future<void> ensureInitialized() async {}

  @override
  Future<void> setPreventClose(bool preventClose) async {}

  @override
  Future<void> showWindow({bool urgent = false}) async {
    showCalls++;
    if (urgent) urgentShowCalls++;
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

  @override
  Future<void> dispose() async {
    _closeListeners.clear();
  }
}

class _NoopTrayHost implements TrayHost {
  @override
  Future<void> setIcon(String iconPath) async {}

  @override
  Future<void> setToolTip(String toolTip) async {}

  @override
  Future<void> setContextMenu(List<TrayMenuEntry> entries) async {}

  @override
  void setCallbacks({
    VoidCallback? onTrayIconClick,
    ValueChanged<String>? onMenuItemClick,
  }) {}

  @override
  Future<void> dispose() async {}
}

class _NoopHotkeyHost implements HotkeyHost {
  @override
  Future<void> ensureInitialized() async {}

  @override
  Future<void> registerHotkey(String accelerator, VoidCallback onPressed) async {}

  @override
  Future<void> unregisterAll() async {}

  @override
  Future<void> dispose() async {}
}

class _NoopExitHost implements ProcessExitHost {
  @override
  void exitUiProcess([int code = 0]) {}
}

void main() {
  Future<void> setDesktopViewport(WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });
  }

  group('M3 Task 4 — Desktop Ecosystem', () {
    testWidgets('test_ssh_approval_dialog_allows_once_grace_and_denies',
        (tester) async {
      await setDesktopViewport(tester);
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final windowHost = _SpyWindowHost();
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: FreshWardenApp(
            windowHost: windowHost,
            trayHost: _NoopTrayHost(),
            hotkeyHost: _NoopHotkeyHost(),
            processExitHost: _NoopExitHost(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // 1. Allow once (also warns for user: host prefix).
      bridge.emitEvent(
        const VaultUiEvent.sshApprovalRequested(
          requestId: 'ssh-req-1',
          keyName: 'Prod Bastion Ed25519',
          host: 'user:deploy',
        ),
      );
      await tester.pumpAndSettle();

      expect(windowHost.showCalls, greaterThanOrEqualTo(1));
      expect(windowHost.focusCalls, greaterThanOrEqualTo(1));
      expect(find.byType(SshApprovalDialog), findsOneWidget);
      expect(
        find.descendant(
          of: find.byType(SshApprovalDialog),
          matching: find.textContaining('Prod Bastion Ed25519'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: find.byType(SshApprovalDialog),
          matching: find.textContaining('user:deploy'),
        ),
        findsWidgets,
      );
      expect(find.byKey(const Key('ssh_approval_host_warning')), findsOneWidget);

      await tester.tap(find.byKey(const Key('ssh_approval_allow_once_button')));
      await tester.pumpAndSettle();
      expect(find.byType(SshApprovalDialog), findsNothing);
      expect(
        bridge.sshApprovalResponses.last,
        (
          requestId: 'ssh-req-1',
          approved: true,
          graceSeconds: 0,
          untilLock: false,
        ),
      );

      // 2. Allow 5 min (warns for unknown host).
      bridge.emitEvent(
        const VaultUiEvent.sshApprovalRequested(
          requestId: 'ssh-req-2',
          keyName: 'CI Key',
          host: 'unknown',
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('ssh_approval_host_warning')), findsOneWidget);

      await tester.tap(find.byKey(const Key('ssh_approval_allow_grace_button')));
      await tester.pumpAndSettle();
      expect(
        bridge.sshApprovalResponses.last,
        (
          requestId: 'ssh-req-2',
          approved: true,
          graceSeconds: 300,
          untilLock: false,
        ),
      );

      // 3. Deny.
      bridge.emitEvent(
        const VaultUiEvent.sshApprovalRequested(
          requestId: 'ssh-req-3',
          keyName: 'GitHub SSH',
          host: 'sshsig:git',
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('ssh_approval_host_warning')), findsNothing);

      await tester.tap(find.byKey(const Key('ssh_approval_deny_button')));
      await tester.pumpAndSettle();
      expect(
        bridge.sshApprovalResponses.last,
        (
          requestId: 'ssh-req-3',
          approved: false,
          graceSeconds: 0,
          untilLock: false,
        ),
      );

      // 4. Allow until locked.
      bridge.emitEvent(
        const VaultUiEvent.sshApprovalRequested(
          requestId: 'ssh-req-4',
          keyName: 'Deploy Key',
          host: 'sshsig:git',
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(
        find.byKey(const Key('ssh_approval_allow_until_lock_button')),
      );
      await tester.pumpAndSettle();
      expect(find.byType(SshApprovalDialog), findsNothing);
      expect(
        bridge.sshApprovalResponses.last,
        (
          requestId: 'ssh-req-4',
          approved: true,
          graceSeconds: 0,
          untilLock: true,
        ),
      );

      // 4. Vault lock auto-dismisses open approval dialog.
      bridge.emitEvent(
        const VaultUiEvent.sshApprovalRequested(
          requestId: 'ssh-req-4',
          keyName: 'Prod Bastion Ed25519',
          host: 'sshsig:git',
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(SshApprovalDialog), findsOneWidget);

      bridge.emitEvent(const VaultUiEvent.locked());
      await tester.pumpAndSettle();
      expect(find.byType(SshApprovalDialog), findsNothing);
      expect(find.text('FreshWarden — Locked'), findsOneWidget);
    });

    testWidgets('test_passkey_uv_dialog_forwards_approval_and_blocks_without_uv',
        (tester) async {
      await setDesktopViewport(tester);
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: false,
          assurance: BiometricAssurance.hardwareBound,
        ),
      );
      final windowHost = _SpyWindowHost();
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: FreshWardenApp(
            windowHost: windowHost,
            trayHost: _NoopTrayHost(),
            hotkeyHost: _NoopHotkeyHost(),
            processExitHost: _NoopExitHost(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Path A: Biometrics disabled & uvRequired=true -> shows master password fallback;
      // wrong password keeps dialog open with inline error, right password approves.
      bridge.passkeyUvExpectedMasterPassword = 'secret-master-pw';
      bridge.emitEvent(
        const VaultUiEvent.passkeyUvRequested(
          requestId: 'pk-uv-1',
          rpId: 'github.com',
          origin: 'https://github.com',
          action: 'assert',
          uvRequired: true,
        ),
      );
      await tester.pumpAndSettle();

      expect(windowHost.showCalls, greaterThanOrEqualTo(1));
      expect(windowHost.focusCalls, greaterThanOrEqualTo(1));
      expect(find.textContaining('github.com'), findsWidgets);
      expect(find.textContaining('https://github.com'), findsOneWidget);
      expect(find.textContaining('assert'), findsWidgets);
      expect(find.byKey(const Key('passkey_uv_unavailable_notice')), findsOneWidget);
      expect(
        find.byKey(const Key('passkey_uv_continue_without_uv_button')),
        findsNothing,
      );
      expect(bridge.passkeyUvResponses, isEmpty);

      await tester.enterText(
        find.byKey(const Key('passkey_uv_master_password_field')),
        'wrong-pw',
      );
      await tester.tap(find.byKey(const Key('passkey_uv_master_password_button')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('passkey_uv_error_text')), findsOneWidget);
      expect(find.textContaining('Incorrect master password'), findsOneWidget);
      expect(bridge.passkeyUvResponses, isEmpty);

      await tester.enterText(
        find.byKey(const Key('passkey_uv_master_password_field')),
        'secret-master-pw',
      );
      await tester.tap(find.byKey(const Key('passkey_uv_master_password_button')));
      await tester.pumpAndSettle();
      expect(
        bridge.passkeyUvResponses.last,
        (requestId: 'pk-uv-1', approved: true, uvVerified: true),
      );
      expect(bridge.passkeyUvMasterPasswords.last, 'secret-master-pw');

      // Path A2: uvRequired=false persistent attach confirmation sends approved=true, uvVerified=false.
      bridge.emitEvent(
        const VaultUiEvent.passkeyUvRequested(
          requestId: 'pk-uv-1b',
          rpId: 'gitlab.com',
          origin: 'https://gitlab.com',
          action: 'create',
          userName: 'alice@gitlab.com',
          persistMode: 'attach_existing',
          targetItemName: 'GitLab Work',
          uvRequired: false,
        ),
      );
      await tester.pumpAndSettle();
      expect(find.textContaining('alice@gitlab.com'), findsOneWidget);
      expect(find.textContaining('GitLab Work'), findsOneWidget);
      expect(find.byKey(const Key('passkey_uv_save_confirm_notice')), findsOneWidget);
      await tester.tap(find.byKey(const Key('passkey_uv_confirm_save_button')));
      await tester.pumpAndSettle();
      expect(
        bridge.passkeyUvResponses.last,
        (requestId: 'pk-uv-1b', approved: true, uvVerified: false),
      );

      // Path B: Deny never sends uvVerified: true.
      bridge.emitEvent(
        const VaultUiEvent.passkeyUvRequested(
          requestId: 'pk-uv-2',
          rpId: 'example.com',
          origin: 'https://example.com',
          action: 'create',
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('passkey_uv_deny_button')));
      await tester.pumpAndSettle();
      expect(
        bridge.passkeyUvResponses.last,
        (requestId: 'pk-uv-2', approved: false, uvVerified: false),
      );

      // Path C: Biometrics enabled -> failed OS auth blocks approval; can also toggle master password fallback; success approves.
      bridge.setBiometricCapability(
        const BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.hardwareBound,
        ),
      );
      bridge.setBiometricAuthResult(false);
      bridge.emitEvent(
        const VaultUiEvent.passkeyUvRequested(
          requestId: 'pk-uv-3',
          rpId: 'bank.example',
          origin: 'https://bank.example',
          action: 'assert',
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('passkey_uv_use_password_toggle')), findsOneWidget);

      await tester.tap(find.byKey(const Key('passkey_uv_biometric_button')));
      await tester.pumpAndSettle();
      expect(
        bridge.passkeyUvResponses.where((r) => r.requestId == 'pk-uv-3'),
        isEmpty,
      );
      expect(find.textContaining('verification failed'), findsOneWidget);

      bridge.setBiometricAuthResult(true);
      await tester.tap(find.byKey(const Key('passkey_uv_biometric_button')));
      await tester.pumpAndSettle();
      expect(
        bridge.passkeyUvResponses.last,
        (requestId: 'pk-uv-3', approved: true, uvVerified: true),
      );
    });

    testWidgets('test_desktop_unlock_requested_shows_window_and_prompts_unlock',
        (tester) async {
      await setDesktopViewport(tester);
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.locked,
      );
      final windowHost = _SpyWindowHost();
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: FreshWardenApp(
            windowHost: windowHost,
            trayHost: _NoopTrayHost(),
            hotkeyHost: _NoopHotkeyHost(),
            processExitHost: _NoopExitHost(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      bridge.emitEvent(
        const VaultUiEvent.desktopUnlockRequested(
          reason: 'Browser extension requested unlock for github.com',
        ),
      );
      await tester.pumpAndSettle();

      expect(windowHost.showCalls, greaterThanOrEqualTo(1));
      expect(windowHost.focusCalls, greaterThanOrEqualTo(1));
      expect(find.text('FreshWarden — Locked'), findsOneWidget);
      expect(find.byKey(const Key('lock_desktop_unlock_reason')), findsOneWidget);
      expect(
        find.textContaining('Browser extension requested unlock for github.com'),
        findsOneWidget,
      );
    });

    testWidgets('test_settings_shows_ssh_agent_status_and_fallback_notice',
        (tester) async {
      await setDesktopViewport(tester);
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      bridge.setSshAgentStatus(
        const SshAgentStatusDto(
          running: true,
          socketPath: '/run/user/1000/freshwarden/ssh-fallback.sock',
          usingFallback: true,
          keyCount: 3,
          notice:
              'Another SSH agent already owns the default socket; using fallback endpoint.',
        ),
      );
      addTearDown(bridge.dispose);

      String? copiedText;
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async {
          if (call.method == 'Clipboard.setData') {
            final args = call.arguments as Map<Object?, Object?>;
            copiedText = args['text'] as String?;
          }
          return null;
        },
      );
      addTearDown(() {
        tester.binding.defaultBinaryMessenger
            .setMockMethodCallHandler(SystemChannels.platform, null);
      });

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: const MaterialApp(
            home: SettingsScreen(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.textContaining('Running'), findsOneWidget);
      expect(
        find.textContaining('/run/user/1000/freshwarden/ssh-fallback.sock'),
        findsOneWidget,
      );
      expect(find.textContaining('3'), findsWidgets);
      expect(find.byKey(const Key('settings_ssh_fallback_notice')), findsOneWidget);
      expect(
        find.textContaining('using fallback endpoint'),
        findsOneWidget,
      );

      final copyButton = find.byKey(const Key('settings_ssh_copy_socket_button'));
      await tester.ensureVisible(copyButton);
      await tester.tap(copyButton);
      await tester.pumpAndSettle();
      expect(copiedText, '/run/user/1000/freshwarden/ssh-fallback.sock');
    });

    testWidgets('test_unknown_encryption_profile_tooltip_is_not_legacy_v1',
        (tester) async {
      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(
            body: EncryptionProfileBadge(profile: EncryptionProfile.unknown),
          ),
        ),
      );

      final tooltip = tester.widget<Tooltip>(find.byType(Tooltip));
      expect(tooltip.message, 'Unknown encryption profile');
      expect(tooltip.message, isNot(contains('Legacy v1')));
    });

    testWidgets(
        'overlapping SSH and Passkey UV requests show one dialog at a time in FIFO order',
        (tester) async {
      await setDesktopViewport(tester);
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: false,
          assurance: BiometricAssurance.hardwareBound,
        ),
      );
      final windowHost = _SpyWindowHost();
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: FreshWardenApp(
            windowHost: windowHost,
            trayHost: _NoopTrayHost(),
            hotkeyHost: _NoopHotkeyHost(),
            processExitHost: _NoopExitHost(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Emit SSH request, Passkey UV request, and duplicate SSH request back-to-back.
      bridge.emitEvent(
        const VaultUiEvent.sshApprovalRequested(
          requestId: 'fifo-ssh-1',
          keyName: 'First Key',
          host: 'sshsig:git',
        ),
      );
      bridge.emitEvent(
        const VaultUiEvent.passkeyUvRequested(
          requestId: 'fifo-uv-1',
          rpId: 'second.example',
          origin: 'https://second.example',
          action: 'assert',
        ),
      );
      bridge.emitEvent(
        const VaultUiEvent.sshApprovalRequested(
          requestId: 'fifo-ssh-1',
          keyName: 'First Key',
          host: 'sshsig:git',
        ),
      );
      await tester.pumpAndSettle();

      // Only the first (SSH) dialog is visible.
      expect(find.byType(SshApprovalDialog), findsOneWidget);
      expect(find.byType(PasskeyUvDialog), findsNothing);
      expect(
        find.descendant(
          of: find.byType(SshApprovalDialog),
          matching: find.textContaining('First Key'),
        ),
        findsOneWidget,
      );

      // Resolve SSH -> Passkey UV appears next.
      await tester.tap(find.byKey(const Key('ssh_approval_allow_once_button')));
      await tester.pumpAndSettle();

      expect(find.byType(SshApprovalDialog), findsNothing);
      expect(find.byType(PasskeyUvDialog), findsOneWidget);
      expect(
        find.descendant(
          of: find.byType(PasskeyUvDialog),
          matching: find.textContaining('second.example'),
        ),
        findsWidgets,
      );

      // Resolve Passkey UV -> queue is drained (duplicate SSH was ignored).
      await tester.tap(find.byKey(const Key('passkey_uv_deny_button')));
      await tester.pumpAndSettle();

      expect(find.byType(SshApprovalDialog), findsNothing);
      expect(find.byType(PasskeyUvDialog), findsNothing);
      expect(bridge.sshApprovalResponses.length, 1);
      expect(bridge.passkeyUvResponses.length, 1);
    });

    testWidgets(
        'repeated DesktopUnlockRequested while logged out does not stack dialogs and clears on unlock',
        (tester) async {
      await setDesktopViewport(tester);
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.loggedOut,
      );
      final windowHost = _SpyWindowHost();
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: FreshWardenApp(
            windowHost: windowHost,
            trayHost: _NoopTrayHost(),
            hotkeyHost: _NoopHotkeyHost(),
            processExitHost: _NoopExitHost(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      bridge.emitEvent(
        const VaultUiEvent.desktopUnlockRequested(reason: 'First request'),
      );
      bridge.emitEvent(
        const VaultUiEvent.desktopUnlockRequested(reason: 'Second request'),
      );
      await tester.pumpAndSettle();

      expect(find.text('Unlock Requested'), findsOneWidget);
      expect(find.textContaining('First request'), findsOneWidget);
      expect(find.textContaining('Second request'), findsNothing);

      // Signing in (loggedOut -> unlocked) dismisses the dialog automatically.
      final container = ProviderScope.containerOf(
        tester.element(find.byType(FreshWardenApp)),
      );
      await container.read(sessionProvider.notifier).loginPassword(
            serverUrl: 'https://vault.example.com',
            email: 'alice@example.com',
            password: 'correct-horse-battery-staple',
          );
      await tester.pumpAndSettle();

      expect(find.text('Unlock Requested'), findsNothing);
      expect(find.text('FreshWarden — Locked'), findsNothing);
    });

    testWidgets(
        'DesktopUnlockRequested while locked raises window, prompts system auth even without autoPromptSetting or resumed lifecycle, and dismisses notifications on unlock',
        (tester) async {
      await setDesktopViewport(tester);
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.locked,
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.softwareGated,
          notice: 'Polkit available.',
        ),
      );
      final windowHost = _SpyWindowHost();
      final notificationHost = _SpyNotificationHost();
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: FreshWardenApp(
            windowHost: windowHost,
            trayHost: _NoopTrayHost(),
            hotkeyHost: _NoopHotkeyHost(),
            processExitHost: _NoopExitHost(),
            notificationHost: notificationHost,
          ),
        ),
      );
      await tester.pumpAndSettle();

      // Simulate unfocused/inactive window on Wayland with autoPromptSystemAuthOnLock == false.
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      bridge.emitEvent(
        const VaultUiEvent.desktopUnlockRequested(
          reason: 'SSH agent requested vault unlock',
        ),
      );
      await tester.pumpAndSettle();

      expect(windowHost.showCalls, greaterThanOrEqualTo(1));
      expect(notificationHost.calls.length, 1);
      expect(notificationHost.dismissCalls, 1);
      expect(find.text('FreshWarden — Vault Unlocked'), findsOneWidget);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    });

    testWidgets(
        'lock transition clears queued approval requests so none appear after unlocking again',
        (tester) async {
      await setDesktopViewport(tester);
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final windowHost = _SpyWindowHost();
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
          child: FreshWardenApp(
            windowHost: windowHost,
            trayHost: _NoopTrayHost(),
            hotkeyHost: _NoopHotkeyHost(),
            processExitHost: _NoopExitHost(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      bridge.emitEvent(
        const VaultUiEvent.sshApprovalRequested(
          requestId: 'stale-ssh-1',
          keyName: 'Active Key',
          host: 'sshsig:git',
        ),
      );
      bridge.emitEvent(
        const VaultUiEvent.passkeyUvRequested(
          requestId: 'stale-uv-2',
          rpId: 'queued.example',
          origin: 'https://queued.example',
          action: 'assert',
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byType(SshApprovalDialog), findsOneWidget);
      expect(find.byType(PasskeyUvDialog), findsNothing);

      // Lock dismisses active dialog and clears queued Passkey UV.
      bridge.emitEvent(const VaultUiEvent.locked());
      await tester.pumpAndSettle();
      expect(find.byType(SshApprovalDialog), findsNothing);
      expect(find.byType(PasskeyUvDialog), findsNothing);
      expect(find.text('FreshWarden — Locked'), findsOneWidget);

      // Unlocking again must NOT resurrect the stale queued Passkey UV dialog.
      bridge.emitEvent(const VaultUiEvent.unlocked());
      await tester.pumpAndSettle();
      expect(find.byType(SshApprovalDialog), findsNothing);
      expect(find.byType(PasskeyUvDialog), findsNothing);

      // A new request in the new unlocked session displays cleanly.
      bridge.emitEvent(
        const VaultUiEvent.sshApprovalRequested(
          requestId: 'stale-ssh-1',
          keyName: 'Reused ID Key',
          host: 'sshsig:git',
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(SshApprovalDialog), findsOneWidget);
      expect(
        find.descendant(
          of: find.byType(SshApprovalDialog),
          matching: find.textContaining('Reused ID Key'),
        ),
        findsOneWidget,
      );
    });

    testWidgets(
      'repeated desktop unlock requests re-trigger urgent focus and notification',
      (tester) async {
        await setDesktopViewport(tester);
        final bridge = FakeFreshWardenBridge.seeded(
          initialAuthState: SessionAuthState.locked,
        );
        final windowHost = _SpyWindowHost();
        final notifHost = _SpyNotificationHost();
        addTearDown(bridge.dispose);

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              bridgeProvider.overrideWithValue(bridge),
              settingsStorageProvider
                  .overrideWithValue(InMemorySettingsStorage()),
            ],
            child: FreshWardenApp(
              windowHost: windowHost,
              trayHost: _NoopTrayHost(),
              hotkeyHost: _NoopHotkeyHost(),
              processExitHost: _NoopExitHost(),
              notificationHost: notifHost,
              forceMobileMode: false,
            ),
          ),
        );
        await tester.pumpAndSettle();

        bridge.emitEvent(
          const VaultUiEvent.desktopUnlockRequested(
            reason: 'Browser autofill requested unlock',
          ),
        );
        await tester.pumpAndSettle();

        expect(windowHost.urgentShowCalls, 1);
        expect(notifHost.calls, hasLength(1));
        expect(notifHost.calls.single.urgent, isTrue);
        expect(notifHost.calls.single.body, contains('Browser autofill'));

        // Same reason arriving again must STILL raise window and notify.
        bridge.emitEvent(
          const VaultUiEvent.desktopUnlockRequested(
            reason: 'Browser autofill requested unlock',
          ),
        );
        await tester.pumpAndSettle();

        expect(windowHost.urgentShowCalls, 2);
        expect(notifHost.calls, hasLength(2));
        expect(notifHost.calls.last.urgent, isTrue);
      },
    );

    testWidgets(
      'SSH approval request triggers urgent focus and non-secret notification',
      (tester) async {
        await setDesktopViewport(tester);
        final bridge = FakeFreshWardenBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        final windowHost = _SpyWindowHost();
        final notifHost = _SpyNotificationHost();
        addTearDown(bridge.dispose);

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              bridgeProvider.overrideWithValue(bridge),
              settingsStorageProvider
                  .overrideWithValue(InMemorySettingsStorage()),
            ],
            child: FreshWardenApp(
              windowHost: windowHost,
              trayHost: _NoopTrayHost(),
              hotkeyHost: _NoopHotkeyHost(),
              processExitHost: _NoopExitHost(),
              notificationHost: notifHost,
              forceMobileMode: false,
            ),
          ),
        );
        await tester.pumpAndSettle();

        bridge.emitEvent(
          const VaultUiEvent.sshApprovalRequested(
            requestId: 'ssh-notif-1',
            keyName: 'Work Laptop Key',
            host: 'github.com',
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byType(SshApprovalDialog), findsOneWidget);
        expect(windowHost.urgentShowCalls, 1);
        expect(notifHost.calls, hasLength(1));
        expect(notifHost.calls.single.urgent, isTrue);
        expect(notifHost.calls.single.body, contains('Work Laptop Key'));
        expect(notifHost.calls.single.body, contains('github.com'));
      },
    );

    test(
      'macOS NativeDesktopNotificationHost invokes desktop_native channel and falls back on MissingPluginException',
      () async {
        const channel = MethodChannel('com.freshwarden/desktop_native_test');
        final recorded = <MethodCall>[];
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(channel, (call) async {
          recorded.add(call);
          return null;
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

        final fallbackCalls = <(String, String)>[];
        final host = NativeDesktopNotificationHost(
          channel: channel,
          isMacOsOverride: true,
          osascriptFallback: (title, body) async {
            fallbackCalls.add((title, body));
          },
        );

        await host.showNotification(
          title: 'FreshWarden',
          body: 'Approval needed',
          urgent: true,
          action: desktopNotificationActionOpenAccessibility,
        );
        await host.dismissNotifications();

        expect(recorded.map((c) => c.method), [
          'showNotification',
          'dismissNotifications',
        ]);
        expect(recorded.first.arguments, {
          'title': 'FreshWarden',
          'body': 'Approval needed',
          'urgent': true,
          'action': desktopNotificationActionOpenAccessibility,
        });
        expect(fallbackCalls, isEmpty);

        messenger.setMockMethodCallHandler(channel, (call) async {
          throw MissingPluginException('not registered');
        });
        await host.showNotification(
          title: 'Fallback Title',
          body: 'Fallback Body',
        );
        expect(fallbackCalls, [('Fallback Title', 'Fallback Body')]);

        messenger.setMockMethodCallHandler(channel, (call) async {
          throw PlatformException(code: 'unbundled_app');
        });
        await host.showNotification(
          title: 'Unbundled Title',
          body: 'Unbundled Body',
        );
        expect(fallbackCalls, [
          ('Fallback Title', 'Fallback Body'),
          ('Unbundled Title', 'Unbundled Body'),
        ]);
      },
    );

    test(
      'NativeDesktopPermissionHost queries and opens macOS Accessibility settings',
      () async {
        const channel = MethodChannel('com.freshwarden/desktop_perm_test');
        final recorded = <MethodCall>[];
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(channel, (call) async {
          recorded.add(call);
          if (call.method == 'getAccessibilityStatus') {
            return {'trusted': false};
          }
          if (call.method == 'openAccessibilitySettings') {
            return false;
          }
          return null;
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

        const host = NativeDesktopPermissionHost(
          channel: channel,
          isMacOsOverride: true,
        );
        expect(await host.getAccessibilityTrusted(), isFalse);
        await host.openAccessibilitySettings(prompt: true);
        expect(recorded.map((c) => c.method), [
          'getAccessibilityStatus',
          'openAccessibilitySettings',
        ]);
        expect(recorded.last.arguments, {'prompt': true});
      },
    );

    testWidgets(
      'SettingsScreen displays macOS Accessibility status, opens settings, and refreshes',
      (tester) async {
        await setDesktopViewport(tester);
        final bridge = FakeFreshWardenBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        final permHost = _FakePermissionHost(trusted: false);
        addTearDown(bridge.dispose);

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              bridgeProvider.overrideWithValue(bridge),
              desktopPermissionHostProvider.overrideWithValue(permHost),
            ],
            child: const MaterialApp(
              locale: Locale('en'),
              home: SettingsScreen(isMobile: false),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('settings_accessibility_status_badge')),
          findsOneWidget,
        );
        expect(
          find.text('macOS Accessibility permission: Not granted'),
          findsOneWidget,
        );

        final openBtn =
            find.byKey(const Key('settings_open_accessibility_button'));
        await tester.ensureVisible(openBtn);
        await tester.tap(openBtn);
        await tester.pumpAndSettle();
        expect(permHost.openCalls, 1);
        expect(permHost.lastPrompt, isTrue);

        permHost.trusted = true;
        final refreshBtn =
            find.byKey(const Key('settings_refresh_accessibility_button'));
        await tester.ensureVisible(refreshBtn);
        await tester.tap(refreshBtn);
        await tester.pumpAndSettle();
        expect(
          find.text('macOS Accessibility permission: Granted'),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      'PasskeyUvCancelledEvent dismisses active PasskeyUvDialog without sending response RPC',
      (tester) async {
        final bridge = FakeFreshWardenBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        addTearDown(bridge.dispose);

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              bridgeProvider.overrideWithValue(bridge),
              settingsStorageProvider.overrideWithValue(
                InMemorySettingsStorage(),
              ),
            ],
            child: MaterialApp(
              locale: const Locale('en'),
              supportedLocales: AppLocalizations.supportedLocales,
              localizationsDelegates: const [
                AppLocalizations.delegate,
                ...GlobalMaterialLocalizations.delegates,
              ],
              home: Builder(
                builder: (context) => Scaffold(
                  body: ElevatedButton(
                    onPressed: () {
                      unawaited(
                        showPasskeyUvDialog(
                          context,
                          event: const PasskeyUvRequestedEvent(
                            requestId: 'uv-cancel-test-1',
                            rpId: 'example.com',
                            origin: 'https://example.com',
                            action: 'assert',
                          ),
                        ),
                      );
                    },
                    child: const Text('Open'),
                  ),
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Open'));
        await tester.pumpAndSettle();
        expect(find.byType(PasskeyUvDialog), findsOneWidget);

        // Unrelated request ID must not dismiss active dialog.
        bridge.emitEvent(
          const VaultUiEvent.passkeyUvCancelled(requestId: 'other-id'),
        );
        await tester.pumpAndSettle();
        expect(find.byType(PasskeyUvDialog), findsOneWidget);

        // Matching request ID immediately dismisses dialog without calling respondPasskeyUv.
        bridge.emitEvent(
          const VaultUiEvent.passkeyUvCancelled(requestId: 'uv-cancel-test-1'),
        );
        await tester.pumpAndSettle();
        expect(find.byType(PasskeyUvDialog), findsNothing);
        expect(bridge.passkeyUvResponses, isEmpty);
      },
    );
  });
}
