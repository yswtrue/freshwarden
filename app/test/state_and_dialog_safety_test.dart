import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/passkey_uv_dialog.dart';
import 'package:freshwarden_app/features/desktop/settings_screen.dart';
import 'package:freshwarden_app/features/desktop/ssh_approval_dialog.dart';
import 'package:freshwarden_app/features/desktop/tray_controller.dart';
import 'package:freshwarden_app/features/desktop/window_lifecycle.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/features/editor/move_to_org_dialog.dart';
import 'package:freshwarden_app/features/vault/item_detail_pane.dart';
import 'package:freshwarden_app/features/vault/item_list_pane.dart';
import 'package:freshwarden_app/features/vault/sidebar_nav.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:material_ui/material_ui.dart';

class _FailingLockBridge extends FakeFreshWardenBridge {
  _FailingLockBridge()
      : super(
          initialAuthState: SessionAuthState.unlocked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
        );

  Completer<void>? syncGate;
  Completer<void>? getItemGate;
  bool failGetItem = false;
  bool failNextSshApproval = false;
  bool failNextPasskeyUv = false;

  @override
  Future<void> lock() async {
    throw const FreshWardenException(
      code: FreshWardenErrorCode.platformUnavailable,
      message: 'IPC disconnected during lock',
    );
  }

  @override
  Future<SessionStatus> sync() async {
    if (syncGate != null && !syncGate!.isCompleted) {
      await syncGate!.future;
    }
    return super.sync();
  }

  @override
  Future<VaultItem> getItem(String id) async {
    if (getItemGate != null && !getItemGate!.isCompleted) {
      await getItemGate!.future;
    }
    if (failGetItem) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.internal,
        message: 'Decryption failed for item',
      );
    }
    return super.getItem(id);
  }

  @override
  Future<void> respondSshApproval({
    required String requestId,
    required bool approved,
    int graceSeconds = 0,
    bool untilLock = false,
  }) async {
    if (failNextSshApproval) {
      failNextSshApproval = false;
      throw const FreshWardenException(
        code: FreshWardenErrorCode.internal,
        message: 'Temporary IPC error',
      );
    }
    return super.respondSshApproval(
      requestId: requestId,
      approved: approved,
      graceSeconds: graceSeconds,
      untilLock: untilLock,
    );
  }

  @override
  Future<void> respondPasskeyUv({
    required String requestId,
    required bool approved,
    required bool uvVerified,
    String? masterPassword,
  }) async {
    if (failNextPasskeyUv) {
      failNextPasskeyUv = false;
      throw const FreshWardenException(
        code: FreshWardenErrorCode.internal,
        message: 'Temporary IPC error',
      );
    }
    return super.respondPasskeyUv(
      requestId: requestId,
      approved: approved,
      uvVerified: uvVerified,
      masterPassword: masterPassword,
    );
  }
}

class _TestWindowHost implements DesktopWindowHost {
  @override
  Future<void> ensureInitialized() async {}
  @override
  Future<void> setPreventClose(bool preventClose) async {}
  @override
  Future<void> showWindow({bool urgent = false}) async {}
  @override
  Future<void> hideWindow() async {}
  @override
  Future<void> focusWindow() async {}
  @override
  Future<bool> isVisible() async => true;
  @override
  void addCloseListener(VoidCallback onCloseRequested) {}
  @override
  void removeCloseListener(VoidCallback onCloseRequested) {}
  @override
  Future<void> dispose() async {}
}

class _TestHotkeyHost implements HotkeyHost {
  @override
  Future<void> ensureInitialized() async {}
  @override
  Future<void> registerHotkey(String accelerator, VoidCallback onPressed) async {}
  @override
  Future<void> unregisterAll() async {}
  @override
  Future<void> dispose() async {}
}

class _RecordingTrayHost implements TrayHost {
  List<TrayMenuEntry> lastMenu = const [];
  bool disposed = false;

  @override
  Future<void> setIcon(String iconPath) async {}
  @override
  Future<void> setToolTip(String toolTip) async {}
  @override
  Future<void> setContextMenu(List<TrayMenuEntry> entries) async {
    lastMenu = List.unmodifiable(entries);
  }
  @override
  void setCallbacks({
    VoidCallback? onTrayIconClick,
    ValueChanged<String>? onMenuItemClick,
  }) {}
  @override
  Future<void> dispose() async {
    disposed = true;
  }
}

class _OrderTrackingExitHost implements ProcessExitHost {
  _OrderTrackingExitHost(this.onExit);
  final VoidCallback onExit;
  int exitCount = 0;

  @override
  void exitUiProcess([int code = 0]) {
    exitCount++;
    onExit();
  }
}

Widget _wrapEn(ProviderContainer container, Widget child) {
  return UncontrolledProviderScope(
    container: container,
    child: MaterialApp(
      locale: const Locale('en'),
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
  group('Audit regression tests: Session & Vault state', () {
    test('lock() clears vault and locks even if bridge.lock() throws, and epoch discards stale sync',
        () async {
      final bridge = _FailingLockBridge();
      bridge.seedItem(
        const VaultItem(
          id: 'item-1',
          name: 'Item 1',
          data: LoginData(username: 'u', password: 'p'),
        ),
      );
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(bridge)],
      );
      addTearDown(container.dispose);

      await container.read(sessionProvider.notifier).initialize();
      expect(container.read(vaultProvider).items, hasLength(1));

      // Start an in-flight sync, then lock while sync is pending.
      bridge.syncGate = Completer<void>();
      final syncFuture = container.read(sessionProvider.notifier).sync();
      await container.read(sessionProvider.notifier).lock(manual: true);

      // Even though bridge.lock() threw, local state must be locked and cleared.
      final locked = container.read(sessionProvider);
      expect(locked.authState, SessionAuthState.locked);
      expect(locked.suppressAutoPromptOnLock, isTrue);
      expect(locked.error, isNull);
      expect(container.read(vaultProvider).items, isEmpty);

      // DesktopEditRequestedEvent while locked must be ignored.
      bridge.emitEvent(const VaultUiEvent.desktopEditRequested('{"name":"X"}'));
      await Future<void>.delayed(Duration.zero);
      expect(container.read(sessionProvider).pendingDesktopEditDraftJson, isNull);

      // Completing the stale sync must not unlock or repopulate vault.
      bridge.syncGate!.complete();
      await syncFuture;
      expect(container.read(sessionProvider).authState, SessionAuthState.locked);
      expect(container.read(vaultProvider).items, isEmpty);
    });

    test('logout resets biometricUnlockEnabled and settings persists mobileLockOnBackground',
        () async {
      final storage = InMemorySettingsStorage();
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(bridge),
          settingsStorageProvider.overrideWithValue(storage),
        ],
      );
      addTearDown(container.dispose);

      await container.read(sessionProvider.notifier).initialize();
      await container
          .read(settingsProvider.notifier)
          .setBiometricUnlockEnabled(true);
      expect(container.read(settingsProvider).biometricUnlockEnabled, isTrue);

      container
          .read(mobileLockOnBackgroundProvider.notifier)
          .setEnabled(false);
      expect(container.read(settingsProvider).mobileLockOnBackground, isFalse);

      await container.read(sessionProvider.notifier).logout();
      expect(container.read(settingsProvider).biometricUnlockEnabled, isFalse);

      // Reload into a fresh container and verify mobileLockOnBackground persisted.
      final container2 = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(bridge),
          settingsStorageProvider.overrideWithValue(storage),
        ],
      );
      addTearDown(container2.dispose);
      await container2.read(settingsProvider.notifier).loadFromStorage();
      expect(container2.read(settingsProvider).mobileLockOnBackground, isFalse);
      expect(container2.read(mobileLockOnBackgroundProvider), isFalse);
    });

    test('isOrgItemReadOnly and isItemPasswordsHidden fail closed accurately', () {
      const collections = [
        CollectionDto(
          id: 'col-rw',
          organizationId: 'org-1',
          name: 'RW',
          readOnly: false,
        ),
        CollectionDto(
          id: 'col-ro',
          organizationId: 'org-1',
          name: 'RO',
          readOnly: true,
        ),
        CollectionDto(
          id: 'col-hidden',
          organizationId: 'org-1',
          name: 'Hidden',
          readOnly: false,
          hidePasswords: true,
          manage: false,
        ),
        CollectionDto(
          id: 'col-hidden-manage',
          organizationId: 'org-1',
          name: 'Hidden Manage',
          readOnly: false,
          hidePasswords: true,
          manage: true,
        ),
      ];

      expect(
        isOrgItemReadOnly(
          organizationId: null,
          collectionIds: const [],
          collections: collections,
        ),
        isFalse,
      );
      expect(
        isOrgItemReadOnly(
          organizationId: 'org-1',
          collectionIds: const [],
          collections: collections,
        ),
        isTrue,
      );
      expect(
        isOrgItemReadOnly(
          organizationId: 'org-1',
          collectionIds: const ['col-rw', 'col-ro'],
          collections: collections,
        ),
        isTrue,
      );
      expect(
        isOrgItemReadOnly(
          organizationId: 'org-1',
          collectionIds: const ['col-unknown'],
          collections: collections,
        ),
        isTrue,
      );
      expect(
        isOrgItemReadOnly(
          organizationId: 'org-1',
          collectionIds: const ['col-rw'],
          collections: collections,
        ),
        isFalse,
      );

      expect(
        isItemPasswordsHidden(
          organizationId: 'org-1',
          collectionIds: const ['col-hidden'],
          collections: collections,
        ),
        isTrue,
      );
      expect(
        isItemPasswordsHidden(
          organizationId: 'org-1',
          collectionIds: const ['col-hidden-manage'],
          collections: collections,
        ),
        isFalse,
      );
    });
  });

  group('Audit regression tests: UI & Dialogs', () {
    testWidgets('ItemDetailPane clears previous item while loading, renders error, and confirms Trash delete',
        (tester) async {
      final bridge = _FailingLockBridge();
      bridge.seedItem(
        const VaultItem(
          id: 'item-a',
          name: 'Alpha Secret',
          deletedDate: '2026-12-20T00:00:00Z',
          data: LoginData(username: 'alpha', password: 'alpha-password'),
        ),
      );
      bridge.seedItem(
        const VaultItem(
          id: 'item-b',
          name: 'Beta Secret',
          data: LoginData(username: 'beta', password: 'beta-password'),
        ),
      );
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(bridge)],
      );
      addTearDown(container.dispose);
      await container.read(sessionProvider.notifier).initialize();
      await container.read(vaultProvider.notifier).selectItem('item-a');

      await tester.pumpWidget(_wrapEn(container, const ItemDetailPane()));
      await tester.pumpAndSettle();
      expect(find.text('Alpha Secret'), findsOneWidget);

      // Trash permanent delete requires confirmation dialog.
      await tester.tap(find.byKey(const Key('detail_delete_button')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('delete_item_confirm_dialog')), findsOneWidget);
      await tester.tap(find.byKey(const Key('delete_item_cancel_button')));
      await tester.pumpAndSettle();
      expect(container.read(vaultProvider).items.any((i) => i.id == 'item-a'), isTrue);

      // Switch to item-b while getItem is gated -> loading state, Alpha Secret cleared.
      bridge.getItemGate = Completer<void>();
      final selectFuture = container.read(vaultProvider.notifier).selectItem('item-b');
      await tester.pump();
      expect(find.byKey(const Key('detail_item_loading')), findsOneWidget);
      expect(find.text('Alpha Secret'), findsNothing);

      // Fail getItem -> renders error state with Retry button.
      bridge.failGetItem = true;
      bridge.getItemGate!.complete();
      await selectFuture;
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('detail_item_error_state')), findsOneWidget);
      expect(find.byKey(const Key('detail_item_retry_button')), findsOneWidget);
    });

    testWidgets('SshApprovalDialog & PasskeyUvDialog fail-closed on close and auto-dismiss on timeout',
        (tester) async {
      final bridge = _FailingLockBridge();
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(bridge)],
      );
      addTearDown(container.dispose);

      // 1. SshApprovalDialog: Close after transient error routes through fail-closed deny.
      bridge.failNextSshApproval = true;
      await tester.pumpWidget(
        _wrapEn(
          container,
          Builder(
            builder: (context) => FilledButton(
              onPressed: () => showSshApprovalDialog(
                context,
                event: const SshApprovalRequestedEvent(
                  requestId: 'ssh-1',
                  keyName: 'dev',
                  host: 'github.com',
                ),
                timeout: const Duration(seconds: 60),
              ),
              child: const Text('Open SSH'),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Open SSH'));
      await tester.pumpAndSettle();
      expect(find.byType(PopScope), findsWidgets);

      await tester.tap(find.byKey(const Key('ssh_approval_allow_once_button')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('ssh_approval_close_button')), findsOneWidget);

      await tester.tap(find.byKey(const Key('ssh_approval_close_button')));
      await tester.pumpAndSettle();
      expect(bridge.sshApprovalResponses, hasLength(1));
      expect(bridge.sshApprovalResponses.single.approved, isFalse);

      // 2. PasskeyUvDialog: client-side timeout auto-denies and dismisses.
      await tester.pumpWidget(
        _wrapEn(
          container,
          Builder(
            builder: (context) => FilledButton(
              onPressed: () => showPasskeyUvDialog(
                context,
                event: const PasskeyUvRequestedEvent(
                  requestId: 'uv-timeout-1',
                  rpId: 'example.com',
                  origin: 'https://example.com',
                  action: 'assert',
                ),
                timeout: const Duration(milliseconds: 50),
              ),
              child: const Text('Open UV'),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Open UV'));
      await tester.pump();
      expect(find.byType(PasskeyUvDialog), findsOneWidget);
      await tester.pump(const Duration(milliseconds: 100));
      await tester.pumpAndSettle();
      expect(find.byType(PasskeyUvDialog), findsNothing);
      expect(bridge.passkeyUvResponses.any((r) => r.requestId == 'uv-timeout-1' && !r.approved), isTrue);
    });

    testWidgets('ItemEditorPane handles unknown fieldType, validates linkedId, warns on discard, and MoveToOrgDialog handles removed org',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(fake)],
      );
      addTearDown(container.dispose);
      await container.read(sessionProvider.notifier).initialize();

      var cancelled = false;
      const itemWithUnknownField = VaultItem(
        id: 'item-unknown-field',
        name: 'Unknown Field Item',
        fields: [
          CustomField(fieldType: 99, name: 'Future', value: 'v'),
          CustomField(fieldType: CustomFieldType.linked, name: 'BadLink', linkedId: 100),
        ],
        data: LoginData(username: 'u', password: 'p'),
      );

      await tester.pumpWidget(
        _wrapEn(
          container,
          ItemEditorPane(
            editingItem: itemWithUnknownField,
            onCancel: () => cancelled = true,
            onSaved: (_) {},
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Unknown (99)'), findsOneWidget);

      // Invalid linkedId blocks save.
      await tester.enterText(
        find.byKey(const Key('editor_custom_field_value_1')),
        '99999999999999',
      );
      await tester.ensureVisible(find.byKey(const Key('editor_save_button')));
      await tester.tap(find.byKey(const Key('editor_save_button')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('editor_error_text')), findsOneWidget);

      // Cancel while dirty shows discard confirmation dialog.
      await tester.ensureVisible(find.byKey(const Key('editor_cancel_button')));
      await tester.tap(find.byKey(const Key('editor_cancel_button')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('editor_discard_confirm_dialog')), findsOneWidget);
      await tester.tap(find.byKey(const Key('editor_discard_confirm_button')));
      await tester.pumpAndSettle();
      expect(cancelled, isTrue);

      // MoveToOrgDialog survives selected org disappearing from state.
      final githubItem = await fake.getItem('item-github');
      await tester.pumpWidget(_wrapEn(container, MoveToOrgDialog(item: githubItem)));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('move_org_dropdown')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('move_org_option_org-v2')).last);
      await tester.pumpAndSettle();

      // Remove org-v2 from vault state while dialog is open.
      final cur = container.read(vaultProvider);
      container.read(vaultProvider.notifier).state = cur.copyWith(
        organizations: cur.organizations.where((o) => o.id != 'org-v2').toList(),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    });

    testWidgets('SettingsScreen uses exportVaultToFile and passes clipboardClearDuration',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(fake),
          settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
        ],
      );
      addTearDown(container.dispose);
      await container.read(sessionProvider.notifier).initialize();
      container.read(settingsProvider.notifier).setClipboardClearSeconds(45);

      await tester.pumpWidget(_wrapEn(container, const SettingsScreen(isMobile: false)));
      await tester.pumpAndSettle();

      const outPath = '/tmp/fw_export_test_vault.json';

      await tester.ensureVisible(find.byKey(const Key('settings_export_vault_button')));
      await tester.tap(find.byKey(const Key('settings_export_vault_button')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('export_master_password_field')),
        'correct-horse-battery-staple',
      );
      await tester.enterText(
        find.byKey(const Key('export_output_path_field')),
        outPath,
      );
      await tester.tap(find.byKey(const Key('export_confirm_button')));
      await tester.pumpAndSettle();
      expect(fake.lastExportDestinationPath, outPath);

      // Debug logs copy honors settings clipboardClearDuration (45s).
      await tester.ensureVisible(find.byKey(const Key('settings_logs_copy_button')));
      await tester.tap(find.byKey(const Key('settings_logs_copy_button')));
      await tester.pumpAndSettle();
      expect(fake.lastClipboardAutoClearAfter, const Duration(seconds: 45));
    });

    test('TrayController initializes localized entries and WindowLifecycleController disposes tray before exit',
        () async {
      final trayHost = _RecordingTrayHost();
      final windowHost = _TestWindowHost();
      final hotkeyHost = _TestHotkeyHost();
      var trayDisposedBeforeExit = false;
      final exitHost = _OrderTrackingExitHost(() {
        trayDisposedBeforeExit = trayHost.disposed;
      });
      late final TrayController tray;
      final lifecycle = WindowLifecycleController(
        windowHost: windowHost,
        hotkeyHost: hotkeyHost,
        processExitHost: exitHost,
        closeToTrayReader: () => true,
        onDisposeTray: () => tray.dispose(),
      );
      tray = TrayController(
        trayHost: trayHost,
        windowHost: windowHost,
        onOpenQuickAccess: () {},
        onLockVault: () {},
        onQuitApp: () => unawaited(lifecycle.quitApp()),
      );

      await tray.initialize(l10n: const AppLocalizations(Locale('en')));
      expect(trayHost.lastMenu.first.label, 'Open FreshWarden');
      await tray.updateLocalization(const AppLocalizations(Locale('zh')));
      expect(trayHost.lastMenu.first.label, '打开 FreshWarden');

      await lifecycle.quitApp();
      expect(exitHost.exitCount, 1);
      expect(trayDisposedBeforeExit, isTrue);
    });

    testWidgets('SidebarNav filters and highlights selected collection', (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(fake)],
      );
      addTearDown(container.dispose);
      await container.read(sessionProvider.notifier).initialize();

      await tester.pumpWidget(_wrapEn(container, const SidebarNav()));
      await tester.pumpAndSettle();

      await tester.ensureVisible(find.byKey(const Key('nav_collection_col-readonly')));
      await tester.tap(find.byKey(const Key('nav_collection_col-readonly')));
      await tester.pumpAndSettle();

      final vault = container.read(vaultProvider);
      expect(vault.filter.collectionId, 'col-readonly');
      expect(
        filterAndRankVaultItems(vault).map((i) => i.id).toList(),
        ['item-readonly'],
      );
    });
  });
}
