import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/settings/account_action_dialogs.dart';
import 'package:freshwarden_app/features/editor/folder_dialog.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/features/editor/move_to_org_dialog.dart';
import 'package:freshwarden_app/features/mobile/mobile_shell.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:material_ui/material_ui.dart';

class _R2HookedFakeBridge extends FakeFreshWardenBridge {
  _R2HookedFakeBridge({
    super.initialAuthState = SessionAuthState.unlocked,
    super.accountId = 'acct-1',
    super.email = 'alice@example.com',
    super.serverUrl = 'https://vault.example.com',
    super.biometricCapability,
  });

  factory _R2HookedFakeBridge.seeded({
    SessionAuthState initialAuthState = SessionAuthState.unlocked,
    BiometricCapabilityDto? biometricCapability,
  }) {
    final seed = FakeFreshWardenBridge.seeded(
      initialAuthState: initialAuthState,
      biometricCapability: biometricCapability,
    );
    final hooked = _R2HookedFakeBridge(
      initialAuthState: initialAuthState,
      accountId: initialAuthState == SessionAuthState.loggedOut ? null : 'acct-1',
      email: initialAuthState == SessionAuthState.loggedOut
          ? null
          : 'alice@example.com',
      serverUrl: initialAuthState == SessionAuthState.loggedOut
          ? null
          : 'https://vault.example.com',
      biometricCapability: biometricCapability,
    );
    hooked._seedDelegate = seed;
    return hooked;
  }

  FakeFreshWardenBridge? _seedDelegate;

  Future<SessionStatus> Function()? onGetStatus;
  Future<BiometricCapabilityDto> Function()? onGetBiometricCapability;
  Future<void> Function()? onLogout;
  Future<SessionStatus> Function()? onLoginPassword;
  Future<void> Function()? onChangeMasterPassword;
  Future<void> Function()? onDeleteAccount;
  Future<ExportVaultResult> Function()? onExportVault;
  Future<List<CollectionDto>> Function()? onListCollections;
  Future<List<VaultItemSummary>> Function()? onListItems;
  Future<List<FolderDto>> Function()? onListFolders;
  Future<List<OrganizationDto>> Function()? onListOrganizations;
  Future<VaultItem> Function(String id)? onGetItem;
  Future<FolderDto> Function(String name)? onCreateFolder;
  Future<VaultItem> Function({
    required String id,
    required String orgId,
    required List<String> collectionIds,
    required bool confirmV1Downgrade,
  })? onMoveItemToOrg;
  Future<VaultItem> Function(NewVaultItem item)? onCreateItem;

  int getBiometricCapabilityCalls = 0;

  @override
  Future<SessionStatus> getStatus() {
    final hook = onGetStatus;
    if (hook != null) return hook();
    if (_seedDelegate != null) return _seedDelegate!.getStatus();
    return super.getStatus();
  }

  @override
  Future<BiometricCapabilityDto> getBiometricCapability() {
    getBiometricCapabilityCalls += 1;
    final hook = onGetBiometricCapability;
    if (hook != null) return hook();
    if (_seedDelegate != null) return _seedDelegate!.getBiometricCapability();
    return super.getBiometricCapability();
  }

  @override
  Future<void> logout() {
    final hook = onLogout;
    if (hook != null) return hook();
    if (_seedDelegate != null) return _seedDelegate!.logout();
    return super.logout();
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
    final hook = onLoginPassword;
    if (hook != null) return hook();
    if (_seedDelegate != null) {
      return _seedDelegate!.loginPassword(
        serverUrl: serverUrl,
        customCaPem: customCaPem,
        email: email,
        password: password,
        twoFactor: twoFactor,
        newDeviceOtp: newDeviceOtp,
      );
    }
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
  Future<void> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
    String? newHint,
  }) {
    final hook = onChangeMasterPassword;
    if (hook != null) return hook();
    if (_seedDelegate != null) {
      return _seedDelegate!.changeMasterPassword(
        currentPassword: currentPassword,
        newPassword: newPassword,
        newHint: newHint,
      );
    }
    return super.changeMasterPassword(
      currentPassword: currentPassword,
      newPassword: newPassword,
      newHint: newHint,
    );
  }

  @override
  Future<void> deleteAccount({required String masterPassword}) {
    final hook = onDeleteAccount;
    if (hook != null) return hook();
    if (_seedDelegate != null) {
      return _seedDelegate!.deleteAccount(masterPassword: masterPassword);
    }
    return super.deleteAccount(masterPassword: masterPassword);
  }

  @override
  Future<ExportVaultResult> exportVault({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
  }) {
    final hook = onExportVault;
    if (hook != null) return hook();
    if (_seedDelegate != null) {
      return _seedDelegate!.exportVault(
        masterPassword: masterPassword,
        format: format,
        exportPassword: exportPassword,
      );
    }
    return super.exportVault(
      masterPassword: masterPassword,
      format: format,
      exportPassword: exportPassword,
    );
  }

  @override
  Future<List<CollectionDto>> listCollections() {
    final hook = onListCollections;
    if (hook != null) return hook();
    if (_seedDelegate != null) return _seedDelegate!.listCollections();
    return super.listCollections();
  }

  @override
  Future<List<VaultItemSummary>> listItems() {
    final hook = onListItems;
    if (hook != null) return hook();
    if (_seedDelegate != null) return _seedDelegate!.listItems();
    return super.listItems();
  }

  @override
  Future<List<FolderDto>> listFolders() {
    final hook = onListFolders;
    if (hook != null) return hook();
    if (_seedDelegate != null) return _seedDelegate!.listFolders();
    return super.listFolders();
  }

  @override
  Future<List<OrganizationDto>> listOrganizations() {
    final hook = onListOrganizations;
    if (hook != null) return hook();
    if (_seedDelegate != null) return _seedDelegate!.listOrganizations();
    return super.listOrganizations();
  }

  @override
  Future<VaultItem> getItem(String id) {
    final hook = onGetItem;
    if (hook != null) return hook(id);
    if (_seedDelegate != null) return _seedDelegate!.getItem(id);
    return super.getItem(id);
  }

  @override
  Future<FolderDto> createFolder(String name) {
    final hook = onCreateFolder;
    if (hook != null) return hook(name);
    if (_seedDelegate != null) return _seedDelegate!.createFolder(name);
    return super.createFolder(name);
  }

  @override
  Future<VaultItem> moveItemToOrg({
    required String id,
    required String orgId,
    required List<String> collectionIds,
    bool confirmV1Downgrade = false,
  }) {
    final hook = onMoveItemToOrg;
    if (hook != null) {
      return hook(
        id: id,
        orgId: orgId,
        collectionIds: collectionIds,
        confirmV1Downgrade: confirmV1Downgrade,
      );
    }
    if (_seedDelegate != null) {
      return _seedDelegate!.moveItemToOrg(
        id: id,
        orgId: orgId,
        collectionIds: collectionIds,
        confirmV1Downgrade: confirmV1Downgrade,
      );
    }
    return super.moveItemToOrg(
      id: id,
      orgId: orgId,
      collectionIds: collectionIds,
      confirmV1Downgrade: confirmV1Downgrade,
    );
  }

  @override
  Future<VaultItem> createItem(NewVaultItem item) {
    final hook = onCreateItem;
    if (hook != null) return hook(item);
    if (_seedDelegate != null) return _seedDelegate!.createItem(item);
    return super.createItem(item);
  }

  @override
  void dispose() {
    _seedDelegate?.dispose();
    super.dispose();
  }
}

Widget _wrapApp(
  ProviderContainer container,
  Widget child, {
  GlobalKey<NavigatorState>? navigatorKey,
}) {
  return UncontrolledProviderScope(
    container: container,
    child: MaterialApp(
      navigatorKey: navigatorKey,
      locale: const Locale('en'),
      supportedLocales: AppLocalizations.supportedLocales,
      localizationsDelegates: const [
        AppLocalizations.delegate,
        ...GlobalMaterialLocalizations.delegates,
      ],
      home: child,
    ),
  );
}

void _pushInterleavedApprovalDialog(NavigatorState navigator) {
  unawaited(
    navigator.push<void>(
      DialogRoute<void>(
        context: navigator.context,
        barrierDismissible: false,
        builder: (_) => const PopScope(
          canPop: false,
          child: AlertDialog(
            key: Key('interleaved_approval_dialog'),
            title: Text('Approval Required'),
            content: Text('Interleaved SSH/Passkey prompt'),
          ),
        ),
      ),
    ),
  );
}

Future<void> _flushMicrotasks([int ticks = 8]) async {
  for (var i = 0; i < ticks; i++) {
    await Future<void>.delayed(Duration.zero);
  }
}

void main() {
  group('#127-1: SessionNotifier biometricCapability lifecycle', () {
    test(
      'external unlock after changeMasterPassword refreshes biometricCapability',
      () async {
        const initialBio = BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.hardwareBound,
        );
        const postRotateBio = BiometricCapabilityDto(
          available: true,
          enabledByUser: false,
          assurance: BiometricAssurance.hardwareBound,
        );

        var currentStatus = const SessionStatus(
          authState: SessionAuthState.unlocked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
          online: true,
        );
        var currentBio = initialBio;

        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
          biometricCapability: initialBio,
        );
        bridge.onGetStatus = () async => currentStatus;
        bridge.onGetBiometricCapability = () async => currentBio;
        bridge.onChangeMasterPassword = () async {
          currentStatus = const SessionStatus(
            authState: SessionAuthState.locked,
            accountId: 'acct-1',
            email: 'alice@example.com',
            serverUrl: 'https://vault.example.com',
            online: true,
          );
          currentBio = postRotateBio;
        };

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });

        final notifier = container.read(sessionProvider.notifier);
        await notifier.initialize();
        expect(container.read(sessionProvider).biometricCapability, initialBio);

        // Master password rotation explicitly clears biometricCapability.
        await notifier.changeMasterPassword(
          currentPassword: 'old-password',
          newPassword: 'new-password',
        );
        expect(container.read(sessionProvider).isLocked, isTrue);
        expect(container.read(sessionProvider).biometricCapability, isNull);

        final bioCallsBeforeUnlock = bridge.getBiometricCapabilityCalls;

        // External unlock (e.g. CLI/IPC) emits VaultUnlockedEvent.
        currentStatus = const SessionStatus(
          authState: SessionAuthState.unlocked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
          online: true,
        );
        bridge.emitEvent(const VaultUnlockedEvent());
        await _flushMicrotasks();

        final state = container.read(sessionProvider);
        expect(state.isUnlocked, isTrue);
        expect(
          bridge.getBiometricCapabilityCalls,
          greaterThan(bioCallsBeforeUnlock),
        );
        expect(state.biometricCapability, postRotateBio);
      },
    );

    test(
      'external unlock after account switch refreshes biometricCapability for new account',
      () async {
        const acct1Bio = BiometricCapabilityDto(
          available: true,
          enabledByUser: false,
          assurance: BiometricAssurance.softwareGated,
        );
        const acct2Bio = BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.hardwareBound,
        );

        var currentStatus = const SessionStatus(
          authState: SessionAuthState.locked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
          online: true,
        );
        var currentBio = acct1Bio;

        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.locked,
          biometricCapability: acct1Bio,
        );
        bridge.onGetStatus = () async => currentStatus;
        bridge.onGetBiometricCapability = () async => currentBio;

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });

        await container.read(sessionProvider.notifier).initialize();
        expect(container.read(sessionProvider).accountId, 'acct-1');
        expect(container.read(sessionProvider).biometricCapability, acct1Bio);

        // External account switch to acct-2 unlocked.
        currentStatus = const SessionStatus(
          authState: SessionAuthState.unlocked,
          accountId: 'acct-2',
          email: 'bob@example.com',
          serverUrl: 'https://vault.example.com',
          online: true,
        );
        currentBio = acct2Bio;
        bridge.emitEvent(const VaultUnlockedEvent());
        await _flushMicrotasks();

        final state = container.read(sessionProvider);
        expect(state.isUnlocked, isTrue);
        expect(state.accountId, 'acct-2');
        expect(state.biometricCapability, acct2Bio);
      },
    );

    test(
      'same-account locked refreshStatus preserves biometricCapability while account change and logout clear it',
      () async {
        const bio = BiometricCapabilityDto(
          available: true,
          enabledByUser: true,
          assurance: BiometricAssurance.hardwareBound,
        );

        var currentStatus = const SessionStatus(
          authState: SessionAuthState.unlocked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
          online: true,
        );

        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
          biometricCapability: bio,
        );
        bridge.onGetStatus = () async => currentStatus;
        bridge.onGetBiometricCapability = () async => bio;

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });

        final notifier = container.read(sessionProvider.notifier);
        await notifier.initialize();
        expect(container.read(vaultProvider).items, isNotEmpty);
        expect(container.read(sessionProvider).biometricCapability, bio);

        // Same-account locked refreshStatus clears vault secrets but preserves biometricCapability.
        currentStatus = const SessionStatus(
          authState: SessionAuthState.locked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
          online: true,
        );
        await notifier.refreshStatus();

        expect(container.read(sessionProvider).isLocked, isTrue);
        expect(container.read(vaultProvider).items, isEmpty);
        expect(container.read(sessionProvider).biometricCapability, bio);

        // Account change clears biometricCapability.
        currentStatus = const SessionStatus(
          authState: SessionAuthState.locked,
          accountId: 'acct-2',
          email: 'bob@example.com',
          serverUrl: 'https://vault.example.com',
          online: true,
        );
        await notifier.refreshStatus();

        expect(container.read(sessionProvider).accountId, 'acct-2');
        expect(container.read(sessionProvider).biometricCapability, isNull);

        // Re-populate capability, then logout status clears it too.
        await notifier.refreshBiometricCapability();
        expect(container.read(sessionProvider).biometricCapability, bio);

        currentStatus = const SessionStatus(
          authState: SessionAuthState.loggedOut,
          online: true,
        );
        await notifier.refreshStatus();

        expect(container.read(sessionProvider).isLoggedOut, isTrue);
        expect(container.read(sessionProvider).biometricCapability, isNull);
      },
    );
  });

  group('#127-2: SessionNotifier.logout() finally sequence and busy guard', () {
    test(
      'in-flight logout completion does not clobber concurrent loginPassword isBusy state',
      () async {
        final logoutGate = Completer<void>();
        final loginGate = Completer<SessionStatus>();

        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        bridge.onLogout = () => logoutGate.future;
        bridge.onLoginPassword = () => loginGate.future;

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });

        final notifier = container.read(sessionProvider.notifier);
        await notifier.initialize();
        expect(container.read(sessionProvider).isUnlocked, isTrue);

        // Start slow logout: synchronously transitions to loggedOut.
        final logoutFuture = notifier.logout();
        expect(container.read(sessionProvider).isLoggedOut, isTrue);
        expect(container.read(sessionProvider).isBusy, isFalse);

        // Start concurrent loginPassword while logout RPC is still in flight.
        final loginFuture = notifier.loginPassword(
          serverUrl: 'https://vault.example.com',
          email: 'bob@example.com',
          password: 'secret-password',
        );
        expect(container.read(sessionProvider).isLoggedOut, isTrue);
        expect(container.read(sessionProvider).isBusy, isTrue);

        // Now complete the stale logout RPC.
        logoutGate.complete();
        await logoutFuture;

        // loginPassword's in-flight isBusy state must NOT be clobbered!
        expect(container.read(sessionProvider).isLoggedOut, isTrue);
        expect(container.read(sessionProvider).isBusy, isTrue);

        // Complete loginPassword and verify unlock succeeds cleanly.
        loginGate.complete(
          const SessionStatus(
            authState: SessionAuthState.unlocked,
            accountId: 'acct-2',
            email: 'bob@example.com',
            serverUrl: 'https://vault.example.com',
            online: true,
          ),
        );
        await loginFuture;

        expect(container.read(sessionProvider).isUnlocked, isTrue);
        expect(container.read(sessionProvider).accountId, 'acct-2');
        expect(container.read(sessionProvider).isBusy, isFalse);
      },
    );

    test(
      'in-flight logout completion does not wipe login error or DesktopUnlockRequestedEvent',
      () async {
        final logoutGate = Completer<void>();

        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        bridge.onLogout = () => logoutGate.future;
        bridge.onLoginPassword = () async {
          throw const FreshWardenException(
            code: FreshWardenErrorCode.unauthorized,
            message: 'Invalid master password',
          );
        };

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });

        final notifier = container.read(sessionProvider.notifier);
        await notifier.initialize();

        final logoutFuture = notifier.logout();
        expect(container.read(sessionProvider).isLoggedOut, isTrue);

        // A login attempt fails before logout finishes.
        await expectLater(
          notifier.loginPassword(
            serverUrl: 'https://vault.example.com',
            email: 'alice@example.com',
            password: 'wrong-password',
          ),
          throwsA(isA<FreshWardenException>()),
        );
        expect(
          container.read(sessionProvider).error?.message,
          'Invalid master password',
        );

        // An external desktop unlock prompt arrives before logout finishes.
        bridge.emitEvent(
          const DesktopUnlockRequestedEvent(reason: 'Browser autofill'),
        );
        await _flushMicrotasks();

        // Now complete the slow logout RPC.
        logoutGate.complete();
        await logoutFuture;

        final state = container.read(sessionProvider);
        expect(state.isLoggedOut, isTrue);
        expect(state.error?.message, 'Invalid master password');
        expect(state.pendingDesktopUnlockReason, 'Browser autofill');
      },
    );
  });

  group('#127-3: VaultNotifier monotonic sequence guards', () {
    test(
      'stale out-of-order loadAll() completion does not overwrite newer vault snapshot or error',
      () async {
        final firstItemsStarted = Completer<void>();
        final firstItemsGate = Completer<List<VaultItemSummary>>();
        var listItemsCall = 0;

        const staleItem = VaultItemSummary(
          id: 'item-old',
          cipherType: CipherType.login,
          name: 'Old Snapshot Item',
        );
        const freshItem = VaultItemSummary(
          id: 'item-new',
          cipherType: CipherType.login,
          name: 'New Post-Mutation Item',
        );

        final bridge = _R2HookedFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        );
        bridge.onListCollections = () async => const [];
        bridge.onListFolders = () async => const [];
        bridge.onListOrganizations = () async => const [];
        bridge.onListItems = () {
          listItemsCall += 1;
          if (listItemsCall == 1) {
            firstItemsStarted.complete();
            return firstItemsGate.future;
          }
          return Future<List<VaultItemSummary>>.value(
            const [staleItem, freshItem],
          );
        };

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });

        final vaultNotifier = container.read(vaultProvider.notifier);

        // Start slow loadAll #1 and wait until it is actively awaiting listItems().
        final slowLoad = vaultNotifier.loadAll();
        await firstItemsStarted.future;

        // Now start fast loadAll #2 which completes before loadAll #1.
        final fastLoad = vaultNotifier.loadAll();

        await fastLoad;
        expect(
          container.read(vaultProvider).items.map((i) => i.id).toList(),
          ['item-old', 'item-new'],
        );
        expect(container.read(vaultProvider).isLoading, isFalse);

        // Complete slow loadAll #1 with stale snapshot.
        firstItemsGate.complete(const [staleItem]);
        await slowLoad;

        // Newer snapshot must remain intact.
        expect(
          container.read(vaultProvider).items.map((i) => i.id).toList(),
          ['item-old', 'item-new'],
        );
        expect(container.read(vaultProvider).error, isNull);
      },
    );

    test(
      'stale out-of-order selectItem() completion does not overwrite newer detail for same id or cleared selection',
      () async {
        final firstGetGate = Completer<VaultItem>();
        final thirdGetGate = Completer<VaultItem>();
        var getItemCall = 0;

        const staleDetail = VaultItem(
          id: 'item-github',
          name: 'GitHub (stale)',
          data: LoginData(username: 'old', password: 'old'),
        );
        const freshDetail = VaultItem(
          id: 'item-github',
          name: 'GitHub (fresh)',
          data: LoginData(username: 'new', password: 'new'),
        );

        final bridge = _R2HookedFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        );
        bridge.onGetItem = (id) {
          getItemCall += 1;
          if (getItemCall == 1) {
            return firstGetGate.future;
          }
          if (getItemCall == 2) {
            return Future<VaultItem>.value(freshDetail);
          }
          return thirdGetGate.future;
        };

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });

        final vaultNotifier = container.read(vaultProvider.notifier);

        // Two concurrent selectItem calls for the same id; second finishes first.
        final slowSelect = vaultNotifier.selectItem('item-github');
        final fastSelect = vaultNotifier.selectItem('item-github');

        await fastSelect;
        expect(
          container.read(vaultProvider).selectedItem?.name,
          'GitHub (fresh)',
        );

        firstGetGate.complete(staleDetail);
        await slowSelect;

        expect(
          container.read(vaultProvider).selectedItem?.name,
          'GitHub (fresh)',
        );

        // A slow selectItem followed by selectItem(null) must not re-populate selectedItem.
        final pendingSelect = vaultNotifier.selectItem('item-github');
        await vaultNotifier.selectItem(null);
        expect(container.read(vaultProvider).selectedItemId, isNull);
        expect(container.read(vaultProvider).selectedItem, isNull);

        thirdGetGate.complete(staleDetail);
        await pendingSelect;

        expect(container.read(vaultProvider).selectedItemId, isNull);
        expect(container.read(vaultProvider).selectedItem, isNull);
      },
    );
  });

  group('#127-4: safeDismissRoute prevents popping interleaved top dialog', () {
    testWidgets(
      'ExportVaultDialog removes itself underneath interleaved approval dialog without popping top route',
      (tester) async {
        final exportGate = Completer<ExportVaultResult>();
        final navKey = GlobalKey<NavigatorState>();
        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        bridge.onExportVault = () => exportGate.future;

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        Future<String?>? dialogResultFuture;
        await tester.pumpWidget(
          _wrapApp(
            container,
            Scaffold(
              body: Builder(
                builder: (context) => ElevatedButton(
                  key: const Key('open_export_button'),
                  onPressed: () {
                    dialogResultFuture = showDialog<String>(
                      context: context,
                      builder: (_) => const ExportVaultDialog(
                        clipboardClearDuration: Duration(seconds: 30),
                      ),
                    );
                  },
                  child: const Text('Open Export'),
                ),
              ),
            ),
            navigatorKey: navKey,
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('open_export_button')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('export_vault_dialog')), findsOneWidget);

        await tester.enterText(
          find.byKey(const Key('export_master_password_field')),
          'correct-horse-battery-staple',
        );
        await tester.tap(find.byKey(const Key('export_confirm_button')));
        await tester.pump();

        // Push an interleaved non-dismissible approval dialog above ExportVaultDialog.
        _pushInterleavedApprovalDialog(navKey.currentState!);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );

        // Complete export while approval dialog is on top.
        exportGate.complete(
          const ExportVaultResult(format: 'json', data: '{"items":[]}'),
        );
        await tester.pumpAndSettle();

        // Top approval dialog must stay intact; ExportVaultDialog must be dismissed cleanly.
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('export_vault_dialog')), findsNothing);
        expect(await dialogResultFuture, isNull);
      },
    );

    testWidgets(
      'ExportVaultDialog locked mid-export removes itself underneath interleaved dialog without popping top route',
      (tester) async {
        final exportGate = Completer<ExportVaultResult>();
        final navKey = GlobalKey<NavigatorState>();
        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        bridge.onExportVault = () => exportGate.future;

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        Future<String?>? dialogResultFuture;
        await tester.pumpWidget(
          _wrapApp(
            container,
            Scaffold(
              body: Builder(
                builder: (context) => ElevatedButton(
                  key: const Key('open_export_lock_button'),
                  onPressed: () {
                    dialogResultFuture = showDialog<String>(
                      context: context,
                      builder: (_) => const ExportVaultDialog(
                        clipboardClearDuration: Duration(seconds: 30),
                      ),
                    );
                  },
                  child: const Text('Open Export'),
                ),
              ),
            ),
            navigatorKey: navKey,
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('open_export_lock_button')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('export_master_password_field')),
          'correct-horse-battery-staple',
        );
        await tester.tap(find.byKey(const Key('export_confirm_button')));
        await tester.pump();

        _pushInterleavedApprovalDialog(navKey.currentState!);
        await tester.pumpAndSettle();

        // Session locks while exportVault is in flight (exercises early-dismiss branch).
        bridge.emitEvent(const VaultLockedEvent());
        await tester.pump();

        exportGate.complete(
          const ExportVaultResult(format: 'json', data: '{"items":[]}'),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('export_vault_dialog')), findsNothing);
        expect(await dialogResultFuture, isNull);
      },
    );

    testWidgets(
      'ChangePasswordDialog and DeleteAccountDialog preserve interleaved top dialog on completion',
      (tester) async {
        final changePwGate = Completer<void>();
        final deleteAcctGate = Completer<void>();
        final navKey = GlobalKey<NavigatorState>();
        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        bridge.onChangeMasterPassword = () => changePwGate.future;
        bridge.onDeleteAccount = () => deleteAcctGate.future;

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        Future<bool?>? changeResultFuture;
        Future<bool?>? deleteResultFuture;
        await tester.pumpWidget(
          _wrapApp(
            container,
            Scaffold(
              body: Builder(
                builder: (context) => Column(
                  children: [
                    ElevatedButton(
                      key: const Key('open_change_pw_button'),
                      onPressed: () {
                        changeResultFuture = showDialog<bool>(
                          context: context,
                          builder: (_) => const ChangePasswordDialog(),
                        );
                      },
                      child: const Text('Change PW'),
                    ),
                    ElevatedButton(
                      key: const Key('open_delete_acct_button'),
                      onPressed: () {
                        deleteResultFuture = showDialog<bool>(
                          context: context,
                          builder: (_) => const DeleteAccountDialog(),
                        );
                      },
                      child: const Text('Delete Account'),
                    ),
                  ],
                ),
              ),
            ),
            navigatorKey: navKey,
          ),
        );
        await tester.pumpAndSettle();

        // 1. ChangePasswordDialog
        await tester.tap(find.byKey(const Key('open_change_pw_button')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('change_password_current_field')),
          'old-password',
        );
        await tester.enterText(
          find.byKey(const Key('change_password_new_field')),
          'new-password-123',
        );
        await tester.enterText(
          find.byKey(const Key('change_password_confirm_field')),
          'new-password-123',
        );
        await tester.tap(find.byKey(const Key('change_password_confirm_button')));
        await tester.pump();

        _pushInterleavedApprovalDialog(navKey.currentState!);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );

        changePwGate.complete();
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('change_password_dialog')), findsNothing);
        expect(await changeResultFuture, isNull);

        // Pop the interleaved dialog before testing DeleteAccountDialog.
        navKey.currentState!.pop();
        await tester.pumpAndSettle();

        // 2. DeleteAccountDialog
        await tester.tap(find.byKey(const Key('open_delete_acct_button')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('delete_account_password_field')),
          'new-password-123',
        );
        await tester.enterText(
          find.byKey(const Key('delete_account_confirm_field')),
          'DELETE',
        );
        await tester.tap(find.byKey(const Key('delete_account_confirm_button')));
        await tester.pump();

        _pushInterleavedApprovalDialog(navKey.currentState!);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );

        deleteAcctGate.complete();
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('delete_account_dialog')), findsNothing);
        expect(await deleteResultFuture, isNull);
      },
    );

    testWidgets(
      'FolderDialog removes itself underneath interleaved approval dialog without popping top route',
      (tester) async {
        final createFolderGate = Completer<FolderDto>();
        final navKey = GlobalKey<NavigatorState>();
        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        bridge.onCreateFolder = (_) => createFolderGate.future;

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        Future<FolderDto?>? folderFuture;
        await tester.pumpWidget(
          _wrapApp(
            container,
            Scaffold(
              body: Builder(
                builder: (context) => ElevatedButton(
                  key: const Key('open_folder_button'),
                  onPressed: () {
                    folderFuture = showDialog<FolderDto>(
                      context: context,
                      builder: (_) => const FolderDialog(),
                    );
                  },
                  child: const Text('New Folder'),
                ),
              ),
            ),
            navigatorKey: navKey,
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('open_folder_button')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('folder_name_field')),
          'Finance',
        );
        await tester.tap(find.byKey(const Key('folder_save_button')));
        await tester.pump();

        _pushInterleavedApprovalDialog(navKey.currentState!);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );

        createFolderGate.complete(
          const FolderDto(id: 'folder-finance', name: 'Finance'),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );
        expect(find.byType(FolderDialog), findsNothing);
        expect(await folderFuture, isNull);
      },
    );

    testWidgets(
      'MoveToOrgDialog removes itself underneath interleaved approval dialog without popping top route',
      (tester) async {
        final moveGate = Completer<VaultItem>();
        final navKey = GlobalKey<NavigatorState>();
        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        bridge.onMoveItemToOrg = ({
          required String id,
          required String orgId,
          required List<String> collectionIds,
          required bool confirmV1Downgrade,
        }) =>
            moveGate.future;

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        final item = await bridge.getItem('item-github');

        Future<VaultItem?>? moveFuture;
        await tester.pumpWidget(
          _wrapApp(
            container,
            Scaffold(
              body: Builder(
                builder: (context) => ElevatedButton(
                  key: const Key('open_move_button'),
                  onPressed: () {
                    moveFuture = showDialog<VaultItem>(
                      context: context,
                      builder: (_) => MoveToOrgDialog(item: item),
                    );
                  },
                  child: const Text('Move to Org'),
                ),
              ),
            ),
            navigatorKey: navKey,
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('open_move_button')));
        await tester.pumpAndSettle();

        // Pick V2 org (no downgrade prompt) + writable collection.
        await tester.tap(find.byKey(const Key('move_org_dropdown')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('move_org_option_org-v2')).last);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('move_collection_col-v2-ops')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('move_org_submit_button')));
        await tester.pump();

        _pushInterleavedApprovalDialog(navKey.currentState!);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );

        moveGate.complete(
          item.copyWith(
            organizationId: 'org-v2',
            collectionIds: const ['col-v2-ops'],
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );
        expect(find.byType(MoveToOrgDialog), findsNothing);
        expect(await moveFuture, isNull);
      },
    );

    testWidgets(
      'MobileShell pushed editor route removes itself underneath interleaved approval dialog on save',
      (tester) async {
        final createItemGate = Completer<VaultItem>();
        final navKey = GlobalKey<NavigatorState>();
        final bridge = _R2HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        bridge.onCreateItem = (_) => createItemGate.future;

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        await tester.pumpWidget(
          _wrapApp(
            container,
            const MobileShell(forceMobileMode: true),
            navigatorKey: navKey,
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('mobile_new_item_fab')));
        await tester.pumpAndSettle();
        expect(find.byType(ItemEditorPane), findsOneWidget);

        await tester.enterText(
          find.byKey(const Key('editor_name_field')),
          'Interleaved Save Item',
        );
        await tester.ensureVisible(find.byKey(const Key('editor_save_button')));
        await tester.tap(find.byKey(const Key('editor_save_button')));
        await tester.pump();

        _pushInterleavedApprovalDialog(navKey.currentState!);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );

        createItemGate.complete(
          const VaultItem(
            id: 'item-created-r2',
            name: 'Interleaved Save Item',
            data: LoginData(username: '', password: ''),
          ),
        );
        await tester.pumpAndSettle();

        // Top approval dialog must stay intact; underlying editor route must be gone.
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );
        expect(find.byType(ItemEditorPane), findsNothing);
      },
    );
  });
}
