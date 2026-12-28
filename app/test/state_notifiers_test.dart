import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/frb_bridge.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/vault/item_list_pane.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';

class _LockedApiKeyFakeBridge extends FakeFreshWardenBridge {
  _LockedApiKeyFakeBridge({
    super.initialAuthState,
  });

  int listItemsCalls = 0;

  @override
  Future<SessionStatus> loginApiKey({
    required String serverUrl,
    String? customCaPem,
    required String clientId,
    required String clientSecret,
  }) async {
    return SessionStatus(
      authState: SessionAuthState.locked,
      accountId: 'acct-api-locked',
      serverUrl: serverUrl,
      online: false,
    );
  }

  @override
  Future<List<VaultItemSummary>> listItems() {
    listItemsCalls++;
    return super.listItems();
  }
}

void main() {
  group('SessionNotifier', () {
    test('test_session_notifier_tracks_login_unlock_offline_and_lock_wipe', () async {
      final fakeBridge = FakeFreshWardenBridge.seeded();
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(fakeBridge),
        ],
      );
      addTearDown(container.dispose);

      // Initial state starts logged out before initialize()
      expect(container.read(sessionProvider).authState, SessionAuthState.loggedOut);

      // Login with password -> unlocked & loads vault items
      await container.read(sessionProvider.notifier).loginPassword(
            serverUrl: 'https://vault.example.com',
            email: 'alice@example.com',
            password: 'correct-horse-battery-staple',
          );

      final loggedInSession = container.read(sessionProvider);
      expect(loggedInSession.authState, SessionAuthState.unlocked);
      expect(loggedInSession.email, 'alice@example.com');
      expect(loggedInSession.online, isTrue);

      final vaultAfterLogin = container.read(vaultProvider);
      expect(vaultAfterLogin.items, isNotEmpty);
      expect(vaultAfterLogin.folders, isNotEmpty);
      expect(vaultAfterLogin.organizations, isNotEmpty);

      // Select an item so decrypted secret is held in vaultProvider state
      await container.read(vaultProvider.notifier).selectItem(vaultAfterLogin.items.first.id);
      expect(container.read(vaultProvider).selectedItem, isNotNull);

      // Offline sync transition: bridge goes offline, sync marks session offline without wiping
      fakeBridge.setOffline(true);
      await container.read(sessionProvider.notifier).sync();
      expect(container.read(sessionProvider).online, isFalse);
      expect(container.read(sessionProvider).authState, SessionAuthState.unlocked);

      // Emit VaultUiEvent.locked -> MUST immediately clear all in-memory vault data
      fakeBridge.emitEvent(const VaultUiEvent.locked());
      await Future<void>.delayed(Duration.zero);

      final lockedSession = container.read(sessionProvider);
      expect(lockedSession.authState, SessionAuthState.locked);
      final wipedVault = container.read(vaultProvider);
      expect(wipedVault.items, isEmpty);
      expect(wipedVault.selectedItem, isNull);
      expect(wipedVault.selectedItemId, isNull);
      expect(wipedVault.folders, isEmpty);
      expect(wipedVault.organizations, isEmpty);
      expect(wipedVault.collections, isEmpty);

      // Unlock with password while still offline -> unlocked in offline read-only mode
      await container.read(sessionProvider.notifier).unlockWithPassword(
            accountId: lockedSession.accountId!,
            password: 'correct-horse-battery-staple',
          );
      final unlockedOffline = container.read(sessionProvider);
      expect(unlockedOffline.authState, SessionAuthState.unlocked);
      expect(unlockedOffline.online, isFalse);
      expect(container.read(vaultProvider).items, isNotEmpty);
    });

    test('loginApiKey skips loadAll and clears vault when bridge returns locked status', () async {
      final bridge = _LockedApiKeyFakeBridge(
        initialAuthState: SessionAuthState.loggedOut,
      );
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(bridge),
        ],
      );
      addTearDown(container.dispose);

      // Seed in-memory vault state first via password login so we also confirm
      // locked API-key login clears it without invoking loadAll().
      await container.read(sessionProvider.notifier).loginPassword(
            serverUrl: 'https://vault.example.com',
            email: 'alice@example.com',
            password: 'correct-horse-battery-staple',
          );
      expect(container.read(vaultProvider).items, isNotEmpty);
      bridge.listItemsCalls = 0;

      await container.read(sessionProvider.notifier).loginApiKey(
            serverUrl: 'https://vault.example.com',
            clientId: 'user.api-id',
            clientSecret: 'super-secret',
          );

      final session = container.read(sessionProvider);
      expect(session.authState, SessionAuthState.locked);
      expect(session.accountId, 'acct-api-locked');
      expect(session.online, isFalse);
      expect(bridge.listItemsCalls, 0);
      expect(container.read(vaultProvider).items, isEmpty);
    });
  });

  group('VaultNotifier', () {
    test('test_vault_notifier_filters_by_search_folder_type_and_trash', () async {
      final fakeBridge = FakeFreshWardenBridge.seeded();
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(fakeBridge),
        ],
      );
      addTearDown(container.dispose);

      await container.read(sessionProvider.notifier).loginPassword(
            serverUrl: 'https://vault.example.com',
            email: 'alice@example.com',
            password: 'correct-horse-battery-staple',
          );

      final notifier = container.read(vaultProvider.notifier);

      // Default view excludes trashed items
      final activeItems = filterAndRankVaultItems(container.read(vaultProvider));
      expect(activeItems, isNotEmpty);
      expect(activeItems.every((i) => i.deletedDate == null), isTrue);

      // Search query filters by name/subtitle/URI
      notifier.setSearchQuery('github');
      final searchMatches =
          filterAndRankVaultItems(container.read(vaultProvider));
      expect(searchMatches, isNotEmpty);
      expect(
        searchMatches.every(
          (i) =>
              i.name.toLowerCase().contains('github') ||
              (i.subtitle?.toLowerCase().contains('github') ?? false) ||
              i.uris.any((u) => u.toLowerCase().contains('github')),
        ),
        isTrue,
      );
      notifier.clearFilters();

      // Filter by cipher type
      notifier.setCipherTypeFilter(CipherType.sshKey);
      final sshItems = filterAndRankVaultItems(container.read(vaultProvider));
      expect(sshItems, isNotEmpty);
      expect(sshItems.every((i) => i.cipherType == CipherType.sshKey), isTrue);
      notifier.clearFilters();

      // Filter by folder
      final workFolder = container.read(vaultProvider).folders.first;
      notifier.setFolderFilter(workFolder.id);
      final folderItems =
          filterAndRankVaultItems(container.read(vaultProvider));
      expect(folderItems, isNotEmpty);
      expect(folderItems.every((i) => i.folderId == workFolder.id), isTrue);
      notifier.clearFilters();

      // Trash view shows only trashed items
      final itemToTrash = activeItems.first;
      await notifier.trashItem(itemToTrash.id);
      expect(
        filterAndRankVaultItems(container.read(vaultProvider))
            .any((i) => i.id == itemToTrash.id),
        isFalse,
      );

      notifier.setInTrash(true);
      final trashedItems =
          filterAndRankVaultItems(container.read(vaultProvider));
      expect(trashedItems.any((i) => i.id == itemToTrash.id), isTrue);
      expect(trashedItems.every((i) => i.deletedDate != null), isTrue);
    });

    test('enforces V2->V1 downgrade confirmation, read-only, and signature-invalid guards', () async {
      final fakeBridge = FakeFreshWardenBridge.seeded();
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(fakeBridge),
        ],
      );
      addTearDown(container.dispose);

      await container.read(sessionProvider.notifier).loginPassword(
            serverUrl: 'https://vault.example.com',
            email: 'alice@example.com',
            password: 'correct-horse-battery-staple',
          );

      final vault = container.read(vaultProvider.notifier);

      await expectLater(
        vault.moveItemToOrg(
          id: 'item-github',
          orgId: 'org-v1',
          collectionIds: ['col-shared'],
        ),
        throwsA(
          isA<FreshWardenException>().having(
            (e) => e.code,
            'code',
            FreshWardenErrorCode.downgradeConfirmationRequired,
          ),
        ),
      );

      final downgraded = await vault.moveItemToOrg(
        id: 'item-github',
        orgId: 'org-v1',
        collectionIds: ['col-shared'],
        confirmV1Downgrade: true,
      );
      expect(downgraded.profile, EncryptionProfile.v1);
      expect(downgraded.organizationId, 'org-v1');

      await expectLater(
        vault.updateItem(
          'item-readonly',
          const NewVaultItem(name: 'Mutate', data: LoginData()),
        ),
        throwsA(
          isA<FreshWardenException>().having(
            (e) => e.code,
            'code',
            FreshWardenErrorCode.readOnlyCollection,
          ),
        ),
      );

      await expectLater(
        vault.updateItem(
          'item-tampered',
          const NewVaultItem(name: 'Mutate', data: LoginData()),
        ),
        throwsA(
          isA<FreshWardenException>().having(
            (e) => e.code,
            'code',
            FreshWardenErrorCode.signatureInvalid,
          ),
        ),
      );
    });

    test('updateItem clears nullable fields notes, folderId, and organizationId to null', () async {
      final fakeBridge = FakeFreshWardenBridge.seeded();
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(fakeBridge),
        ],
      );
      addTearDown(container.dispose);

      await container.read(sessionProvider.notifier).loginPassword(
            serverUrl: 'https://vault.example.com',
            email: 'alice@example.com',
            password: 'correct-horse-battery-staple',
          );

      final before = await fakeBridge.getItem('item-github');
      expect(before.notes, isNotNull);
      expect(before.folderId, isNotNull);

      final updated = await container.read(vaultProvider.notifier).updateItem(
            'item-github',
            const NewVaultItem(
              name: 'GitHub Cleared',
              notes: null,
              folderId: null,
              organizationId: null,
              data: LoginData(username: 'alice@example.com'),
            ),
          );

      expect(updated.name, 'GitHub Cleared');
      expect(updated.notes, isNull);
      expect(updated.folderId, isNull);
      expect(updated.organizationId, isNull);
      expect(updated.attachments, hasLength(1));
      expect(updated.profile, EncryptionProfile.v2);
      expect(updated.signature, SignatureStatus.verified);

      final refetched = await fakeBridge.getItem('item-github');
      expect(refetched.notes, isNull);
      expect(refetched.folderId, isNull);
      expect(refetched.organizationId, isNull);
    });

    test('in-flight loadAll and selectItem do not repopulate state after lock clears it', () async {
      final listGate = Completer<void>();
      final itemGate = Completer<void>();
      final delayedBridge = _DelayedReadBridge(
        listGate: listGate,
        itemGate: itemGate,
      );
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(delayedBridge),
        ],
      );
      addTearDown(container.dispose);

      await delayedBridge.loginPassword(
        serverUrl: 'https://vault.example.com',
        email: 'alice@example.com',
        password: 'correct-horse-battery-staple',
      );
      await container.read(sessionProvider.notifier).initialize();
      expect(container.read(vaultProvider).items, isNotEmpty);

      // Gate subsequent reads to simulate in-flight IPC during lock
      delayedBridge.gateReads = true;

      final loadFuture = container.read(vaultProvider.notifier).loadAll();
      final selectFuture = container.read(vaultProvider.notifier).selectItem('item-github');

      // Emit VaultUiEvent.locked while both futures are still awaiting
      delayedBridge.emitEvent(const VaultUiEvent.locked());
      await Future<void>.delayed(Duration.zero);

      expect(container.read(sessionProvider).authState, SessionAuthState.locked);
      expect(container.read(vaultProvider).items, isEmpty);
      expect(container.read(vaultProvider).selectedItem, isNull);
      expect(container.read(vaultProvider).selectedItemId, isNull);

      // Now allow the stale in-flight responses to resolve
      listGate.complete();
      itemGate.complete();
      await Future.wait([loadFuture, selectFuture]);

      // Epoch guard must prevent stale writes from repopulating decrypted data
      final vaultAfterResolve = container.read(vaultProvider);
      expect(vaultAfterResolve.items, isEmpty);
      expect(vaultAfterResolve.folders, isEmpty);
      expect(vaultAfterResolve.organizations, isEmpty);
      expect(vaultAfterResolve.collections, isEmpty);
      expect(vaultAfterResolve.selectedItem, isNull);
      expect(vaultAfterResolve.selectedItemId, isNull);
      expect(vaultAfterResolve.isLoading, isFalse);
    });
  });

  group('SettingsNotifier & Bridges', () {
    test('persists settings and updates biometric opt-in on bridge', () async {
      final fakeBridge = FakeFreshWardenBridge.seeded();
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(fakeBridge),
        ],
      );
      addTearDown(container.dispose);

      final settings = container.read(settingsProvider.notifier);
      settings.setThemeMode(AppThemeMode.dark);
      settings.setAutoLockTimeoutSeconds(120);
      settings.setClipboardClearSeconds(15);
      settings.setAutoPromptSystemAuthOnLock(true);
      await settings.setBiometricUnlockEnabled(true);

      final current = container.read(settingsProvider);
      expect(current.themeMode, AppThemeMode.dark);
      expect(current.autoLockTimeoutSeconds, 120);
      expect(current.autoLockOnExitOnly, isFalse);
      expect(current.autoLockTimeoutDuration, const Duration(seconds: 120));
      expect(current.effectiveAutoLockTimeoutSeconds, 120);
      expect(fakeBridge.lastAutoLockTimeoutSeconds, 120);
      expect(current.clipboardClearSeconds, 15);
      expect(current.autoPromptSystemAuthOnLock, isTrue);
      expect(current.biometricUnlockEnabled, isTrue);
      expect(
        container.read(sessionProvider).biometricCapability?.enabledByUser,
        isTrue,
      );

      settings.setAutoLockOnExitOnly(true);
      final exitOnly = container.read(settingsProvider);
      expect(exitOnly.autoLockOnExitOnly, isTrue);
      expect(exitOnly.autoLockTimeoutSeconds, 120);
      expect(exitOnly.autoLockTimeoutDuration, Duration.zero);
      expect(exitOnly.effectiveAutoLockTimeoutSeconds, 0);
      expect(fakeBridge.lastAutoLockTimeoutSeconds, 0);

      settings.setAutoLockOnExitOnly(false);
      final restored = container.read(settingsProvider);
      expect(restored.autoLockOnExitOnly, isFalse);
      expect(restored.autoLockTimeoutDuration, const Duration(seconds: 120));
      expect(restored.effectiveAutoLockTimeoutSeconds, 120);
      expect(fakeBridge.lastAutoLockTimeoutSeconds, 120);
    });

    test('JsonFileSettingsStorage serializes concurrent writes atomically without temp leftovers', () async {
      final tmpDir = await Directory.systemTemp.createTemp('fw-settings-test-');
      addTearDown(() async {
        if (await tmpDir.exists()) {
          await tmpDir.delete(recursive: true);
        }
      });
      final settingsFile = File('${tmpDir.path}/settings.json');
      final storage = JsonFileSettingsStorage(file: settingsFile);

      await Future.wait([
        for (var i = 0; i < 8; i++)
          storage.write({
            'autoLockOnExitOnly': i.isOdd,
            'clipboardClearSeconds': 10 + i,
          }),
      ]);

      final decoded =
          jsonDecode(await settingsFile.readAsString()) as Map<String, Object?>;
      expect(decoded['autoLockOnExitOnly'], isTrue);
      expect(decoded['clipboardClearSeconds'], 17);

      final entries = await tmpDir.list().toList();
      final leftovers =
          entries.where((e) => e.path.contains('.tmp.')).toList();
      expect(leftovers, isEmpty);
    });

    test('SettingsNotifier.loadFromStorage preserves dirty autoLockOnExitOnly edited while reading', () async {
      final readGate = Completer<Map<String, Object?>?>();
      final storage = _GatedSettingsStorage(readGate: readGate);
      final fakeBridge = FakeFreshWardenBridge(
        initialAuthState: SessionAuthState.unlocked,
      );
      addTearDown(fakeBridge.dispose);
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(fakeBridge),
          settingsStorageProvider.overrideWithValue(storage),
        ],
      );
      addTearDown(container.dispose);

      final loadFuture = container.read(settingsProvider.notifier).loadFromStorage();
      container.read(settingsProvider.notifier).setAutoLockOnExitOnly(true);
      readGate.complete({
        'autoLockOnExitOnly': false,
        'autoLockTimeoutSeconds': 180,
      });
      await loadFuture;

      final current = container.read(settingsProvider);
      expect(current.autoLockOnExitOnly, isTrue);
      expect(current.autoLockTimeoutSeconds, 180);
      expect(storage.lastWritten?['autoLockOnExitOnly'], isTrue);
      expect(storage.lastWritten?['autoLockTimeoutSeconds'], 180);
    });

    test('SessionNotifier.unlockWithBiometrics unlocks offline immediately and reconnects in background', () async {
      final syncGate = Completer<void>();
      final bridge = _OfflineBiometricUnlockBridge(syncGate: syncGate);
      addTearDown(bridge.dispose);
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(bridge)],
      );
      addTearDown(container.dispose);

      await container.read(sessionProvider.notifier).initialize();
      await container
          .read(sessionProvider.notifier)
          .unlockWithBiometrics(accountId: 'acct-1');

      expect(container.read(sessionProvider).isUnlocked, isTrue);
      expect(container.read(sessionProvider).online, isFalse);
      expect(
        container.read(vaultProvider).items.map((i) => i.id),
        contains('item-bio-local'),
      );
      expect(bridge.syncCalls, 1);

      bridge.nextOnline = true;
      syncGate.complete();
      await Future<void>.delayed(const Duration(milliseconds: 30));

      expect(container.read(sessionProvider).isUnlocked, isTrue);
      expect(container.read(sessionProvider).online, isTrue);
      expect(container.read(sessionProvider).error, isNull);
    });

    test('SessionNotifier.unlockWithBiometrics stays unlocked offline when background sync fails', () async {
      final syncGate = Completer<void>();
      final bridge = _OfflineBiometricUnlockBridge(
        syncGate: syncGate,
        syncError: const FreshWardenException(
          code: FreshWardenErrorCode.networkRequired,
          message: 'offline',
        ),
      );
      addTearDown(bridge.dispose);
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(bridge)],
      );
      addTearDown(container.dispose);

      await container.read(sessionProvider.notifier).initialize();
      await container
          .read(sessionProvider.notifier)
          .unlockWithBiometrics(accountId: 'acct-1');
      syncGate.complete();
      await Future<void>.delayed(const Duration(milliseconds: 30));

      expect(container.read(sessionProvider).isUnlocked, isTrue);
      expect(container.read(sessionProvider).online, isFalse);
      expect(container.read(sessionProvider).error, isNull);
    });

    test('FrbFreshWardenBridge reports PlatformUnavailable when native lib is absent', () async {
      final frb = FrbFreshWardenBridge();
      addTearDown(frb.dispose);

      await expectLater(
        frb.getStatus(),
        throwsA(
          isA<FreshWardenException>().having(
            (e) => e.code,
            'code',
            FreshWardenErrorCode.platformUnavailable,
          ),
        ),
      );
    });
  });

  group('FreshWardenApp shell', () {
    testWidgets('routes between loggedOut, unlocked, and locked states', (tester) async {
      final fakeBridge = FakeFreshWardenBridge.seeded();
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(fakeBridge),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('FreshWarden — Sign In'), findsOneWidget);

      await fakeBridge.loginPassword(
        serverUrl: 'https://vault.example.com',
        email: 'alice@example.com',
        password: 'pw',
      );
      final container = ProviderScope.containerOf(
        tester.element(find.byType(FreshWardenApp)),
      );
      await container.read(sessionProvider.notifier).initialize();
      await tester.pumpAndSettle();

      expect(find.text('FreshWarden — Vault Unlocked'), findsOneWidget);

      fakeBridge.emitEvent(const VaultUiEvent.locked());
      await tester.pumpAndSettle();

      expect(find.text('FreshWarden — Locked'), findsOneWidget);
    });
  });
}

class _DelayedReadBridge extends FakeFreshWardenBridge {
  _DelayedReadBridge({
    required this.listGate,
    required this.itemGate,
  }) : super() {
    seedItem(
      const VaultItem(
        id: 'item-github',
        name: 'GitHub',
        data: LoginData(username: 'alice@example.com', password: 'secret'),
        profile: EncryptionProfile.v2,
        signature: SignatureStatus.verified,
      ),
    );
  }

  final Completer<void> listGate;
  final Completer<void> itemGate;
  bool gateReads = false;

  @override
  Future<List<VaultItemSummary>> listItems() async {
    final result = await super.listItems();
    if (gateReads && !listGate.isCompleted) {
      await listGate.future;
    }
    return result;
  }

  @override
  Future<VaultItem> getItem(String id) async {
    final result = await super.getItem(id);
    if (gateReads && !itemGate.isCompleted) {
      await itemGate.future;
    }
    return result;
  }
}

class _GatedSettingsStorage implements SettingsStorage {
  _GatedSettingsStorage({required this.readGate});

  final Completer<Map<String, Object?>?> readGate;
  Map<String, Object?>? lastWritten;

  @override
  Future<Map<String, Object?>?> read() => readGate.future;

  @override
  Future<void> write(Map<String, Object?> values) async {
    lastWritten = Map<String, Object?>.from(values);
  }
}

class _OfflineBiometricUnlockBridge extends FakeFreshWardenBridge {
  _OfflineBiometricUnlockBridge({
    required this.syncGate,
    this.syncError,
  }) : super(
          initialAuthState: SessionAuthState.locked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
          online: false,
          biometricCapability: const BiometricCapabilityDto(
            available: true,
            enabledByUser: true,
            assurance: BiometricAssurance.hardwareBound,
          ),
        ) {
    seedItem(
      const VaultItem(
        id: 'item-bio-local',
        name: 'Local Item',
        data: LoginData(username: 'alice', password: 'pw'),
      ),
    );
  }

  final Completer<void> syncGate;
  final FreshWardenException? syncError;
  bool nextOnline = false;
  int syncCalls = 0;
  bool _unlocked = false;

  @override
  Future<SessionStatus> getStatus() async {
    final base = await super.getStatus();
    return SessionStatus(
      authState:
          _unlocked ? SessionAuthState.unlocked : base.authState,
      accountId: base.accountId,
      email: base.email,
      serverUrl: base.serverUrl,
      online: nextOnline,
      encryptionProfile: base.encryptionProfile,
      lastSyncUtc: base.lastSyncUtc,
    );
  }

  @override
  Future<SessionStatus> unlockWithBiometrics({required String accountId}) async {
    _unlocked = true;
    await super.unlockWithBiometrics(accountId: accountId);
    return SessionStatus(
      authState: SessionAuthState.unlocked,
      accountId: accountId,
      email: 'alice@example.com',
      serverUrl: 'https://vault.example.com',
      online: false,
      encryptionProfile: EncryptionProfile.v2,
    );
  }

  @override
  Future<SessionStatus> sync() async {
    syncCalls += 1;
    await syncGate.future;
    final err = syncError;
    if (err != null) {
      throw err;
    }
    return getStatus();
  }
}
