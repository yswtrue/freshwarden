import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/frb_bridge.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';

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
      final activeItems = container.read(vaultProvider).filteredItems;
      expect(activeItems, isNotEmpty);
      expect(activeItems.every((i) => i.deletedDate == null), isTrue);

      // Search query filters by name/subtitle/URI
      notifier.setSearchQuery('github');
      final searchMatches = container.read(vaultProvider).filteredItems;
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
      final sshItems = container.read(vaultProvider).filteredItems;
      expect(sshItems, isNotEmpty);
      expect(sshItems.every((i) => i.cipherType == CipherType.sshKey), isTrue);
      notifier.clearFilters();

      // Filter by folder
      final workFolder = container.read(vaultProvider).folders.first;
      notifier.setFolderFilter(workFolder.id);
      final folderItems = container.read(vaultProvider).filteredItems;
      expect(folderItems, isNotEmpty);
      expect(folderItems.every((i) => i.folderId == workFolder.id), isTrue);
      notifier.clearFilters();

      // Trash view shows only trashed items
      final itemToTrash = activeItems.first;
      await notifier.trashItem(itemToTrash.id);
      expect(
        container.read(vaultProvider).filteredItems.any((i) => i.id == itemToTrash.id),
        isFalse,
      );

      notifier.setInTrash(true);
      final trashedItems = container.read(vaultProvider).filteredItems;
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
      await settings.setBiometricUnlockEnabled(true);

      final current = container.read(settingsProvider);
      expect(current.themeMode, AppThemeMode.dark);
      expect(current.autoLockTimeoutSeconds, 120);
      expect(current.clipboardClearSeconds, 15);
      expect(current.biometricUnlockEnabled, isTrue);
      expect(
        container.read(sessionProvider).biometricCapability?.enabledByUser,
        isTrue,
      );
    });

    test('FrbFreshWardenBridge placeholder reports NOT_WIRED cleanly', () async {
      final frb = FrbFreshWardenBridge();
      addTearDown(frb.dispose);

      await expectLater(
        frb.getStatus(),
        throwsA(
          isA<FreshWardenException>().having(
            (e) => e.code,
            'code',
            FreshWardenErrorCode.notWired,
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
