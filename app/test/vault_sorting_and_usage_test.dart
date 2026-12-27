import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/quick_access_overlay.dart';
import 'package:freshwarden_app/features/mobile/mobile_shell.dart';
import 'package:freshwarden_app/features/vault/desktop_shell.dart';
import 'package:freshwarden_app/features/vault/item_list_pane.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:freshwarden_app/state/vault_notifier.dart';
import 'package:material_ui/material_ui.dart';

Widget _wrapApp(ProviderContainer container, Widget child) {
  return UncontrolledProviderScope(
    container: container,
    child: MaterialApp(
      localizationsDelegates: const [AppLocalizations.delegate],
      supportedLocales: AppLocalizations.supportedLocales,
      home: Scaffold(body: child),
    ),
  );
}

void main() {
  test('filterAndRankVaultItems sorts by name, recentlyUsed, and recentlyModified', () {
    const a = VaultItemSummary(
      id: 'a',
      cipherType: CipherType.login,
      name: 'Alpha',
      revisionDate: '2026-12-01T00:00:00Z',
    );
    const b = VaultItemSummary(
      id: 'b',
      cipherType: CipherType.login,
      name: 'Beta',
      revisionDate: '2026-12-10T00:00:00Z',
      lastUsedUtc: 1000,
    );
    const c = VaultItemSummary(
      id: 'c',
      cipherType: CipherType.login,
      name: 'Gamma',
      revisionDate: '2026-12-05T00:00:00Z',
      lastUsedUtc: 2000,
    );
    const vault = VaultState(items: [c, a, b]);

    expect(
      filterAndRankVaultItems(vault, sortOrder: VaultSortOrder.nameAsc)
          .map((e) => e.id)
          .toList(),
      ['a', 'b', 'c'],
    );
    expect(
      filterAndRankVaultItems(vault, sortOrder: VaultSortOrder.recentlyUsed)
          .map((e) => e.id)
          .toList(),
      ['c', 'b', 'a'],
    );
    expect(
      filterAndRankVaultItems(vault, sortOrder: VaultSortOrder.recentlyModified)
          .map((e) => e.id)
          .toList(),
      ['b', 'c', 'a'],
    );
  });

  test('SettingsNotifier persists and restores vaultSortOrder', () async {
    final storage = InMemorySettingsStorage();
    final container = ProviderContainer(
      overrides: [settingsStorageProvider.overrideWithValue(storage)],
    );
    addTearDown(container.dispose);

    expect(
      container.read(settingsProvider).vaultSortOrder,
      VaultSortOrder.nameAsc,
    );
    container
        .read(settingsProvider.notifier)
        .setVaultSortOrder(VaultSortOrder.recentlyUsed);
    await Future<void>.delayed(Duration.zero);

    final restored = ProviderContainer(
      overrides: [settingsStorageProvider.overrideWithValue(storage)],
    );
    addTearDown(restored.dispose);
    await restored.read(settingsProvider.notifier).loadFromStorage();
    expect(
      restored.read(settingsProvider).vaultSortOrder,
      VaultSortOrder.recentlyUsed,
    );
  });

  test('VaultItemUsedEvent updates state.items immediately', () async {
    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
    );
    final container = ProviderContainer(
      overrides: [bridgeProvider.overrideWithValue(bridge)],
    );
    addTearDown(() {
      container.dispose();
      bridge.dispose();
    });

    await container.read(sessionProvider.notifier).initialize();
    await container.read(vaultProvider.notifier).loadAll();

    bridge.emitEvent(
      const VaultUiEvent.itemUsed(id: 'item-note', lastUsedUtc: 123456789),
    );
    await Future<void>.delayed(Duration.zero);

    final updated = container
        .read(vaultProvider)
        .items
        .firstWhere((item) => item.id == 'item-note');
    expect(updated.lastUsedUtc, 123456789);
  });

  testWidgets('copying password in ItemDetailPane records usage and re-sorts desktop list',
      (tester) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
    );
    final storage = InMemorySettingsStorage();
    final container = ProviderContainer(
      overrides: [
        bridgeProvider.overrideWithValue(bridge),
        settingsStorageProvider.overrideWithValue(storage),
      ],
    );
    addTearDown(() {
      container.dispose();
      bridge.dispose();
    });

    await container.read(sessionProvider.notifier).initialize();
    await container.read(vaultProvider.notifier).loadAll();

    await tester.pumpWidget(_wrapApp(container, const DesktopShell()));
    await tester.pumpAndSettle();

    // Switch sort order to Recently Used via UI menu button.
    await tester.tap(find.byKey(const Key('vault_sort_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('vault_sort_option_recent')));
    await tester.pumpAndSettle();
    expect(
      container.read(settingsProvider).vaultSortOrder,
      VaultSortOrder.recentlyUsed,
    );

    // Select item-github and copy its password.
    await tester.tap(find.byKey(const Key('vault_list_item_item-github')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('copy_password_button')));
    await tester.pumpAndSettle();

    final ranked = filterAndRankVaultItems(
      container.read(vaultProvider),
      sortOrder: container.read(settingsProvider).vaultSortOrder,
    );
    expect(ranked.first.id, 'item-github');
    expect(ranked.first.lastUsedUtc, isNotNull);
  });

  testWidgets('QuickAccessOverlay copy records usage', (tester) async {
    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
    );
    final container = ProviderContainer(
      overrides: [bridgeProvider.overrideWithValue(bridge)],
    );
    addTearDown(() {
      container.dispose();
      bridge.dispose();
    });

    await container.read(sessionProvider.notifier).initialize();
    await container.read(vaultProvider.notifier).loadAll();

    await tester.pumpWidget(
      _wrapApp(
        container,
        QuickAccessOverlay(onDismiss: () {}),
      ),
    );
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('quick_access_search_field')),
      'GitHub',
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('quick_access_copy_password_button')));
    await tester.pumpAndSettle();

    final usedItems = container
        .read(vaultProvider)
        .items
        .where((i) => i.lastUsedUtc != null)
        .toList();
    expect(usedItems, isNotEmpty);
  });

  testWidgets('MobileShell exposes sort menu button', (tester) async {
    tester.view.physicalSize = const Size(400, 820);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
    );
    final container = ProviderContainer(
      overrides: [bridgeProvider.overrideWithValue(bridge)],
    );
    addTearDown(() {
      container.dispose();
      bridge.dispose();
    });

    await container.read(sessionProvider.notifier).initialize();
    await container.read(vaultProvider.notifier).loadAll();

    await tester.pumpWidget(_wrapApp(container, const MobileShell()));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('mobile_vault_sort_button')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('vault_sort_option_modified')));
    await tester.pumpAndSettle();

    expect(
      container.read(settingsProvider).vaultSortOrder,
      VaultSortOrder.recentlyModified,
    );
  });
}
