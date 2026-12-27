import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/quick_access_overlay.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/features/mobile/mobile_shell.dart';
import 'package:freshwarden_app/features/vault/desktop_shell.dart';
import 'package:freshwarden_app/features/vault/item_detail_pane.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:material_ui/material_ui.dart';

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
  group('P0 post-audit regression tests', () {
    testWidgets(
      '[P0-4] focusing or selecting text in ItemEditorPane does not trigger discard dialog',
      (tester) async {
        final fake = FakeFreshWardenBridge.seeded(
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
        final item = await fake.getItem('item-github');

        var cancelled = false;
        await tester.pumpWidget(
          _wrapEn(
            container,
            ItemEditorPane(
              editingItem: item,
              onCancel: () => cancelled = true,
              onSaved: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Tap/focus and select text across multiple fields without editing text.
        final nameFinder = find.byKey(const Key('editor_name_field'));
        await tester.tap(nameFinder);
        await tester.pump();
        final nameCtrl = tester.widget<TextField>(nameFinder).controller!;
        nameCtrl.selection = TextSelection(
          baseOffset: 0,
          extentOffset: nameCtrl.text.length,
        );
        await tester.pump();

        final userFinder = find.byKey(const Key('editor_login_username_field'));
        await tester.tap(userFinder);
        await tester.pump();
        final userCtrl = tester.widget<TextField>(userFinder).controller!;
        userCtrl.selection = const TextSelection.collapsed(offset: 2);
        await tester.pump();

        // Pressing Cancel must close directly with NO discard confirmation dialog.
        await tester.ensureVisible(
          find.byKey(const Key('editor_cancel_button')),
        );
        await tester.tap(find.byKey(const Key('editor_cancel_button')));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('editor_discard_confirm_dialog')),
          findsNothing,
        );
        expect(cancelled, isTrue);

        // Now verify actual text edits DO still show the discard dialog.
        cancelled = false;
        await tester.pumpWidget(
          _wrapEn(
            container,
            ItemEditorPane(
              key: const ValueKey('dirty_check'),
              editingItem: item,
              onCancel: () => cancelled = true,
              onSaved: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('editor_name_field')),
          'GitHub Edited',
        );
        await tester.pump();
        await tester.ensureVisible(
          find.byKey(const Key('editor_cancel_button')),
        );
        await tester.tap(find.byKey(const Key('editor_cancel_button')));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('editor_discard_confirm_dialog')),
          findsOneWidget,
        );
        expect(cancelled, isFalse);
      },
    );

    testWidgets(
      '[P0-2] QuickAccessOverlay blocks Auto-Type when collection hides passwords',
      (tester) async {
        final fake = FakeFreshWardenBridge(
          initialAuthState: SessionAuthState.unlocked,
          accountId: 'acct-1',
          email: 'ops@example.com',
          serverUrl: 'https://vault.example.com',
        )
          ..seedOrganization(
            const OrganizationDto(
              id: 'org-hidden',
              name: 'Hidden Org',
              profile: EncryptionProfile.v2,
            ),
          )
          ..seedCollection(
            const CollectionDto(
              id: 'col-hidden',
              organizationId: 'org-hidden',
              name: 'Secret Prod',
              hidePasswords: true,
            ),
          )
          ..seedItem(
            const VaultItem(
              id: 'item-hidden-login',
              name: 'Prod Login',
              organizationId: 'org-hidden',
              collectionIds: ['col-hidden'],
              data: LoginData(
                username: 'ops@example.com',
                password: 'top-secret-password',
              ),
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
          _wrapEn(
            container,
            QuickAccessOverlay(onDismiss: () {}),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('quick_access_autotype_button')));
        await tester.pump();

        expect(fake.lastAutoTyped, isNull);
        expect(
          find.byKey(const Key('quick_access_status_message')),
          findsOneWidget,
        );
        expect(
          find.textContaining('hides passwords'),
          findsOneWidget,
        );
      },
    );

    testWidgets(
      '[P0-3] ItemDetailPane disables reveal & copy on all 6 Identity/DL/Passport secret rows when hidePasswords=true',
      (tester) async {
        final fake = FakeFreshWardenBridge(
          initialAuthState: SessionAuthState.unlocked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
        )
          ..seedOrganization(
            const OrganizationDto(id: 'org-hidden', name: 'Hidden Org'),
          )
          ..seedCollection(
            const CollectionDto(
              id: 'col-hidden',
              organizationId: 'org-hidden',
              name: 'Hidden Docs',
              hidePasswords: true,
            ),
          )
          ..seedItem(
            const VaultItem(
              id: 'id-item',
              name: 'Hidden Identity',
              organizationId: 'org-hidden',
              collectionIds: ['col-hidden'],
              data: IdentityData(
                firstName: 'Alice',
                ssn: '123-45-6789',
                passportNumber: 'P-998877',
                licenseNumber: 'DL-445566',
              ),
            ),
          )
          ..seedItem(
            const VaultItem(
              id: 'dl-item',
              name: 'Hidden DL',
              organizationId: 'org-hidden',
              collectionIds: ['col-hidden'],
              data: DriversLicenseData(
                firstName: 'Alice',
                licenseNumber: 'DL-778899',
              ),
            ),
          )
          ..seedItem(
            const VaultItem(
              id: 'pp-item',
              name: 'Hidden Passport',
              organizationId: 'org-hidden',
              collectionIds: ['col-hidden'],
              data: PassportData(
                givenName: 'Alice',
                passportNumber: 'PP-112233',
                nationalIdentificationNumber: 'NID-445566',
              ),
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

        Future<void> verifyAllSecretButtonsDisabled(
          String itemId,
          List<String> forbiddenSecrets,
          int expectedSecretRowCount,
        ) async {
          await container.read(vaultProvider.notifier).selectItem(itemId);
          await tester.pumpWidget(_wrapEn(container, const ItemDetailPane()));
          await tester.pumpAndSettle();

          for (final secret in forbiddenSecrets) {
            expect(find.text(secret), findsNothing);
          }

          final revealButtons = tester
              .widgetList<IconButton>(
                find.byWidgetPredicate(
                  (w) =>
                      w is IconButton &&
                      w.icon is Icon &&
                      (w.icon as Icon).icon == Icons.visibility_outlined,
                ),
              )
              .toList();
          expect(revealButtons, hasLength(expectedSecretRowCount));
          for (final btn in revealButtons) {
            expect(btn.onPressed, isNull);
          }

          final disabledCopyButtons = tester
              .widgetList<IconButton>(
                find.byWidgetPredicate(
                  (w) =>
                      w is IconButton &&
                      w.tooltip == 'Copy' &&
                      w.onPressed == null,
                ),
              )
              .toList();
          expect(disabledCopyButtons, hasLength(expectedSecretRowCount));
        }

        await verifyAllSecretButtonsDisabled(
          'id-item',
          ['123-45-6789', 'P-998877', 'DL-445566'],
          3,
        );
        await verifyAllSecretButtonsDisabled(
          'dl-item',
          ['DL-778899'],
          1,
        );
        await verifyAllSecretButtonsDisabled(
          'pp-item',
          ['PP-112233', 'NID-445566'],
          2,
        );
      },
    );

    testWidgets(
      '[P0 Med/Low] DesktopShell shows editorHidePasswordsMsg for hidePasswords draft and MobileShell unselects All chip on collection filter',
      (tester) async {
        final fake = FakeFreshWardenBridge(
          initialAuthState: SessionAuthState.unlocked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
        )
          ..seedOrganization(
            const OrganizationDto(id: 'org-1', name: 'Org 1'),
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
              id: 'item-hidden',
              name: 'Hidden Login',
              organizationId: 'org-1',
              collectionIds: ['col-hidden'],
              data: LoginData(username: 'a', password: 'secret'),
            ),
          );
        final container = ProviderContainer(
          overrides: [
            bridgeProvider.overrideWithValue(fake),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        tester.view.physicalSize = const Size(1280, 800);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        await tester.pumpWidget(_wrapEn(container, const DesktopShell()));
        await tester.pumpAndSettle();

        fake.emitEvent(
          VaultUiEvent.desktopEditRequested(
            jsonEncode({'id': 'item-hidden', 'name': 'Updated'}),
          ),
        );
        await tester.pumpAndSettle();

        const l10n = AppLocalizations(Locale('en'));
        expect(find.text(l10n.editorHidePasswordsMsg), findsOneWidget);
        expect(find.byType(ItemEditorPane), findsNothing);

        // MobileShell: All chip must NOT be selected when collectionId != null.
        tester.view.physicalSize = const Size(390, 844);
        await tester.pumpWidget(_wrapEn(container, const MobileShell()));
        await tester.pumpAndSettle();

        container
            .read(vaultProvider.notifier)
            .setCollectionFilter('org-1', 'col-hidden');
        await tester.pumpAndSettle();

        final allChip = tester.widget<ChoiceChip>(
          find.widgetWithText(ChoiceChip, 'All'),
        );
        expect(allChip.selected, isFalse);
      },
    );

    testWidgets(
      '[P0 Med/Low] cancelling MoveToOrgDialog after Discard & Move preserves dirty protection',
      (tester) async {
        final fake = FakeFreshWardenBridge.seeded(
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
        final item = await fake.getItem('item-github');

        var cancelled = false;
        await tester.pumpWidget(
          _wrapEn(
            container,
            ItemEditorPane(
              editingItem: item,
              onCancel: () => cancelled = true,
              onSaved: (_) {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('editor_name_field')),
          'Unsaved Change',
        );
        await tester.pump();

        // Click Move to Org -> Discard & Move -> Cancel MoveToOrgDialog.
        await tester.tap(find.byKey(const Key('editor_move_to_org_button')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('editor_move_discard_button')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('move_org_cancel_button')));
        await tester.pumpAndSettle();

        // Because MoveToOrgDialog was cancelled, dirty protection must remain active!
        await tester.ensureVisible(
          find.byKey(const Key('editor_cancel_button')),
        );
        await tester.tap(find.byKey(const Key('editor_cancel_button')));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('editor_discard_confirm_dialog')),
          findsOneWidget,
        );
        expect(cancelled, isFalse);
      },
    );

    test(
      '[P1] filteredVaultItemsProvider and vaultSidebarCountsProvider compute expected results',
      () async {
        final fake = FakeFreshWardenBridge.seeded(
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

        final counts = container.read(vaultSidebarCountsProvider);
        final vault = container.read(vaultProvider);
        final activeCount = vault.items.where((i) => !i.isTrashed).length;
        expect(counts.activeTotal, activeCount);
        expect(
          counts.favorites,
          vault.items.where((i) => !i.isTrashed && i.favorite).length,
        );

        final filtered = container.read(filteredVaultItemsProvider);
        expect(filtered.length, activeCount);

        container
            .read(settingsProvider.notifier)
            .setVaultSortOrder(VaultSortOrder.recentlyModified);
        final byModified = container.read(filteredVaultItemsProvider);
        expect(byModified.length, activeCount);
      },
    );
  });
}
