import 'dart:async';
import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/frb_bridge.dart';
import 'package:freshwarden_app/bridge/generated/dto.dart' as ffi_dto;
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/quick_access_overlay.dart';
import 'package:freshwarden_app/features/desktop/quick_access_window.dart';
import 'package:freshwarden_app/features/desktop/settings/settings_sections.dart';
import 'package:freshwarden_app/features/editor/attachments_section.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/features/mobile/mobile_platform_channel.dart';
import 'package:freshwarden_app/features/mobile/mobile_shell.dart';
import 'package:freshwarden_app/features/vault/desktop_shell.dart';
import 'package:freshwarden_app/features/vault/item_detail_pane.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:material_ui/material_ui.dart';

class _TestMobileHost implements MobilePlatformHost {
  final List<String> clearedAccounts = [];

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
  Future<String?> scanQrCode() async => null;

  @override
  Future<List<Map<String, Object?>>> drainPendingAutofillUsage({
    String? accountId,
  }) async =>
      const [];

  @override
  Future<String?> getNoBackupDir() async =>
      '/data/user/10/com.freshwarden/no_backup';

  @override
  Future<bool> enrollBiometricUserKey({
    required String accountId,
    required String reason,
  }) async =>
      true;

  @override
  Future<void> clearBiometricUserKey({required String accountId}) async {
    clearedAccounts.add(accountId);
  }
}

class _InterceptingFakeBridge extends FakeFreshWardenBridge {
  _InterceptingFakeBridge({
    super.initialAuthState = SessionAuthState.unlocked,
  }) : super(
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
        );

  Future<VaultItem> Function(String id)? onGetItem;
  Future<VaultItem> Function(NewVaultItem item)? onCreateItem;
  Future<TotpCodeDto> Function(String secret)? onComputeTotp;
  int uploadAttachmentCalls = 0;
  int getStatusCalls = 0;

  @override
  Future<SessionStatus> getStatus() {
    getStatusCalls += 1;
    return super.getStatus();
  }

  @override
  Future<VaultItem> getItem(String id) {
    final hook = onGetItem;
    if (hook != null) return hook(id);
    return super.getItem(id);
  }

  @override
  Future<VaultItem> createItem(NewVaultItem item) {
    final hook = onCreateItem;
    if (hook != null) return hook(item);
    return super.createItem(item);
  }

  @override
  Future<TotpCodeDto> computeTotp(String secret) {
    final hook = onComputeTotp;
    if (hook != null) return hook(secret);
    return super.computeTotp(secret);
  }

  @override
  Future<AttachmentMeta> uploadAttachment({
    required String cipherId,
    required String fileName,
    required List<int> bytes,
  }) {
    uploadAttachmentCalls += 1;
    return super.uploadAttachment(
      cipherId: cipherId,
      fileName: fileName,
      bytes: bytes,
    );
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

  group('Final-scan polish regression tests (F-2, F-3, F-4, F-10, QuickAccess, Unlock)',
      () {
    testWidgets(
      '[F-2] mobile dirty-editor Discard pops cleanly without recursion and PopScope blocks pop while saving',
      (tester) async {
        final saveCompleter = Completer<VaultItem>();
        final fake = _InterceptingFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        )
          ..seedItem(
            const VaultItem(
              id: 'item-1',
              name: 'Existing Item',
              data: LoginData(username: 'u', password: 'p'),
            ),
          )
          ..onCreateItem = (_) => saveCompleter.future;
        final container = ProviderContainer(
          overrides: [
            bridgeProvider.overrideWithValue(fake),
            settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
          ],
        );
        addTearDown(() {
          if (!saveCompleter.isCompleted) {
            saveCompleter.complete(
              const VaultItem(
                id: 'created-1',
                name: 'Saved',
                data: LoginData(),
              ),
            );
          }
          container.dispose();
          fake.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        tester.view.physicalSize = const Size(390, 844);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });

        await tester.pumpWidget(_wrapEn(container, const MobileShell()));
        await tester.pumpAndSettle();

        // Open new-item editor on MobileShell.
        await tester.tap(find.byKey(const Key('mobile_new_item_fab')));
        await tester.pumpAndSettle();
        expect(find.byType(ItemEditorPane), findsOneWidget);

        // Dirty the form.
        await tester.enterText(
          find.byKey(const Key('editor_name_field')),
          'Dirty Mobile Draft',
        );
        await tester.pump();

        // Tap Cancel -> Discard dialog appears.
        await tester.ensureVisible(
          find.byKey(const Key('editor_cancel_button')),
        );
        await tester.tap(find.byKey(const Key('editor_cancel_button')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('editor_discard_confirm_dialog')),
          findsOneWidget,
        );

        // Confirm Discard -> must pop cleanly WITHOUT re-opening the dialog!
        await tester.tap(find.byKey(const Key('editor_discard_confirm_button')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('editor_discard_confirm_dialog')),
          findsNothing,
        );
        expect(find.byType(ItemEditorPane), findsNothing);
        expect(find.byKey(const Key('mobile_new_item_fab')), findsOneWidget);

        // Re-open editor and trigger save to verify PopScope.canPop is false while _isSaving == true.
        await tester.tap(find.byKey(const Key('mobile_new_item_fab')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('editor_name_field')),
          'In-Flight Save',
        );
        await tester.pump();
        await tester.ensureVisible(find.byKey(const Key('editor_save_button')));
        await tester.tap(find.byKey(const Key('editor_save_button')));
        await tester.pump();

        final popScope = tester.widget<PopScope<Object?>>(
          find.descendant(
            of: find.byType(ItemEditorPane),
            matching: find.byWidgetPredicate((w) => w is PopScope),
          ),
        );
        expect(popScope.canPop, isFalse);

        saveCompleter.complete(
          const VaultItem(
            id: 'created-1',
            name: 'In-Flight Save',
            data: LoginData(),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byType(ItemEditorPane), findsNothing);
      },
    );

    testWidgets(
      '[F-3] VaultItemSafety.evaluate and AttachmentsSection evaluate item, summary, and fallbackItem independently fail-closed',
      (tester) async {
        const collections = [
          CollectionDto(
            id: 'col-write',
            organizationId: 'org-1',
            name: 'Writable',
          ),
          CollectionDto(
            id: 'col-hidden',
            organizationId: 'org-1',
            name: 'Hidden',
            hidePasswords: true,
          ),
          CollectionDto(
            id: 'col-ro',
            organizationId: 'org-1',
            name: 'ReadOnly',
            readOnly: true,
          ),
        ];
        const writableItem = VaultItem(
          id: 'item-org',
          name: 'Org Login',
          organizationId: 'org-1',
          collectionIds: ['col-write'],
          data: LoginData(username: 'u', password: 'secret'),
        );

        // Stale writable item + fresher summary moved into hidePasswords collection.
        final hiddenBySummary = VaultItemSafety.evaluate(
          writableItem,
          collections,
          summary: writableItem
              .copyWith(collectionIds: const ['col-hidden']).toSummary(),
        );
        expect(hiddenBySummary.isPasswordsHidden, isTrue);
        expect(hiddenBySummary.isBlocked, isTrue);

        // Stale writable item + fresher summary removed from all collections (empty collectionIds -> read-only).
        final emptyColsSummary = VaultItemSafety.evaluate(
          writableItem,
          collections,
          summary:
              writableItem.copyWith(collectionIds: const []).toSummary(),
        );
        expect(emptyColsSummary.isReadOnly, isTrue);
        expect(emptyColsSummary.isBlocked, isTrue);

        // Stale item with empty collectionIds + writable summary -> still read-only fail-closed.
        final emptyColsItem = VaultItemSafety.evaluate(
          writableItem.copyWith(collectionIds: const []),
          collections,
          summary: writableItem.toSummary(),
        );
        expect(emptyColsItem.isReadOnly, isTrue);

        // FallbackItem in read-only collection fails closed even when item is writable.
        final roFallback = VaultItemSafety.evaluate(
          writableItem,
          collections,
          fallbackItem: writableItem.copyWith(collectionIds: const ['col-ro']),
        );
        expect(roFallback.isReadOnly, isTrue);
        expect(roFallback.isBlocked, isTrue);

        // AttachmentsSection: opened with writable item, then live summary empties collections -> upload blocked.
        final fake = _InterceptingFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        )
          ..seedOrganization(
            const OrganizationDto(id: 'org-1', name: 'Org 1'),
          )
          ..seedCollection(collections[0])
          ..seedCollection(collections[1])
          ..seedItem(writableItem.copyWith(collectionIds: const []));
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
            AttachmentsSection(
              item: writableItem,
              canUpload: true,
              pickAttachmentFile: () async => const PickedAttachmentFile(
                fileName: 'secret.txt',
                bytes: [1, 2, 3],
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('attachment_upload_button')));
        await tester.pumpAndSettle();
        expect(fake.uploadAttachmentCalls, 0);
      },
    );

    testWidgets(
      '[F-4] ItemEditorPane masks secrets and disables reveal toggles across all 7 cipher types and custom fields when hidePasswords=true',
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
          );

        const hiddenCustomField = CustomField(
          fieldType: CustomFieldType.hidden,
          name: 'Secret Token',
          value: 'tok-9999',
        );

        final testItems = <({
          VaultItem item,
          List<Key> obscuredFieldKeys,
          List<Key> disabledToggleKeys,
          int expectedDisabledEyeIcons,
          bool isSsh,
        })>[
          (
            item: const VaultItem(
              id: 'hidden-login',
              name: 'Hidden Login',
              organizationId: 'org-1',
              collectionIds: ['col-hidden'],
              fields: [hiddenCustomField],
              data: LoginData(
                username: 'alice',
                password: 'pw-secret',
                totp: 'JBSWY3DPEHPK3PXP',
              ),
            ),
            obscuredFieldKeys: const [
              Key('editor_login_password_field'),
              Key('editor_login_totp_field'),
              Key('editor_custom_field_value_0'),
            ],
            disabledToggleKeys: const [
              Key('editor_toggle_password_visibility'),
              Key('editor_toggle_totp_visibility'),
            ],
            expectedDisabledEyeIcons: 3,
            isSsh: false,
          ),
          (
            item: const VaultItem(
              id: 'hidden-card',
              name: 'Hidden Card',
              organizationId: 'org-1',
              collectionIds: ['col-hidden'],
              data: CardData(number: '4111111111114242', code: '999'),
            ),
            obscuredFieldKeys: const [
              Key('editor_card_number_field'),
              Key('editor_card_code_field'),
            ],
            disabledToggleKeys: const [
              Key('editor_card_toggle_number'),
              Key('editor_card_toggle_code'),
            ],
            expectedDisabledEyeIcons: 2,
            isSsh: false,
          ),
          (
            item: const VaultItem(
              id: 'hidden-id',
              name: 'Hidden Identity',
              organizationId: 'org-1',
              collectionIds: ['col-hidden'],
              data: IdentityData(
                ssn: '123-45-6789',
                passportNumber: 'P-123',
                licenseNumber: 'DL-456',
              ),
            ),
            obscuredFieldKeys: const [
              Key('editor_identity_ssn_field'),
              Key('editor_identity_passport_field'),
              Key('editor_identity_license_field'),
            ],
            disabledToggleKeys: const [
              Key('editor_identity_toggle_ssn'),
              Key('editor_identity_toggle_passport'),
              Key('editor_identity_toggle_license'),
            ],
            expectedDisabledEyeIcons: 3,
            isSsh: false,
          ),
          (
            item: const VaultItem(
              id: 'hidden-ssh',
              name: 'Hidden SSH',
              organizationId: 'org-1',
              collectionIds: ['col-hidden'],
              data: SshKeyData(
                publicKey: 'ssh-ed25519 AAAA',
                privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----',
              ),
            ),
            obscuredFieldKeys: const [],
            disabledToggleKeys: const [],
            expectedDisabledEyeIcons: 0,
            isSsh: true,
          ),
          (
            item: const VaultItem(
              id: 'hidden-bank',
              name: 'Hidden Bank',
              organizationId: 'org-1',
              collectionIds: ['col-hidden'],
              data: BankAccountData(
                accountNumber: '11112222',
                routingNumber: '021000021',
                pin: '4321',
                iban: 'CH9300762011623852957',
              ),
            ),
            obscuredFieldKeys: const [
              Key('editor_bank_account_number_field'),
              Key('editor_bank_routing_number_field'),
              Key('editor_bank_pin_field'),
              Key('editor_bank_iban_field'),
            ],
            disabledToggleKeys: const [],
            expectedDisabledEyeIcons: 4,
            isSsh: false,
          ),
          (
            item: const VaultItem(
              id: 'hidden-dl',
              name: 'Hidden DL',
              organizationId: 'org-1',
              collectionIds: ['col-hidden'],
              data: DriversLicenseData(licenseNumber: 'DL-9988'),
            ),
            obscuredFieldKeys: const [Key('editor_dl_number_field')],
            disabledToggleKeys: const [],
            expectedDisabledEyeIcons: 1,
            isSsh: false,
          ),
          (
            item: const VaultItem(
              id: 'hidden-pp',
              name: 'Hidden Passport',
              organizationId: 'org-1',
              collectionIds: ['col-hidden'],
              data: PassportData(
                passportNumber: 'PP-5566',
                nationalIdentificationNumber: 'NID-7788',
              ),
            ),
            obscuredFieldKeys: const [
              Key('editor_passport_number_field'),
              Key('editor_passport_national_id_field'),
            ],
            disabledToggleKeys: const [],
            expectedDisabledEyeIcons: 2,
            isSsh: false,
          ),
        ];

        for (final entry in testItems) {
          fake.seedItem(entry.item);
        }

        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(fake)],
        );
        addTearDown(() {
          container.dispose();
          fake.dispose();
        });
        await container.read(sessionProvider.notifier).initialize();

        for (final entry in testItems) {
          await tester.pumpWidget(
            _wrapEn(
              container,
              ItemEditorPane(
                key: ValueKey(entry.item.id),
                editingItem: entry.item,
                onCancel: () {},
                onSaved: (_) {},
              ),
            ),
          );
          await tester.pumpAndSettle();

          for (final fieldKey in entry.obscuredFieldKeys) {
            final field = tester.widget<TextField>(find.byKey(fieldKey));
            expect(
              field.obscureText,
              isTrue,
              reason: '${entry.item.id} field $fieldKey must be obscured',
            );
          }
          for (final toggleKey in entry.disabledToggleKeys) {
            final btn = tester.widget<IconButton>(find.byKey(toggleKey));
            expect(
              btn.onPressed,
              isNull,
              reason: '${entry.item.id} toggle $toggleKey must be disabled',
            );
          }

          if (entry.isSsh) {
            expect(
              find.byKey(const Key('editor_ssh_private_key_field')),
              findsNothing,
            );
            final sshToggle = tester.widget<ButtonStyleButton>(
              find.byKey(const Key('editor_ssh_toggle_private_key')),
            );
            expect(sshToggle.onPressed, isNull);
          } else {
            final eyeButtons = tester
                .widgetList<IconButton>(
                  find.byWidgetPredicate(
                    (w) =>
                        w is IconButton &&
                        w.icon is Icon &&
                        ((w.icon as Icon).icon == Icons.visibility_outlined ||
                            (w.icon as Icon).icon ==
                                Icons.visibility_off_outlined),
                  ),
                )
                .toList();
            expect(eyeButtons, hasLength(entry.expectedDisabledEyeIcons));
            for (final btn in eyeButtons) {
              expect(btn.onPressed, isNull);
            }
          }
        }
      },
    );

    testWidgets(
      '[F-10] changeMasterPassword clears mobile biometric key and resets settings biometricUnlockEnabled',
      (tester) async {
        // 1) FrbFreshWardenBridge clears native mobile biometric key for _lastAccountId.
        final mobileHost = _TestMobileHost();
        var changeCalls = 0;
        final frbBridge = FrbFreshWardenBridge(
          forceMobileMode: true,
          forceMacOsMode: false,
          mobilePlatformHost: mobileHost,
          initRustLibFn: () async {},
          configureEmbeddedClientFn: ({
            required String dbPath,
            String? serverUrl,
            required BigInt idleTimeoutSecs,
          }) async {},
          getBiometricStatusFn: () async => const ffi_dto.BiometricStatusDto(
            available: true,
            enabledByUser: true,
            accountId: 'acct-mobile-1',
          ),
          unlockWithHostVerifiedBiometricsFn: ({required String accountId}) async =>
              ffi_dto.SessionStatusDto(
            accountId: accountId,
            unlocked: true,
            online: true,
            protocolVersion: 1,
          ),
          changeMasterPasswordFn: ({
            required String currentPassword,
            required String newPassword,
            String? newHint,
          }) async {
            changeCalls += 1;
          },
        );
        addTearDown(frbBridge.dispose);

        await frbBridge.unlockWithBiometrics(accountId: 'acct-mobile-1');
        await frbBridge.changeMasterPassword(
          currentPassword: 'old-password',
          newPassword: 'new-password',
        );
        expect(changeCalls, 1);
        expect(mobileHost.clearedAccounts, ['acct-mobile-1']);

        // 2) AccountActionsSection calls resetBiometricUnlockEnabled() on password change.
        final fake = FakeFreshWardenBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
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
        await container
            .read(settingsProvider.notifier)
            .setBiometricUnlockEnabled(true);
        expect(container.read(settingsProvider).biometricUnlockEnabled, isTrue);

        await tester.pumpWidget(
          _wrapEn(
            container,
            SingleChildScrollView(
              child: AccountActionsSection(
                onFeedback: ({String? status, String? error}) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(
          find.byKey(const Key('settings_change_password_button')),
        );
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
        await tester.pumpAndSettle();

        expect(fake.changePasswordCalls, 1);
        expect(
          container.read(settingsProvider).biometricUnlockEnabled,
          isFalse,
        );
      },
    );

    testWidgets(
      '[Medium] QuickAccessOverlay re-checks live hidePasswords and isUnlocked before copySensitive and autoType',
      (tester) async {
        final fake = _InterceptingFakeBridge(
          initialAuthState: SessionAuthState.unlocked,
        )
          ..seedOrganization(
            const OrganizationDto(id: 'org-1', name: 'Org 1'),
          )
          ..seedCollection(
            const CollectionDto(
              id: 'col-write',
              organizationId: 'org-1',
              name: 'Writable',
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
              name: 'Prod Login',
              organizationId: 'org-1',
              collectionIds: ['col-write'],
              data: LoginData(
                username: 'ops@example.com',
                password: 'top-secret-password',
                totp: 'JBSWY3DPEHPK3PXP',
              ),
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

        // 1) Freshly fetched item has col-hidden even though summary had col-write -> copy password & TOTP blocked!
        fake.onGetItem = (_) async => const VaultItem(
              id: 'item-1',
              name: 'Prod Login',
              organizationId: 'org-1',
              collectionIds: ['col-hidden'],
              data: LoginData(
                username: 'ops@example.com',
                password: 'top-secret-password',
                totp: 'JBSWY3DPEHPK3PXP',
              ),
            );

        await tester.pumpWidget(
          _wrapEn(container, QuickAccessOverlay(onDismiss: () {})),
        );
        await tester.pumpAndSettle();

        await tester.tap(
          find.byKey(const Key('quick_access_copy_password_button')),
        );
        await tester.pump();
        expect(fake.copiedSensitiveHistory, isEmpty);

        await tester.tap(
          find.byKey(const Key('quick_access_copy_totp_button')),
        );
        await tester.pump();
        expect(fake.copiedSensitiveHistory, isEmpty);

        // 2) Session locks during computeTotp -> copySensitive must NOT be called.
        fake.onGetItem = null;
        fake.onComputeTotp = (secret) async {
          fake.emitEvent(const VaultLockedEvent());
          return const TotpCodeDto(
            code: '123456',
            remainingSecs: 25,
            period: 30,
          );
        };
        await tester.tap(
          find.byKey(const Key('quick_access_copy_totp_button')),
        );
        await tester.pump();
        expect(fake.copiedSensitiveHistory, isEmpty);

        // 3) Re-unlock and verify Auto-Type aborts when beforeAutoType() locks & unmounts overlay.
        fake.onComputeTotp = null;
        await fake.unlockWithPassword(
          accountId: 'acct-1',
          password: 'correct-horse-battery-staple',
        );
        await container.read(sessionProvider.notifier).initialize();

        var showOverlay = true;
        late StateSetter setHostState;
        final beforeAutoTypeStarted = Completer<void>();
        final beforeAutoTypeDone = Completer<void>();
        await tester.pumpWidget(
          _wrapEn(
            container,
            StatefulBuilder(
              builder: (context, setState) {
                setHostState = setState;
                return showOverlay
                    ? QuickAccessOverlay(
                        onDismiss: () {},
                        onBeforeAutoType: () async {
                          beforeAutoTypeStarted.complete();
                          await beforeAutoTypeDone.future;
                        },
                      )
                    : const SizedBox.shrink();
              },
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('quick_access_autotype_button')));
        await tester.pump();
        await beforeAutoTypeStarted.future;

        // Lock session AND unmount the overlay while onBeforeAutoType is awaiting.
        fake.emitEvent(const VaultLockedEvent());
        setHostState(() => showOverlay = false);
        await tester.pumpAndSettle();
        expect(find.byType(QuickAccessOverlay), findsNothing);

        beforeAutoTypeDone.complete();
        await tester.pumpAndSettle();

        expect(showOverlay, isFalse);
        expect(fake.lastAutoTyped, isNull);
      },
    );

    test(
      '[Medium] SessionNotifier hydrates status and vault items on external VaultUnlockedEvent when locked and idle',
      () async {
        final fake = _InterceptingFakeBridge(
          initialAuthState: SessionAuthState.locked,
        )..seedItem(
            const VaultItem(
              id: 'item-ext',
              name: 'External Unlock Item',
              data: LoginData(username: 'u', password: 'p'),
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
        expect(container.read(vaultProvider).items, isEmpty);
        final statusCallsBefore = fake.getStatusCalls;

        // Simulate external unlock (e.g. CLI/daemon): bridge transitions to unlocked and emits VaultUnlockedEvent.
        await fake.unlockWithPassword(
          accountId: 'acct-1',
          password: 'correct-horse-battery-staple',
        );
        await Future<void>.delayed(const Duration(milliseconds: 50));

        expect(container.read(sessionProvider).isUnlocked, isTrue);
        expect(fake.getStatusCalls, greaterThan(statusCallsBefore));
        expect(
          container.read(vaultProvider).items.map((i) => i.id),
          contains('item-ext'),
        );
      },
    );

    test(
      'isStandaloneQuickAccessPlatformSupported disables multi-window on macOS and mobile',
      () {
        expect(
          isStandaloneQuickAccessPlatformSupported(
            isDesktop: true,
            isMacOs: true,
          ),
          isFalse,
        );
        expect(
          isStandaloneQuickAccessPlatformSupported(
            isDesktop: false,
            isMacOs: false,
          ),
          isFalse,
        );
        expect(
          isStandaloneQuickAccessPlatformSupported(
            isDesktop: true,
            isMacOs: false,
          ),
          isTrue,
        );
      },
    );
  });
}
