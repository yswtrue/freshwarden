import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/auth/lock_screen.dart';
import 'package:freshwarden_app/features/vault/desktop_shell.dart';
import 'package:freshwarden_app/features/vault/generator_dialog.dart';
import 'package:freshwarden_app/features/vault/item_detail_pane.dart';
import 'package:freshwarden_app/features/vault/item_list_pane.dart';
import 'package:freshwarden_app/features/vault/sidebar_nav.dart';
import 'package:freshwarden_app/features/vault/totp_tile.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  Future<void> pumpDesktopApp(
    WidgetTester tester,
    FakeFreshWardenBridge bridge, {
    Size size = const Size(1280, 800),
    Widget? home,
  }) async {
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          bridgeProvider.overrideWithValue(bridge),
        ],
        child: home ?? const FreshWardenApp(),
      ),
    );
    await tester.pumpAndSettle();
  }

  group('Three-Pane Desktop Vault Shell', () {
    testWidgets('test_three_pane_layout_and_keyboard_navigation',
        (tester) async {
      final fakeBridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      var newItemTriggeredCount = 0;

      await pumpDesktopApp(
        tester,
        fakeBridge,
        home: MaterialApp(
          home: DesktopShell(
            onNewItem: () => newItemTriggeredCount++,
          ),
        ),
      );
      final container = ProviderScope.containerOf(
        tester.element(find.byType(DesktopShell)),
      );
      await container.read(sessionProvider.notifier).initialize();
      await tester.pumpAndSettle();

      // All three panes render simultaneously.
      expect(find.byType(SidebarNav), findsOneWidget);
      expect(find.byType(ItemListPane), findsOneWidget);
      expect(find.byType(ItemDetailPane), findsOneWidget);

      // Resizable divider handles can be dragged to resize panes.
      final initialSidebarWidth = tester.getSize(find.byType(SidebarNav)).width;
      await tester.drag(
        find.byKey(const Key('sidebar_resize_handle')),
        const Offset(40, 0),
      );
      await tester.pumpAndSettle();
      expect(
        tester.getSize(find.byType(SidebarNav)).width,
        greaterThan(initialSidebarWidth),
      );

      // Ctrl+K focuses the search box.
      await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyK);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
      await tester.pumpAndSettle();

      final searchField = tester.widget<TextField>(
        find.byKey(const Key('vault_search_field')),
      );
      expect(searchField.focusNode?.hasFocus, isTrue);

      // ArrowDown selects first item and updates detail pane; another ArrowDown moves to second.
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
      await tester.pumpAndSettle();
      final firstSelected = container.read(vaultProvider).selectedItem;
      expect(firstSelected, isNotNull);
      expect(
        tester.widget<Text>(find.byKey(const Key('detail_item_title'))).data,
        firstSelected!.name,
      );

      await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
      await tester.pumpAndSettle();
      final secondSelected = container.read(vaultProvider).selectedItem;
      expect(secondSelected, isNotNull);
      expect(secondSelected!.id, isNot(firstSelected.id));
      expect(
        tester.widget<Text>(find.byKey(const Key('detail_item_title'))).data,
        secondSelected.name,
      );

      // ArrowUp returns to the first item.
      await tester.sendKeyEvent(LogicalKeyboardKey.arrowUp);
      await tester.pumpAndSettle();
      expect(container.read(vaultProvider).selectedItem?.id, firstSelected.id);

      // Fuzzy search matches subsequence 'ghb' -> 'GitHub'.
      await tester.enterText(find.byKey(const Key('vault_search_field')), 'ghb');
      await tester.pumpAndSettle();
      expect(
        find.descendant(
          of: find.byType(ItemListPane),
          matching: find.text('GitHub'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: find.byType(ItemListPane),
          matching: find.text('Corporate Visa'),
        ),
        findsNothing,
      );
      await tester.enterText(find.byKey(const Key('vault_search_field')), '');
      await tester.pumpAndSettle();

      // Ctrl+N triggers the new item callback hook when online.
      await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyN);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
      await tester.pumpAndSettle();
      expect(newItemTriggeredCount, 1);

      // Ctrl+L locks the vault and clears in-memory state.
      await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyL);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
      await tester.pumpAndSettle();
      expect(container.read(sessionProvider).authState, SessionAuthState.locked);
      expect(container.read(vaultProvider).items, isEmpty);
    });

    testWidgets('test_sidebar_filters_types_folders_orgs_favorites_and_trash',
        (tester) async {
      final fakeBridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      fakeBridge.seedItem(
        const VaultItem(
          id: 'item-trashed',
          name: 'Old Retired Login',
          deletedDate: '2026-12-20T00:00:00Z',
          data: LoginData(username: 'old@example.com'),
          profile: EncryptionProfile.v1,
          signature: SignatureStatus.missing,
        ),
      );

      await pumpDesktopApp(tester, fakeBridge);

      // All Items excludes trashed items.
      expect(find.text('GitHub'), findsOneWidget);
      expect(
        find.descendant(
          of: find.byType(ItemListPane),
          matching: find.text('Old Retired Login'),
        ),
        findsNothing,
      );

      // Favorites filter.
      await tester.tap(find.byKey(const Key('nav_favorites')));
      await tester.pumpAndSettle();
      expect(find.text('GitHub'), findsOneWidget);
      expect(find.text('Corporate Visa'), findsNothing);

      // Types filter (SSH Key, Card, Identity, Secure Note, Login).
      await tester.tap(find.byKey(const Key('nav_type_sshKey')));
      await tester.pumpAndSettle();
      expect(find.text('Prod Bastion Ed25519'), findsOneWidget);
      expect(find.text('GitHub'), findsNothing);

      await tester.tap(find.byKey(const Key('nav_type_card')));
      await tester.pumpAndSettle();
      expect(find.text('Corporate Visa'), findsOneWidget);
      expect(find.text('Prod Bastion Ed25519'), findsNothing);

      // Folder filter (Personal).
      await tester.tap(find.byKey(const Key('nav_folder_folder-personal')));
      await tester.pumpAndSettle();
      expect(find.text('Home Wi-Fi & Router'), findsOneWidget);
      expect(find.text('Alice Work Identity'), findsOneWidget);
      expect(find.text('GitHub'), findsNothing);

      // Organization filter (Acme Legacy Org -> Compliance Portal, read-only v1).
      final orgV1Finder = find.byKey(const Key('nav_org_org-v1'));
      await tester.ensureVisible(orgV1Finder);
      await tester.tap(orgV1Finder);
      await tester.pumpAndSettle();
      expect(find.text('Compliance Portal'), findsOneWidget);
      expect(find.text('GitHub'), findsNothing);

      await tester.tap(find.text('Compliance Portal'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('readonly_collection_badge')), findsOneWidget);
      expect(find.byKey(const Key('detail_profile_badge')), findsOneWidget);
      final readOnlyEditBtn = tester.widget<ButtonStyleButton>(
        find.byKey(const Key('detail_edit_button')),
      );
      expect(readOnlyEditBtn.onPressed, isNull);

      // Organization filter (Fresh Labs V2 -> Tampered Legacy Login, SignatureInvalid).
      final orgV2Finder = find.byKey(const Key('nav_org_org-v2'));
      await tester.ensureVisible(orgV2Finder);
      await tester.tap(orgV2Finder);
      await tester.pumpAndSettle();
      expect(find.text('Tampered Legacy Login'), findsOneWidget);

      await tester.tap(find.text('Tampered Legacy Login'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('signature_invalid_banner')), findsOneWidget);
      final tamperedEditBtn = tester.widget<ButtonStyleButton>(
        find.byKey(const Key('detail_edit_button')),
      );
      expect(tamperedEditBtn.onPressed, isNull);

      // Trash filter shows trashed item and Restore/Delete actions.
      await tester.tap(find.byKey(const Key('nav_trash')));
      await tester.pumpAndSettle();
      expect(find.text('Old Retired Login'), findsOneWidget);
      expect(find.text('GitHub'), findsNothing);

      await tester.tap(find.text('Old Retired Login'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('detail_restore_button')), findsOneWidget);
      expect(find.byKey(const Key('detail_delete_button')), findsOneWidget);

      // Back to All Items.
      final allItemsFinder = find.byKey(const Key('nav_all_items'));
      await tester.ensureVisible(allItemsFinder);
      await tester.tap(allItemsFinder);
      await tester.pumpAndSettle();
      expect(find.text('GitHub'), findsOneWidget);
      expect(
        find.descendant(
          of: find.byType(ItemListPane),
          matching: find.text('Old Retired Login'),
        ),
        findsNothing,
      );
    });

    testWidgets('test_live_totp_updates_and_copy_triggers_guarded_clipboard',
        (tester) async {
      final fakeBridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );

      await pumpDesktopApp(tester, fakeBridge);

      // Select GitHub which has TOTP + password.
      await tester.tap(find.text('GitHub'));
      await tester.pumpAndSettle();

      expect(find.byType(TotpTile), findsOneWidget);

      // TOTP seed is masked by default and can be toggled open.
      expect(find.text('JBSWY3DPEHPK3PXP'), findsNothing);
      await tester.tap(find.byKey(const Key('reveal_totp_secret_button')));
      await tester.pumpAndSettle();
      expect(find.text('JBSWY3DPEHPK3PXP'), findsOneWidget);

      // Live TOTP code and countdown are displayed.
      final initialCodeWidget = tester.widget<Text>(
        find.byKey(const Key('totp_code_text')),
      );
      final initialCode = initialCodeWidget.data!.replaceAll(' ', '');
      expect(initialCode, matches(RegExp(r'^\d{6}$')));

      final initialCountdownText = tester
          .widget<Text>(find.byKey(const Key('totp_countdown_text')))
          .data!;
      expect(initialCountdownText, endsWith('s'));

      // Copy TOTP triggers guarded clipboard copy and countdown toast.
      await tester.tap(find.byKey(const Key('copy_totp_button')));
      await tester.pumpAndSettle();
      expect(fakeBridge.copiedSensitiveHistory, contains(initialCode));
      expect(
        fakeBridge.lastClipboardAutoClearAfter,
        const Duration(seconds: 30),
      );
      expect(find.textContaining('auto-clears in 30s'), findsOneWidget);

      // Copy password also triggers guarded clipboard copy.
      await tester.tap(find.byKey(const Key('copy_password_button')));
      await tester.pumpAndSettle();
      expect(
        fakeBridge.copiedSensitiveHistory,
        contains('gh-super-secret-password'),
      );

      // Advance timer by 1 second to verify countdown ticks cleanly.
      await tester.pump(const Duration(seconds: 1));
      final nextCountdownText = tester
          .widget<Text>(find.byKey(const Key('totp_countdown_text')))
          .data!;
      expect(nextCountdownText, isNotEmpty);

      // Lock clears all secrets from widget tree.
      fakeBridge.emitEvent(const VaultUiEvent.locked());
      await tester.pumpAndSettle();
      expect(find.byType(LockScreen), findsOneWidget);
      expect(find.text('JBSWY3DPEHPK3PXP'), findsNothing);
    });

    testWidgets(
        'test_generator_dialog_switches_password_passphrase_username',
        (tester) async {
      final fakeBridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );

      await pumpDesktopApp(tester, fakeBridge);

      await tester.tap(find.byKey(const Key('sidebar_generator_button')));
      await tester.pumpAndSettle();

      expect(find.byType(GeneratorDialog), findsOneWidget);

      // Default tab: Password.
      final pwOutput = tester
          .widget<SelectableText>(find.byKey(const Key('generator_output_text')))
          .data!;
      expect(pwOutput.length, 20);

      await tester.tap(find.byKey(const Key('generator_copy_button')));
      await tester.pumpAndSettle();
      expect(fakeBridge.copiedSensitiveHistory, contains(pwOutput));

      // Switch to Passphrase.
      await tester.tap(find.byKey(const Key('gen_tab_passphrase')));
      await tester.pumpAndSettle();

      final ppOutput = tester
          .widget<SelectableText>(find.byKey(const Key('generator_output_text')))
          .data!;
      expect(ppOutput.split('-').length, 4);

      await tester.tap(find.byKey(const Key('generator_regenerate_button')));
      await tester.pumpAndSettle();
      final ppOutput2 = tester
          .widget<SelectableText>(find.byKey(const Key('generator_output_text')))
          .data!;
      expect(ppOutput2.split('-').length, 4);

      // Switch to Username.
      await tester.tap(find.byKey(const Key('gen_tab_username')));
      await tester.pumpAndSettle();

      final userOutput = tester
          .widget<SelectableText>(find.byKey(const Key('generator_output_text')))
          .data!;
      expect(userOutput, isNotEmpty);

      await tester.tap(find.byKey(const Key('generator_copy_button')));
      await tester.pumpAndSettle();
      expect(fakeBridge.copiedSensitiveHistory, contains(userOutput));

      await tester.tap(find.byKey(const Key('generator_close_button')));
      await tester.pumpAndSettle();
      expect(find.byType(GeneratorDialog), findsNothing);
    });

    testWidgets(
        'test_totp_tile_ignores_stale_inflight_fetch_on_item_switch',
        (tester) async {
      final itemACompleter = Completer<TotpCodeDto>();
      final bridge = _DelayedTotpBridge(
        delayedSecret: 'SECRET-ITEM-A',
        delayedCompleter: itemACompleter,
        immediateCodes: const {
          'SECRET-ITEM-B': TotpCodeDto(
            code: '222222',
            period: 30,
            remainingSecs: 25,
          ),
        },
      );
      bridge.seedItem(
        const VaultItem(
          id: 'item-totp-a',
          name: 'Account Alpha',
          data: LoginData(
            username: 'alpha@example.com',
            totp: 'SECRET-ITEM-A',
          ),
          profile: EncryptionProfile.v2,
          signature: SignatureStatus.verified,
        ),
      );
      bridge.seedItem(
        const VaultItem(
          id: 'item-totp-b',
          name: 'Account Beta',
          data: LoginData(
            username: 'beta@example.com',
            totp: 'SECRET-ITEM-B',
          ),
          profile: EncryptionProfile.v2,
          signature: SignatureStatus.verified,
        ),
      );

      // 1. Verify switching items in DesktopShell with ValueKey(item.id)
      // never displays Item A's late response after switching to Item B.
      await pumpDesktopApp(tester, bridge);

      await tester.tap(find.text('Account Alpha'));
      await tester.pump();
      await tester.pump();

      await tester.tap(find.text('Account Beta'));
      await tester.pump();
      await tester.pump();

      expect(
        tester.widget<Text>(find.byKey(const Key('totp_code_text'))).data,
        '222 222',
      );

      // Complete stale Item A fetch after Item B is already shown.
      itemACompleter.complete(
        const TotpCodeDto(code: '111111', period: 30, remainingSecs: 10),
      );
      await tester.pump();

      expect(
        tester.widget<Text>(find.byKey(const Key('totp_code_text'))).data,
        '222 222',
      );

      // 2. Verify TotpTile itself (same instance updated via didUpdateWidget)
      // drops stale in-flight fetches via _fetchEpoch without dropping B's fetch.
      final directCompleterA = Completer<TotpCodeDto>();
      final directBridge = _DelayedTotpBridge(
        delayedSecret: 'DIRECT-A',
        delayedCompleter: directCompleterA,
        immediateCodes: const {
          'DIRECT-B': TotpCodeDto(
            code: '888888',
            period: 30,
            remainingSecs: 20,
          ),
        },
      );

      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('direct_totp_scope'),
          overrides: [bridgeProvider.overrideWithValue(directBridge)],
          child: const MaterialApp(
            home: Scaffold(
              body: TotpTile(totpSecretOrUri: 'DIRECT-A'),
            ),
          ),
        ),
      );
      await tester.pump();

      // Switch prop to DIRECT-B while DIRECT-A is still in flight.
      await tester.pumpWidget(
        ProviderScope(
          key: const ValueKey('direct_totp_scope'),
          overrides: [bridgeProvider.overrideWithValue(directBridge)],
          child: const MaterialApp(
            home: Scaffold(
              body: TotpTile(totpSecretOrUri: 'DIRECT-B'),
            ),
          ),
        ),
      );
      await tester.pump();
      await tester.pump();

      expect(
        tester.widget<Text>(find.byKey(const Key('totp_code_text'))).data,
        '888 888',
      );

      directCompleterA.complete(
        const TotpCodeDto(code: '777777', period: 30, remainingSecs: 12),
      );
      await tester.pump();

      expect(
        tester.widget<Text>(find.byKey(const Key('totp_code_text'))).data,
        '888 888',
      );
    });

    testWidgets(
        'test_generator_dialog_zeroes_min_counts_when_charsets_disabled',
        (tester) async {
      final bridge = _RecordingGeneratorBridge();

      await pumpDesktopApp(tester, bridge);

      await tester.tap(find.byKey(const Key('sidebar_generator_button')));
      await tester.pumpAndSettle();

      expect(bridge.lastPasswordOptions?.numbers, isTrue);
      expect(bridge.lastPasswordOptions?.minNumbers, 1);
      expect(bridge.lastPasswordOptions?.special, isTrue);
      expect(bridge.lastPasswordOptions?.minSpecial, 1);

      await tester.tap(find.text('0-9'));
      await tester.pumpAndSettle();
      expect(bridge.lastPasswordOptions?.numbers, isFalse);
      expect(bridge.lastPasswordOptions?.minNumbers, 0);
      expect(bridge.lastPasswordOptions?.special, isTrue);
      expect(bridge.lastPasswordOptions?.minSpecial, 1);

      await tester.tap(find.text('!@#\$%'));
      await tester.pumpAndSettle();
      expect(bridge.lastPasswordOptions?.numbers, isFalse);
      expect(bridge.lastPasswordOptions?.minNumbers, 0);
      expect(bridge.lastPasswordOptions?.special, isFalse);
      expect(bridge.lastPasswordOptions?.minSpecial, 0);
    });
  });
}

class _DelayedTotpBridge extends FakeFreshWardenBridge {
  _DelayedTotpBridge({
    required this.delayedSecret,
    required this.delayedCompleter,
    required this.immediateCodes,
  }) : super(
          initialAuthState: SessionAuthState.unlocked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
        );

  final String delayedSecret;
  final Completer<TotpCodeDto> delayedCompleter;
  final Map<String, TotpCodeDto> immediateCodes;

  @override
  Future<TotpCodeDto> computeTotp(String secretOrUri) {
    if (secretOrUri == delayedSecret) {
      return delayedCompleter.future;
    }
    final immediate = immediateCodes[secretOrUri];
    if (immediate != null) {
      return Future.value(immediate);
    }
    return super.computeTotp(secretOrUri);
  }
}

class _RecordingGeneratorBridge extends FakeFreshWardenBridge {
  _RecordingGeneratorBridge()
      : super(
          initialAuthState: SessionAuthState.unlocked,
          accountId: 'acct-1',
          email: 'alice@example.com',
          serverUrl: 'https://vault.example.com',
        );

  PasswordGenOptions? lastPasswordOptions;

  @override
  Future<String> generatePassword(PasswordGenOptions options) {
    lastPasswordOptions = options;
    return super.generatePassword(options);
  }
}
