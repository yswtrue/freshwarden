import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/settings/account_action_dialogs.dart';
import 'package:freshwarden_app/features/desktop/settings/settings_sections.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/features/editor/move_to_org_dialog.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:material_ui/material_ui.dart';

class _R3HookedFakeBridge extends FakeFreshWardenBridge {
  _R3HookedFakeBridge({
    super.initialAuthState = SessionAuthState.unlocked,
    super.accountId = 'acct-1',
    super.email = 'alice@example.com',
    super.serverUrl = 'https://vault.example.com',
  });

  factory _R3HookedFakeBridge.seeded({
    SessionAuthState initialAuthState = SessionAuthState.unlocked,
  }) {
    final seed = FakeFreshWardenBridge.seeded(
      initialAuthState: initialAuthState,
    );
    final hooked = _R3HookedFakeBridge(
      initialAuthState: initialAuthState,
      accountId:
          initialAuthState == SessionAuthState.loggedOut ? null : 'acct-1',
      email: initialAuthState == SessionAuthState.loggedOut
          ? null
          : 'alice@example.com',
      serverUrl: initialAuthState == SessionAuthState.loggedOut
          ? null
          : 'https://vault.example.com',
    );
    hooked._seedDelegate = seed;
    return hooked;
  }

  FakeFreshWardenBridge? _seedDelegate;

  Future<SessionStatus> Function()? onGetStatus;
  Future<List<CollectionDto>> Function()? onListCollections;
  Future<List<VaultItemSummary>> Function()? onListItems;
  Future<List<FolderDto>> Function()? onListFolders;
  Future<List<OrganizationDto>> Function()? onListOrganizations;
  Future<VaultItem> Function(String id)? onGetItem;
  Future<VaultItem> Function({
    required String id,
    required String orgId,
    required List<String> collectionIds,
    required bool confirmV1Downgrade,
  })? onMoveItemToOrg;
  Future<ExportVaultResult> Function()? onExportVault;
  Future<String> Function()? onExportVaultToFile;

  @override
  Future<SessionStatus> getStatus() {
    final hook = onGetStatus;
    if (hook != null) return hook();
    if (_seedDelegate != null) return _seedDelegate!.getStatus();
    return super.getStatus();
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
  Future<String> exportVaultToFile({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
    required String destinationPath,
  }) {
    final hook = onExportVaultToFile;
    if (hook != null) return hook();
    if (_seedDelegate != null) {
      return _seedDelegate!.exportVaultToFile(
        masterPassword: masterPassword,
        format: format,
        exportPassword: exportPassword,
        destinationPath: destinationPath,
      );
    }
    return super.exportVaultToFile(
      masterPassword: masterPassword,
      format: format,
      exportPassword: exportPassword,
      destinationPath: destinationPath,
    );
  }

  @override
  Future<void> copySensitive(
    String value, {
    Duration autoClearAfter = const Duration(seconds: 30),
  }) {
    if (_seedDelegate != null) {
      return _seedDelegate!.copySensitive(value, autoClearAfter: autoClearAfter);
    }
    return super.copySensitive(value, autoClearAfter: autoClearAfter);
  }

  @override
  Future<void> lock() {
    if (_seedDelegate != null) return _seedDelegate!.lock();
    return super.lock();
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

void main() {
  group('#148-1: VaultNotifier.loadAll() preserves concurrent selectItem error and drops deleted selection', () {
    test(
      'preserves concurrent failed selectItem(B) error when slower loadAll() getItem(A) succeeds',
      () async {
        final bridge = _R3HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });

        await container.read(vaultProvider.notifier).loadAll();
        await container.read(vaultProvider.notifier).selectItem('item-github');
        final itemGithub = container.read(vaultProvider).selectedItem!;

        final loadAGate = Completer<VaultItem>();
        final loadAStarted = Completer<void>();
        bridge.onGetItem = (id) {
          if (id == 'item-github') {
            if (!loadAStarted.isCompleted) loadAStarted.complete();
            return loadAGate.future;
          }
          if (id == 'item-note') {
            return Future<VaultItem>.error(
              const FreshWardenException(
                code: FreshWardenErrorCode.internal,
                message: 'Failed to decrypt item B',
              ),
            );
          }
          return bridge._seedDelegate!.getItem(id);
        };

        final loadFuture = container.read(vaultProvider.notifier).loadAll();
        await loadAStarted.future;

        // While loadAll()'s getItem('item-github') is in flight, select 'item-note' which fails.
        await container.read(vaultProvider.notifier).selectItem('item-note');
        final midState = container.read(vaultProvider);
        expect(midState.selectedItemId, 'item-note');
        expect(midState.selectedItem, isNull);
        expect(midState.error, 'Failed to decrypt item B');

        // Now slower loadAll() completes getItem('item-github').
        loadAGate.complete(itemGithub);
        await loadFuture;

        final finalState = container.read(vaultProvider);
        expect(finalState.isLoading, isFalse);
        expect(finalState.selectedItemId, 'item-note');
        expect(finalState.selectedItem, isNull);
        expect(finalState.error, 'Failed to decrypt item B');
      },
    );

    test(
      'preserves concurrent failed selectItem(B) error when slower loadAll() getItem(A) throws',
      () async {
        final bridge = _R3HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });

        await container.read(vaultProvider.notifier).loadAll();
        await container.read(vaultProvider.notifier).selectItem('item-github');

        final loadAGate = Completer<VaultItem>();
        final loadAStarted = Completer<void>();
        bridge.onGetItem = (id) {
          if (id == 'item-github') {
            if (!loadAStarted.isCompleted) loadAStarted.complete();
            return loadAGate.future;
          }
          if (id == 'item-note') {
            return Future<VaultItem>.error(
              const FreshWardenException(
                code: FreshWardenErrorCode.internal,
                message: 'Failed to decrypt item B',
              ),
            );
          }
          return bridge._seedDelegate!.getItem(id);
        };

        final loadFuture = container.read(vaultProvider.notifier).loadAll();
        await loadAStarted.future;

        await container.read(vaultProvider.notifier).selectItem('item-note');
        expect(container.read(vaultProvider).error, 'Failed to decrypt item B');

        // Slower loadAll() getItem('item-github') fails with a different error.
        loadAGate.completeError(
          const FreshWardenException(
            code: FreshWardenErrorCode.notFound,
            message: 'Stale item A not found',
          ),
        );
        await loadFuture;

        final finalState = container.read(vaultProvider);
        expect(finalState.isLoading, isFalse);
        expect(finalState.selectedItemId, 'item-note');
        expect(finalState.selectedItem, isNull);
        expect(finalState.error, 'Failed to decrypt item B');
      },
    );

    test(
      'clears selectedItemId, selectedItem, and error when concurrent selectItem(B) target is absent from loadAll() snapshot',
      () async {
        final bridge = _R3HookedFakeBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        final container = ProviderContainer(
          overrides: [bridgeProvider.overrideWithValue(bridge)],
        );
        addTearDown(() {
          container.dispose();
          bridge.dispose();
        });

        await container.read(vaultProvider.notifier).loadAll();
        await container.read(vaultProvider.notifier).selectItem('item-github');
        final itemGithub = container.read(vaultProvider).selectedItem!;
        final allItems = await bridge._seedDelegate!.listItems();
        final snapshotWithoutB =
            allItems.where((i) => i.id != 'item-note').toList();

        // Subcase 1: loadAll() getItem(A) succeeds while B was selected and loaded.
        final loadAGate1 = Completer<VaultItem>();
        final loadAStarted1 = Completer<void>();
        bridge.onListItems = () async => snapshotWithoutB;
        bridge.onGetItem = (id) {
          if (id == 'item-github') {
            if (!loadAStarted1.isCompleted) loadAStarted1.complete();
            return loadAGate1.future;
          }
          return bridge._seedDelegate!.getItem(id);
        };

        final loadFuture1 = container.read(vaultProvider.notifier).loadAll();
        await loadAStarted1.future;

        await container.read(vaultProvider.notifier).selectItem('item-note');
        expect(container.read(vaultProvider).selectedItemId, 'item-note');
        expect(container.read(vaultProvider).selectedItem?.id, 'item-note');

        loadAGate1.complete(itemGithub);
        await loadFuture1;

        final state1 = container.read(vaultProvider);
        expect(state1.isLoading, isFalse);
        expect(state1.selectedItemId, isNull);
        expect(state1.selectedItem, isNull);
        expect(state1.error, isNull);

        // Subcase 2: loadAll() getItem(A) throws while B was selected and failed with error.
        bridge.onGetItem = null;
        await container.read(vaultProvider.notifier).selectItem('item-github');

        final loadAGate2 = Completer<VaultItem>();
        final loadAStarted2 = Completer<void>();
        bridge.onGetItem = (id) {
          if (id == 'item-github') {
            if (!loadAStarted2.isCompleted) loadAStarted2.complete();
            return loadAGate2.future;
          }
          if (id == 'item-note') {
            return Future<VaultItem>.error(
              const FreshWardenException(
                code: FreshWardenErrorCode.notFound,
                message: 'Item B deleted on server',
              ),
            );
          }
          return bridge._seedDelegate!.getItem(id);
        };

        final loadFuture2 = container.read(vaultProvider.notifier).loadAll();
        await loadAStarted2.future;

        await container.read(vaultProvider.notifier).selectItem('item-note');
        expect(container.read(vaultProvider).selectedItemId, 'item-note');
        expect(container.read(vaultProvider).error, 'Item B deleted on server');

        loadAGate2.completeError(
          const FreshWardenException(
            code: FreshWardenErrorCode.internal,
            message: 'Stale item A error',
          ),
        );
        await loadFuture2;

        final state2 = container.read(vaultProvider);
        expect(state2.isLoading, isFalse);
        expect(state2.selectedItemId, isNull);
        expect(state2.selectedItem, isNull);
        expect(state2.error, isNull);
      },
    );
  });

  group('#148-2: MoveToOrgDialog onMoved preserves ItemEditorPane completion under interleaved dialog', () {
    testWidgets(
      'ItemEditorPane clears dirty state and calls onSaved when approval dialog interleaves above MoveToOrgDialog',
      (tester) async {
        final moveGate = Completer<VaultItem>();
        final navKey = GlobalKey<NavigatorState>();
        final editorKey = GlobalKey<ItemEditorPaneState>();
        final bridge = _R3HookedFakeBridge.seeded(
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
        await container.read(vaultProvider.notifier).loadAll();

        final item = await bridge.getItem('item-github');
        final savedItems = <VaultItem>[];

        await tester.pumpWidget(
          _wrapApp(
            container,
            Scaffold(
              body: ItemEditorPane(
                key: editorKey,
                editingItem: item,
                onCancel: () {},
                onSaved: savedItems.add,
              ),
            ),
            navigatorKey: navKey,
          ),
        );
        await tester.pumpAndSettle();

        // Make the editor dirty so Discard & Move exercises dirty-flag reset on move.
        await tester.enterText(
          find.byKey(const Key('editor_name_field')),
          'Unsaved Personal Name',
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('editor_move_to_org_button')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('editor_unsaved_move_dialog')), findsOneWidget);

        await tester.tap(find.byKey(const Key('editor_move_discard_button')));
        await tester.pumpAndSettle();
        expect(find.byType(MoveToOrgDialog), findsOneWidget);

        // Select V2 org + writable collection and submit.
        await tester.tap(find.byKey(const Key('move_org_dropdown')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('move_org_option_org-v2')).last);
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('move_collection_col-v2-ops')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('move_org_submit_button')));
        await tester.pump();

        // Push an approval dialog above MoveToOrgDialog while moveItemToOrg is in flight.
        _pushInterleavedApprovalDialog(navKey.currentState!);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );

        final movedItem = item.copyWith(
          organizationId: 'org-v2',
          collectionIds: const ['col-v2-ops'],
        );
        moveGate.complete(movedItem);
        await tester.pumpAndSettle();

        // Top approval dialog remains intact, MoveToOrgDialog is removed,
        // and ItemEditorPane still received the moved item and cleared dirty state.
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );
        expect(find.byType(MoveToOrgDialog), findsNothing);
        expect(savedItems, hasLength(1));
        expect(savedItems.single.id, 'item-github');
        expect(savedItems.single.organizationId, 'org-v2');
        expect(savedItems.single.collectionIds, const ['col-v2-ops']);
        expect(await editorKey.currentState!.confirmDiscardChanges(), isTrue);
        expect(
          find.byKey(const Key('editor_discard_confirm_dialog')),
          findsNothing,
        );
      },
    );

    testWidgets(
      'MoveToOrgDialog invokes onMoved before safeDismissRoute even when showDialog resolves null',
      (tester) async {
        final moveGate = Completer<VaultItem>();
        final navKey = GlobalKey<NavigatorState>();
        final bridge = _R3HookedFakeBridge.seeded(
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
        await container.read(vaultProvider.notifier).loadAll();

        final item = await bridge.getItem('item-github');
        final callbackResults = <VaultItem>[];
        Future<VaultItem?>? dialogFuture;

        await tester.pumpWidget(
          _wrapApp(
            container,
            Scaffold(
              body: Builder(
                builder: (context) => ElevatedButton(
                  key: const Key('open_move_button'),
                  onPressed: () {
                    dialogFuture = showDialog<VaultItem>(
                      context: context,
                      builder: (_) => MoveToOrgDialog(
                        item: item,
                        onMoved: callbackResults.add,
                      ),
                    );
                  },
                  child: const Text('Open Move'),
                ),
              ),
            ),
            navigatorKey: navKey,
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('open_move_button')));
        await tester.pumpAndSettle();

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

        final movedItem = item.copyWith(
          organizationId: 'org-v2',
          collectionIds: const ['col-v2-ops'],
        );
        moveGate.complete(movedItem);
        await tester.pumpAndSettle();

        expect(await dialogFuture, isNull);
        expect(callbackResults, hasLength(1));
        expect(callbackResults.single.organizationId, 'org-v2');
      },
    );
  });

  group('#148-3: ExportVaultDialog onCompleted preserves AccountActionsSection status under interleaved dialog', () {
    testWidgets(
      'AccountActionsSection delivers export status message when approval dialog interleaves above ExportVaultDialog',
      (tester) async {
        final exportGate = Completer<ExportVaultResult>();
        final navKey = GlobalKey<NavigatorState>();
        final bridge = _R3HookedFakeBridge.seeded(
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

        final statuses = <String>[];
        final errors = <String>[];

        await tester.pumpWidget(
          _wrapApp(
            container,
            Scaffold(
              body: SingleChildScrollView(
                child: AccountActionsSection(
                  onFeedback: ({String? status, String? error}) {
                    if (status != null) statuses.add(status);
                    if (error != null) errors.add(error);
                  },
                ),
              ),
            ),
            navigatorKey: navKey,
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('settings_export_vault_button')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('export_vault_dialog')), findsOneWidget);

        await tester.enterText(
          find.byKey(const Key('export_master_password_field')),
          'correct-horse-battery-staple',
        );
        await tester.tap(find.byKey(const Key('export_confirm_button')));
        await tester.pump();

        // Interleave an approval dialog while exportVault is in flight.
        _pushInterleavedApprovalDialog(navKey.currentState!);
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );

        exportGate.complete(
          const ExportVaultResult(format: 'json', data: '{"items":[]}'),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('export_vault_dialog')), findsNothing);
        expect(errors, isEmpty);
        expect(statuses, ['Exported vault (json) copied to clipboard.']);
      },
    );

    testWidgets(
      'ExportVaultDialog does not invoke onCompleted when vault locks mid-export under interleaved dialog',
      (tester) async {
        final exportGate = Completer<ExportVaultResult>();
        final navKey = GlobalKey<NavigatorState>();
        final bridge = _R3HookedFakeBridge.seeded(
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

        final completedMessages = <String>[];

        await tester.pumpWidget(
          _wrapApp(
            container,
            Scaffold(
              body: Builder(
                builder: (context) => ElevatedButton(
                  key: const Key('open_export_button'),
                  onPressed: () {
                    showDialog<String>(
                      context: context,
                      builder: (_) => ExportVaultDialog(
                        clipboardClearDuration: const Duration(seconds: 30),
                        onCompleted: completedMessages.add,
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
        await tester.enterText(
          find.byKey(const Key('export_master_password_field')),
          'correct-horse-battery-staple',
        );
        await tester.tap(find.byKey(const Key('export_confirm_button')));
        await tester.pump();

        _pushInterleavedApprovalDialog(navKey.currentState!);
        await tester.pumpAndSettle();

        // Lock the session while export is in flight.
        await container.read(sessionProvider.notifier).lock();
        exportGate.complete(
          const ExportVaultResult(format: 'json', data: '{"items":[]}'),
        );
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('interleaved_approval_dialog')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('export_vault_dialog')), findsNothing);
        expect(completedMessages, isEmpty);
      },
    );
  });
}
