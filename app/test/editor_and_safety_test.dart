import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/bridge.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/editor/attachments_section.dart';
import 'package:freshwarden_app/features/editor/folder_dialog.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/features/editor/move_to_org_dialog.dart';
import 'package:freshwarden_app/features/vault/desktop_shell.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:material_ui/material_ui.dart';

class _SpyBridge implements FreshWardenBridge {
  _SpyBridge(this.inner);

  final FakeFreshWardenBridge inner;

  final List<({String id, String orgId, List<String> collectionIds, bool confirmV1Downgrade})>
      moveCalls = [];
  final List<({String id, NewVaultItem item})> updateCalls = [];
  int mutationCallCount = 0;
  int scanQrCallCount = 0;
  bool throwDowngradeOnce = false;
  Future<VaultItem> Function(String id)? getItemOverride;
  FreshWardenException? updateItemError;

  @override
  Stream<VaultUiEvent> get events => inner.events;

  @override
  Future<SessionStatus> getStatus() => inner.getStatus();

  @override
  Future<SessionStatus> loginPassword({
    required String serverUrl,
    String? customCaPem,
    required String email,
    required String password,
    TwoFactorSubmission? twoFactor,
    String? newDeviceOtp,
  }) =>
      inner.loginPassword(
        serverUrl: serverUrl,
        customCaPem: customCaPem,
        email: email,
        password: password,
        twoFactor: twoFactor,
        newDeviceOtp: newDeviceOtp,
      );

  @override
  Future<SessionStatus> loginApiKey({
    required String serverUrl,
    String? customCaPem,
    required String clientId,
    required String clientSecret,
  }) =>
      inner.loginApiKey(
        serverUrl: serverUrl,
        customCaPem: customCaPem,
        clientId: clientId,
        clientSecret: clientSecret,
      );

  @override
  Future<void> logout() => inner.logout();

  @override
  Future<SessionStatus> unlockWithPassword({
    required String accountId,
    required String password,
  }) =>
      inner.unlockWithPassword(accountId: accountId, password: password);

  @override
  Future<SessionStatus> unlockWithBiometrics({required String accountId}) =>
      inner.unlockWithBiometrics(accountId: accountId);

  @override
  Future<void> lock() => inner.lock();

  @override
  Future<void> shutdownAgent() => inner.shutdownAgent();

  @override
  Future<SessionStatus> sync() => inner.sync();

  @override
  Future<List<VaultItemSummary>> listItems() => inner.listItems();

  @override
  Future<int> recordItemUse(String id, {int? usedAtMs}) =>
      inner.recordItemUse(id, usedAtMs: usedAtMs);

  @override
  Future<VaultItem> getItem(String id) {
    final override = getItemOverride;
    if (override != null) {
      return override(id);
    }
    return inner.getItem(id);
  }

  @override
  Future<VaultItem> createItem(NewVaultItem item) {
    mutationCallCount++;
    return inner.createItem(item);
  }

  @override
  Future<VaultItem> updateItem(String id, NewVaultItem item) {
    mutationCallCount++;
    updateCalls.add((id: id, item: item));
    final err = updateItemError;
    if (err != null) {
      updateItemError = null;
      throw err;
    }
    return inner.updateItem(id, item);
  }

  @override
  Future<VaultItem> moveItemToOrg({
    required String id,
    required String orgId,
    required List<String> collectionIds,
    bool confirmV1Downgrade = false,
  }) {
    mutationCallCount++;
    moveCalls.add((
      id: id,
      orgId: orgId,
      collectionIds: List.unmodifiable(collectionIds),
      confirmV1Downgrade: confirmV1Downgrade,
    ));
    if (throwDowngradeOnce && !confirmV1Downgrade) {
      throwDowngradeOnce = false;
      throw const FreshWardenException(
        code: FreshWardenErrorCode.downgradeConfirmationRequired,
        message: 'Server requires explicit confirmation for v2 -> v1 downgrade',
        downgradeFrom: EncryptionProfile.v2,
        downgradeTo: EncryptionProfile.v1,
      );
    }
    return inner.moveItemToOrg(
      id: id,
      orgId: orgId,
      collectionIds: collectionIds,
      confirmV1Downgrade: confirmV1Downgrade,
    );
  }

  @override
  Future<void> trashItem(String id) {
    mutationCallCount++;
    return inner.trashItem(id);
  }

  @override
  Future<VaultItem> restoreItem(String id) {
    mutationCallCount++;
    return inner.restoreItem(id);
  }

  @override
  Future<void> deleteItem(String id) {
    mutationCallCount++;
    return inner.deleteItem(id);
  }

  @override
  Future<List<FolderDto>> listFolders() => inner.listFolders();

  @override
  Future<FolderDto> createFolder(String name) {
    mutationCallCount++;
    return inner.createFolder(name);
  }

  @override
  Future<FolderDto> updateFolder(String id, String name) {
    mutationCallCount++;
    return inner.updateFolder(id, name);
  }

  @override
  Future<void> deleteFolder(String id) {
    mutationCallCount++;
    return inner.deleteFolder(id);
  }

  @override
  Future<List<CollectionDto>> listCollections() => inner.listCollections();

  @override
  Future<List<OrganizationDto>> listOrganizations() => inner.listOrganizations();

  @override
  Future<AttachmentMeta> uploadAttachment({
    required String cipherId,
    required String fileName,
    required List<int> bytes,
  }) {
    mutationCallCount++;
    return inner.uploadAttachment(
      cipherId: cipherId,
      fileName: fileName,
      bytes: bytes,
    );
  }

  @override
  Future<List<int>> downloadAttachment({
    required String cipherId,
    required String attachmentId,
  }) =>
      inner.downloadAttachment(
        cipherId: cipherId,
        attachmentId: attachmentId,
      );

  @override
  Future<TotpCodeDto> computeTotp(String secretOrUri) =>
      inner.computeTotp(secretOrUri);

  @override
  Future<String> generatePassword(PasswordGenOptions options) =>
      inner.generatePassword(options);

  @override
  Future<String> generatePassphrase(PassphraseGenOptions options) =>
      inner.generatePassphrase(options);

  @override
  Future<String> generateUsername(UsernameGenOptions options) =>
      inner.generateUsername(options);

  @override
  Future<OtpAuthSpecDto> scanQrFromScreen() {
    scanQrCallCount++;
    return inner.scanQrFromScreen();
  }

  @override
  Future<void> copySensitive(
    String text, {
    Duration autoClearAfter = const Duration(seconds: 30),
  }) =>
      inner.copySensitive(text, autoClearAfter: autoClearAfter);

  @override
  Future<void> autoType({
    required String username,
    required String password,
    bool submit = false,
  }) =>
      inner.autoType(username: username, password: password, submit: submit);

  @override
  Future<BiometricCapabilityDto> getBiometricCapability() =>
      inner.getBiometricCapability();

  @override
  Future<BiometricCapabilityDto> setBiometricEnabled(bool enabled) =>
      inner.setBiometricEnabled(enabled);

  @override
  Future<bool> authenticateBiometrics({required String reason}) =>
      inner.authenticateBiometrics(reason: reason);

  @override
  Future<SshAgentStatusDto> sshAgentStatus() => inner.sshAgentStatus();

  @override
  Future<void> respondSshApproval({
    required String requestId,
    required bool approved,
    int graceSeconds = 0,
    bool untilLock = false,
  }) =>
      inner.respondSshApproval(
        requestId: requestId,
        approved: approved,
        graceSeconds: graceSeconds,
        untilLock: untilLock,
      );

  @override
  Future<void> setAutoLockTimeout(int idleTimeoutSecs) =>
      inner.setAutoLockTimeout(idleTimeoutSecs);

  @override
  Future<void> respondPasskeyUv({
    required String requestId,
    required bool approved,
    required bool uvVerified,
    String? masterPassword,
  }) =>
      inner.respondPasskeyUv(
        requestId: requestId,
        approved: approved,
        uvVerified: uvVerified,
        masterPassword: masterPassword,
      );

  @override
  Future<ExportVaultResult> exportVault({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
  }) =>
      inner.exportVault(
        masterPassword: masterPassword,
        format: format,
        exportPassword: exportPassword,
      );

  @override
  Future<String> exportVaultToFile({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
    required String destinationPath,
  }) =>
      inner.exportVaultToFile(
        masterPassword: masterPassword,
        format: format,
        exportPassword: exportPassword,
        destinationPath: destinationPath,
      );

  @override
  Future<void> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
    String? newHint,
  }) =>
      inner.changeMasterPassword(
        currentPassword: currentPassword,
        newPassword: newPassword,
        newHint: newHint,
      );

  @override
  Future<void> deleteAccount({
    required String masterPassword,
  }) =>
      inner.deleteAccount(masterPassword: masterPassword);

  @override
  Future<DebugLogsInfo> setDebugMode(bool enabled) =>
      inner.setDebugMode(enabled);

  @override
  Future<DebugLogsInfo> getDebugLogs({int limit = 200}) =>
      inner.getDebugLogs(limit: limit);

  @override
  Future<DebugLogsInfo> clearDebugLogs() => inner.clearDebugLogs();

  @override
  Future<NativeMessagingStatus> getNativeMessagingStatus() =>
      inner.getNativeMessagingStatus();

  @override
  Future<NativeMessagingStatus> installNativeMessagingManifest({
    required String browser,
    required String extensionId,
  }) =>
      inner.installNativeMessagingManifest(
        browser: browser,
        extensionId: extensionId,
      );

  @override
  void dispose() => inner.dispose();
}

void main() {
  Future<ProviderContainer> pumpDesktopApp(
    WidgetTester tester,
    FreshWardenBridge bridge, {
    Size size = const Size(1280, 900),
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

    return ProviderScope.containerOf(
      tester.element(find.byType(home == null ? FreshWardenApp : MaterialApp)),
    );
  }

  Future<void> enterEditorText(
    WidgetTester tester,
    Key key,
    String text,
  ) async {
    final finder = find.byKey(key);
    await tester.ensureVisible(finder);
    await tester.enterText(finder, text);
    await tester.pumpAndSettle();
  }

  Future<void> tapKey(WidgetTester tester, Key key) async {
    final finder = find.byKey(key);
    await tester.ensureVisible(finder);
    await tester.tap(finder);
    await tester.pumpAndSettle();
  }

  Future<void> selectCipherType(WidgetTester tester, CipherType type) async {
    await tapKey(tester, const Key('editor_type_dropdown'));
    final option = find.byKey(Key('editor_type_option_${type.name}')).last;
    await tester.ensureVisible(option);
    await tester.pumpAndSettle();
    await tester.tap(option, warnIfMissed: false);
    await tester.pumpAndSettle();
  }

  group('Item Editor, Safety Guards, Attachments, Folders & Events', () {
    testWidgets('test_five_item_types_create_and_edit_roundtrip',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final bridge = _SpyBridge(fake);
      final container = await pumpDesktopApp(tester, bridge);

      // --- 1. CREATE & EDIT LOGIN (with generator, URI match type, custom fields, null clearing) ---
      await tapKey(tester, const Key('new_item_button'));
      expect(find.byType(ItemEditorPane), findsOneWidget);

      await enterEditorText(tester, const Key('editor_name_field'), 'GitLab Work');
      await enterEditorText(
        tester,
        const Key('editor_login_username_field'),
        'alice@gitlab.test',
      );
      await tapKey(tester, const Key('editor_generate_password_button'));
      final generatedPw = tester
          .widget<TextField>(find.byKey(const Key('editor_login_password_field')))
          .controller!
          .text;
      expect(generatedPw, isNotEmpty);

      await tapKey(tester, const Key('editor_add_uri_button'));
      await enterEditorText(
        tester,
        const Key('editor_uri_field_0'),
        'https://gitlab.test/users/sign_in',
      );
      await tapKey(tester, const Key('editor_uri_match_0'));
      final matchOption = find.byKey(const Key('uri_match_option_exact')).last;
      await tester.ensureVisible(matchOption);
      await tester.pumpAndSettle();
      await tester.tap(matchOption, warnIfMissed: false);
      await tester.pumpAndSettle();

      await enterEditorText(
        tester,
        const Key('editor_login_totp_field'),
        'JBSWY3DPEHPK3PXP',
      );
      await enterEditorText(
        tester,
        const Key('editor_notes_field'),
        'Initial login notes',
      );

      // Add a folder & favorite
      await tapKey(tester, const Key('editor_folder_dropdown'));
      await tester.tap(
        find.byKey(const Key('editor_folder_option_folder-work')).last,
        warnIfMissed: false,
      );
      await tester.pumpAndSettle();
      await tapKey(tester, const Key('editor_favorite_switch'));

      // Add 2 custom fields (text & hidden) and reorder them
      await tapKey(tester, const Key('editor_add_custom_field_button'));
      await enterEditorText(
        tester,
        const Key('editor_custom_field_name_0'),
        'Workspace',
      );
      await enterEditorText(
        tester,
        const Key('editor_custom_field_value_0'),
        'core-eng',
      );
      await tapKey(tester, const Key('editor_add_custom_field_button'));
      await tapKey(tester, const Key('editor_custom_field_type_1'));
      await tester.tap(
        find.byKey(const Key('custom_field_type_option_1')).last,
        warnIfMissed: false,
      );
      await tester.pumpAndSettle();
      await enterEditorText(
        tester,
        const Key('editor_custom_field_name_1'),
        'API Token',
      );
      await enterEditorText(
        tester,
        const Key('editor_custom_field_value_1'),
        'glpat-secret',
      );
      // Move field 1 up to index 0
      await tapKey(tester, const Key('editor_custom_field_move_up_1'));

      await tapKey(tester, const Key('editor_save_button'));
      expect(find.byType(ItemEditorPane), findsNothing);

      final createdLogin = container.read(vaultProvider).selectedItem!;
      expect(createdLogin.name, 'GitLab Work');
      expect(createdLogin.favorite, isTrue);
      expect(createdLogin.folderId, 'folder-work');
      expect(createdLogin.notes, 'Initial login notes');
      final loginData = createdLogin.data as LoginData;
      expect(loginData.username, 'alice@gitlab.test');
      expect(loginData.password, generatedPw);
      expect(loginData.totp, 'JBSWY3DPEHPK3PXP');
      expect(loginData.uris.single.uri, 'https://gitlab.test/users/sign_in');
      expect(loginData.uris.single.matchType, UriMatchType.exact);
      expect(createdLogin.fields.length, 2);
      expect(createdLogin.fields[0].name, 'API Token');
      expect(createdLogin.fields[0].fieldType, CustomFieldType.hidden);
      expect(createdLogin.fields[1].name, 'Workspace');

      // Re-open edit and CLEAR nullable fields (notes, folderId, totp) & remove 1 custom field
      await tapKey(tester, const Key('detail_edit_button'));
      await enterEditorText(tester, const Key('editor_notes_field'), '');
      await enterEditorText(tester, const Key('editor_login_totp_field'), '');
      await tapKey(tester, const Key('editor_folder_dropdown'));
      await tester.tap(
        find.byKey(const Key('editor_folder_option_none')).last,
        warnIfMissed: false,
      );
      await tester.pumpAndSettle();
      await tapKey(tester, const Key('editor_custom_field_remove_1'));
      await tapKey(tester, const Key('editor_save_button'));

      final updatedLogin = container.read(vaultProvider).selectedItem!;
      expect(updatedLogin.notes, isNull);
      expect(updatedLogin.folderId, isNull);
      expect((updatedLogin.data as LoginData).totp, isNull);
      expect(updatedLogin.fields.length, 1);

      // Verify editing seeded GitHub preserves passkeys (fido2Credentials)
      await tapKey(tester, const Key('vault_list_item_item-github'));
      await tapKey(tester, const Key('detail_edit_button'));
      await enterEditorText(tester, const Key('editor_name_field'), 'GitHub Main');
      await tapKey(tester, const Key('editor_save_button'));
      final updatedGithub = await bridge.getItem('item-github');
      expect(updatedGithub.name, 'GitHub Main');
      expect((updatedGithub.data as LoginData).fido2Credentials, hasLength(1));

      // --- 2. CREATE & EDIT CARD ---
      await tapKey(tester, const Key('new_item_button'));
      await selectCipherType(tester, CipherType.card);
      await enterEditorText(tester, const Key('editor_name_field'), 'Travel Amex');
      await enterEditorText(
        tester,
        const Key('editor_card_holder_field'),
        'Alice Example',
      );
      await enterEditorText(tester, const Key('editor_card_brand_field'), 'Amex');
      await enterEditorText(
        tester,
        const Key('editor_card_number_field'),
        '378282246310005',
      );
      await enterEditorText(tester, const Key('editor_card_exp_month_field'), '11');
      await enterEditorText(tester, const Key('editor_card_exp_year_field'), '2030');
      await enterEditorText(tester, const Key('editor_card_code_field'), '1234');
      await tapKey(tester, const Key('editor_save_button'));

      final createdCard = container.read(vaultProvider).selectedItem!;
      expect((createdCard.data as CardData).brand, 'Amex');
      await tapKey(tester, const Key('detail_edit_button'));
      await enterEditorText(tester, const Key('editor_card_brand_field'), 'Visa');
      await tapKey(tester, const Key('editor_save_button'));
      expect((container.read(vaultProvider).selectedItem!.data as CardData).brand, 'Visa');

      // --- 3. CREATE & EDIT IDENTITY ---
      await tapKey(tester, const Key('new_item_button'));
      await selectCipherType(tester, CipherType.identity);
      await enterEditorText(tester, const Key('editor_name_field'), 'Alice Home');
      await enterEditorText(tester, const Key('editor_identity_first_name_field'), 'Alice');
      await enterEditorText(tester, const Key('editor_identity_last_name_field'), 'Smith');
      await enterEditorText(tester, const Key('editor_identity_email_field'), 'home@example.com');
      await enterEditorText(tester, const Key('editor_identity_ssn_field'), '123-45-6789');
      await tapKey(tester, const Key('editor_save_button'));

      final createdId = container.read(vaultProvider).selectedItem!;
      expect((createdId.data as IdentityData).ssn, '123-45-6789');
      await tapKey(tester, const Key('detail_edit_button'));
      await enterEditorText(tester, const Key('editor_identity_city_field'), 'Basel');
      await tapKey(tester, const Key('editor_save_button'));
      expect((container.read(vaultProvider).selectedItem!.data as IdentityData).city, 'Basel');

      // --- 4. CREATE & EDIT SECURE NOTE ---
      await tapKey(tester, const Key('new_item_button'));
      await selectCipherType(tester, CipherType.secureNote);
      await enterEditorText(tester, const Key('editor_name_field'), 'Recovery Plan');
      await enterEditorText(tester, const Key('editor_notes_field'), 'Step 1: breathe');
      await tapKey(tester, const Key('editor_save_button'));

      final createdNote = container.read(vaultProvider).selectedItem!;
      expect(createdNote.cipherType, CipherType.secureNote);
      expect(createdNote.notes, 'Step 1: breathe');
      await tapKey(tester, const Key('detail_edit_button'));
      await enterEditorText(tester, const Key('editor_notes_field'), 'Step 2: verify');
      await tapKey(tester, const Key('editor_save_button'));
      expect(container.read(vaultProvider).selectedItem!.notes, 'Step 2: verify');

      // --- 5. CREATE & EDIT SSH KEY ---
      await tapKey(tester, const Key('new_item_button'));
      await selectCipherType(tester, CipherType.sshKey);
      await enterEditorText(tester, const Key('editor_name_field'), 'Deploy Key');
      await enterEditorText(
        tester,
        const Key('editor_ssh_public_key_field'),
        'ssh-ed25519 AAAAdeploy alice@host',
      );
      await enterEditorText(
        tester,
        const Key('editor_ssh_private_key_field'),
        'PRIVATE-KEY-CONTENT',
      );
      await enterEditorText(
        tester,
        const Key('editor_ssh_fingerprint_field'),
        'SHA256:deployFp',
      );
      await tapKey(tester, const Key('editor_save_button'));

      final createdSsh = container.read(vaultProvider).selectedItem!;
      expect((createdSsh.data as SshKeyData).privateKey, 'PRIVATE-KEY-CONTENT');
      await tapKey(tester, const Key('detail_edit_button'));
      await tapKey(tester, const Key('editor_ssh_toggle_private_key'));
      await enterEditorText(
        tester,
        const Key('editor_ssh_fingerprint_field'),
        'SHA256:deployFpV2',
      );
      await tapKey(tester, const Key('editor_save_button'));
      expect(
        (container.read(vaultProvider).selectedItem!.data as SshKeyData).keyFingerprint,
        'SHA256:deployFpV2',
      );
    });

    testWidgets('test_invalid_signature_blocks_edit_and_v2_to_v1_requires_dialog',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final bridge = _SpyBridge(fake);
      final container = await pumpDesktopApp(tester, bridge);

      // 1. SignatureInvalid blocks edit, trash, move, and attachment upload in detail pane.
      await tapKey(tester, const Key('vault_list_item_item-tampered'));
      expect(find.byKey(const Key('signature_invalid_banner')), findsOneWidget);
      expect(
        tester
            .widget<ButtonStyleButton>(find.byKey(const Key('detail_edit_button')))
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<ButtonStyleButton>(find.byKey(const Key('detail_trash_button')))
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<ButtonStyleButton>(
              find.byKey(const Key('attachment_upload_button')),
            )
            .onPressed,
        isNull,
      );

      // 2. Moving V2 personal item into V1 org pops downgrade confirmation dialog.
      await tapKey(tester, const Key('vault_list_item_item-github'));
      await tapKey(tester, const Key('detail_move_to_org_button'));
      expect(find.byType(MoveToOrgDialog), findsOneWidget);

      await tapKey(tester, const Key('move_org_dropdown'));
      await tester.tap(find.byKey(const Key('move_org_option_org-v1')).last);
      await tester.pumpAndSettle();

      // Read-only collection checkbox is disabled.
      final readOnlyCheckbox = tester.widget<CheckboxListTile>(
        find.byKey(const Key('move_collection_col-readonly')),
      );
      expect(readOnlyCheckbox.onChanged, isNull);

      await tapKey(tester, const Key('move_collection_col-shared'));
      await tapKey(tester, const Key('move_org_submit_button'));

      // Explicit V2 -> V1 downgrade dialog appears BEFORE any write call.
      expect(find.byKey(const Key('v1_downgrade_confirm_dialog')), findsOneWidget);
      expect(bridge.moveCalls, isEmpty);

      // Cancelling sends NO write request.
      await tapKey(tester, const Key('v1_downgrade_cancel_button'));
      expect(find.byKey(const Key('v1_downgrade_confirm_dialog')), findsNothing);
      expect(bridge.moveCalls, isEmpty);
      expect(
        (await bridge.getItem('item-github')).profile,
        EncryptionProfile.v2,
      );

      // Confirming submits with confirmV1Downgrade: true.
      await tapKey(tester, const Key('move_org_submit_button'));
      expect(find.byKey(const Key('v1_downgrade_confirm_dialog')), findsOneWidget);
      await tapKey(tester, const Key('v1_downgrade_confirm_button'));
      expect(find.byType(MoveToOrgDialog), findsNothing);
      expect(bridge.moveCalls.length, 1);
      expect(bridge.moveCalls.single.confirmV1Downgrade, isTrue);
      expect(bridge.moveCalls.single.orgId, 'org-v1');
      expect(bridge.moveCalls.single.collectionIds, ['col-shared']);
      expect(
        container.read(vaultProvider).selectedItem?.organizationId,
        'org-v1',
      );
      expect(
        container.read(vaultProvider).selectedItem?.profile,
        EncryptionProfile.v1,
      );

      // 3. Reactive DowngradeConfirmationRequired from bridge also triggers dialog.
      bridge.throwDowngradeOnce = true;
      await tapKey(tester, const Key('vault_list_item_item-note'));
      await tapKey(tester, const Key('detail_move_to_org_button'));
      await tapKey(tester, const Key('move_org_dropdown'));
      await tester.tap(find.byKey(const Key('move_org_option_org-v2')).last);
      await tester.pumpAndSettle();
      await tapKey(tester, const Key('move_collection_col-v2-ops'));
      await tapKey(tester, const Key('move_org_submit_button'));

      expect(find.byKey(const Key('v1_downgrade_confirm_dialog')), findsOneWidget);
      expect(bridge.moveCalls.length, 2);
      expect(bridge.moveCalls.last.confirmV1Downgrade, isFalse);

      await tapKey(tester, const Key('v1_downgrade_confirm_button'));
      expect(bridge.moveCalls.length, 3);
      expect(bridge.moveCalls.last.confirmV1Downgrade, isTrue);

      // 4. Defense in depth: ItemEditorPane directly given an invalid-signature item disables Save.
      final tamperedItem = await bridge.getItem('item-tampered');
      await pumpDesktopApp(
        tester,
        bridge,
        home: MaterialApp(
          home: Scaffold(
            body: ItemEditorPane(
              editingItem: tamperedItem,
              onCancel: () {},
              onSaved: (_) {},
            ),
          ),
        ),
      );
      expect(
        find.byKey(const Key('editor_signature_invalid_banner')),
        findsOneWidget,
      );
      expect(
        tester
            .widget<ButtonStyleButton>(find.byKey(const Key('editor_save_button')))
            .onPressed,
        isNull,
      );
    });

    testWidgets('test_readonly_collection_and_offline_block_mutations',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      fake.seedItem(
        const VaultItem(
          id: 'item-trashed-1',
          name: 'Old Retired Login',
          deletedDate: '2026-12-01T00:00:00Z',
          data: LoginData(username: 'old@example.com'),
        ),
      );
      final bridge = _SpyBridge(fake);
      final container = await pumpDesktopApp(tester, bridge);

      // Read-only collection blocks edit, trash, upload.
      await tapKey(tester, const Key('vault_list_item_item-readonly'));
      expect(find.byKey(const Key('readonly_collection_badge')), findsOneWidget);
      expect(
        tester
            .widget<ButtonStyleButton>(find.byKey(const Key('detail_edit_button')))
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<ButtonStyleButton>(find.byKey(const Key('detail_trash_button')))
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<ButtonStyleButton>(
              find.byKey(const Key('attachment_upload_button')),
            )
            .onPressed,
        isNull,
      );

      // Switch offline and verify ALL mutations are disabled.
      fake.setOffline(true);
      await container.read(sessionProvider.notifier).refreshStatus();
      await tester.pumpAndSettle();

      expect(find.text('Offline Read-Only Mode'), findsOneWidget);
      expect(
        tester
            .widget<ButtonStyleButton>(find.byKey(const Key('new_item_button')))
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<IconButton>(find.byKey(const Key('sidebar_add_folder_button')))
            .onPressed,
        isNull,
      );

      await tapKey(tester, const Key('vault_list_item_item-github'));
      expect(
        tester
            .widget<ButtonStyleButton>(find.byKey(const Key('detail_edit_button')))
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<ButtonStyleButton>(find.byKey(const Key('detail_trash_button')))
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<ButtonStyleButton>(
              find.byKey(const Key('detail_move_to_org_button')),
            )
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<ButtonStyleButton>(
              find.byKey(const Key('attachment_upload_button')),
            )
            .onPressed,
        isNull,
      );

      // Trashed item restore/delete disabled offline.
      await tapKey(tester, const Key('nav_trash'));
      await tapKey(tester, const Key('vault_list_item_item-trashed-1'));
      expect(
        tester
            .widget<ButtonStyleButton>(
              find.byKey(const Key('detail_restore_button')),
            )
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<ButtonStyleButton>(
              find.byKey(const Key('detail_delete_button')),
            )
            .onPressed,
        isNull,
      );

      // Ctrl+N does NOT open editor offline.
      await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await tester.sendKeyEvent(LogicalKeyboardKey.keyN);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
      await tester.pumpAndSettle();
      expect(find.byType(ItemEditorPane), findsNothing);
      expect(bridge.mutationCallCount, 0);

      // If editor is open when network disconnects, Save becomes disabled with banner.
      fake.setOffline(false);
      await container.read(sessionProvider.notifier).refreshStatus();
      await tester.pumpAndSettle();
      await tapKey(tester, const Key('nav_all_items'));
      await tapKey(tester, const Key('vault_list_item_item-github'));
      await tapKey(tester, const Key('detail_edit_button'));
      expect(find.byType(ItemEditorPane), findsOneWidget);

      fake.emitEvent(const VaultUiEvent.disconnected(reason: 'Link lost'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('editor_offline_banner')), findsOneWidget);
      expect(
        tester
            .widget<ButtonStyleButton>(find.byKey(const Key('editor_save_button')))
            .onPressed,
        isNull,
      );
      expect(bridge.mutationCallCount, 0);
    });

    testWidgets('test_attachments_folders_and_screen_qr_scan_fill_totp',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final bridge = _SpyBridge(fake);

      String? savedFileName;
      List<int>? savedBytes;

      await pumpDesktopApp(
        tester,
        bridge,
        home: MaterialApp(
          home: DesktopShell(
            pickAttachmentFile: () async => const PickedAttachmentFile(
              fileName: 'audit-log.txt',
              bytes: [65, 66, 67, 10],
            ),
            saveAttachmentFile: (fileName, bytes) async {
              savedFileName = fileName;
              savedBytes = bytes;
              return true;
            },
          ),
        ),
      );
      final container = ProviderScope.containerOf(
        tester.element(find.byType(DesktopShell)),
      );
      await container.read(sessionProvider.notifier).initialize();
      await tester.pumpAndSettle();

      // 1. Attachment upload & download.
      await tapKey(tester, const Key('vault_list_item_item-github'));
      await tapKey(tester, const Key('attachment_upload_button'));
      expect(find.text('audit-log.txt'), findsOneWidget);

      await tapKey(tester, const Key('attachment_download_att-1'));
      expect(savedFileName, 'recovery-codes.txt');
      expect(
        String.fromCharCodes(savedBytes!),
        'code-1\ncode-2\ncode-3\n',
      );

      // 2. Folder create, rename, and delete.
      await tapKey(tester, const Key('sidebar_add_folder_button'));
      expect(find.byType(FolderDialog), findsOneWidget);
      await enterEditorText(tester, const Key('folder_name_field'), 'Finance');
      await tapKey(tester, const Key('folder_save_button'));
      expect(find.text('Finance'), findsOneWidget);

      final createdFolder = (await bridge.listFolders())
          .firstWhere((f) => f.name == 'Finance');
      await tapKey(tester, Key('folder_menu_${createdFolder.id}'));
      await tester.tap(find.byKey(Key('folder_rename_${createdFolder.id}')).last);
      await tester.pumpAndSettle();
      await enterEditorText(
        tester,
        const Key('folder_name_field'),
        'Finance Ops',
      );
      await tapKey(tester, const Key('folder_save_button'));
      expect(find.text('Finance Ops'), findsOneWidget);

      await tapKey(tester, Key('folder_menu_${createdFolder.id}'));
      await tester.tap(find.byKey(Key('folder_delete_${createdFolder.id}')).last);
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('folder_delete_confirm_dialog')), findsOneWidget);
      await tapKey(tester, const Key('folder_delete_confirm_button'));
      expect(find.text('Finance Ops'), findsNothing);

      // 3. Screen QR scan fills TOTP field.
      const scannedUri =
          'otpauth://totp/Cloud:alice@example.com?secret=MFRGGZDFMZTWQ2LK&issuer=Cloud';
      fake.setNextQrScanResult(
        const OtpAuthSpecDto(
          rawUri: scannedUri,
          issuer: 'Cloud',
          accountName: 'alice@example.com',
        ),
      );
      await tapKey(tester, const Key('new_item_button'));
      await tapKey(tester, const Key('editor_scan_qr_button'));
      expect(bridge.scanQrCallCount, 1);
      final totpController = tester
          .widget<TextField>(find.byKey(const Key('editor_login_totp_field')))
          .controller!;
      expect(totpController.text, scannedUri);
    });

    testWidgets('test_desktop_edit_requested_event_opens_prefilled_editor',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final bridge = _SpyBridge(fake);
      final container = await pumpDesktopApp(tester, bridge);

      // 1. Valid JSON draft opens pre-filled editor automatically.
      final draftJson = jsonEncode({
        'type': 'login',
        'name': 'Browser Saved Login',
        'username': 'browser@example.com',
        'password': 'saved-pass-123',
        'uri': 'https://example.org/login',
        'totp': 'otpauth://totp/Example:browser@example.com?secret=ABCDEF',
      });
      fake.emitEvent(VaultUiEvent.desktopEditRequested(draftJson));
      await tester.pumpAndSettle();

      expect(find.byType(ItemEditorPane), findsOneWidget);
      expect(
        tester
            .widget<TextField>(find.byKey(const Key('editor_name_field')))
            .controller!
            .text,
        'Browser Saved Login',
      );
      expect(
        tester
            .widget<TextField>(
              find.byKey(const Key('editor_login_username_field')),
            )
            .controller!
            .text,
        'browser@example.com',
      );
      expect(
        tester
            .widget<TextField>(
              find.byKey(const Key('editor_login_password_field')),
            )
            .controller!
            .text,
        'saved-pass-123',
      );
      expect(
        tester
            .widget<TextField>(find.byKey(const Key('editor_uri_field_0')))
            .controller!
            .text,
        'https://example.org/login',
      );
      expect(
        tester
            .widget<TextField>(find.byKey(const Key('editor_login_totp_field')))
            .controller!
            .text,
        'otpauth://totp/Example:browser@example.com?secret=ABCDEF',
      );

      await tapKey(tester, const Key('editor_save_button'));
      final created = container.read(vaultProvider).selectedItem!;
      expect(created.name, 'Browser Saved Login');
      expect((created.data as LoginData).username, 'browser@example.com');

      // 2. Invalid JSON draft is ignored gracefully with error notice.
      fake.emitEvent(const VaultUiEvent.desktopEditRequested('{not-valid-json'));
      await tester.pumpAndSettle();
      expect(find.byType(ItemEditorPane), findsNothing);
      expect(find.textContaining('Invalid'), findsOneWidget);

      // 3. Draft targeting a SignatureInvalid item is blocked.
      final tamperedDraft = jsonEncode({
        'id': 'item-tampered',
        'name': 'Should Not Open',
      });
      fake.emitEvent(VaultUiEvent.desktopEditRequested(tamperedDraft));
      await tester.pumpAndSettle();
      expect(find.byType(ItemEditorPane), findsNothing);
      expect(find.textContaining('signature'), findsOneWidget);
    });

    test('test_sanitize_attachment_filename_strips_traversal_and_null_bytes', () {
      expect(sanitizeAttachmentFileName('../../etc/passwd'), 'passwd');
      expect(sanitizeAttachmentFileName(r'C:\evil\a.txt'), 'a.txt');
      expect(sanitizeAttachmentFileName('..'), 'attachment');
      expect(sanitizeAttachmentFileName('.'), 'attachment');
      expect(sanitizeAttachmentFileName(''), 'attachment');
      expect(sanitizeAttachmentFileName('   '), 'attachment');
      expect(sanitizeAttachmentFileName('foo/bar/../../'), 'attachment');
      expect(sanitizeAttachmentFileName('dir/sec\x00ret.txt'), 'secret.txt');
    });

    testWidgets(
        'test_desktop_edit_regressions_lock_mid_fetch_non_notfound_and_overlay',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      fake.seedItem(
        const VaultItem(
          id: 'item-trashed-edit',
          name: 'Retired Item',
          deletedDate: '2026-12-01T00:00:00Z',
          data: LoginData(username: 'old@example.com'),
        ),
      );
      final bridge = _SpyBridge(fake);
      final container = await pumpDesktopApp(tester, bridge);

      // 1. Trashed item blocks attachment upload in detail pane and blocks DesktopEditRequested.
      await tapKey(tester, const Key('nav_trash'));
      await tapKey(tester, const Key('vault_list_item_item-trashed-edit'));
      expect(
        tester
            .widget<ButtonStyleButton>(
              find.byKey(const Key('attachment_upload_button')),
            )
            .onPressed,
        isNull,
      );
      fake.emitEvent(
        VaultUiEvent.desktopEditRequested(
          jsonEncode({'id': 'item-trashed-edit', 'name': 'Should Block'}),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(ItemEditorPane), findsNothing);
      expect(find.textContaining('trashed'), findsOneWidget);

      // 2. Non-NotFound getItem error aborts without opening editor.
      bridge.getItemOverride = (_) async {
        throw const FreshWardenException(
          code: FreshWardenErrorCode.networkRequired,
          message: 'Agent unreachable during fetch',
        );
      };
      fake.emitEvent(
        VaultUiEvent.desktopEditRequested(
          jsonEncode({'id': 'item-unlisted-err', 'name': 'Should Not Open'}),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(ItemEditorPane), findsNothing);
      expect(find.textContaining('Agent unreachable'), findsOneWidget);

      // 3. Locking mid-getItem prevents opening the editor when getItem resolves.
      final pendingItem = Completer<VaultItem>();
      bridge.getItemOverride = (_) => pendingItem.future;
      fake.emitEvent(
        VaultUiEvent.desktopEditRequested(
          jsonEncode({'id': 'item-slow', 'name': 'Slow Draft'}),
        ),
      );
      await tester.pump();
      await container.read(sessionProvider.notifier).lock();
      await tester.pumpAndSettle();
      pendingItem.complete(
        const VaultItem(
          id: 'item-slow',
          name: 'Slow Item',
          data: LoginData(username: 'u'),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(ItemEditorPane), findsNothing);

      // Unlock again for overlay and secret-input assertions.
      bridge.getItemOverride = null;
      await container.read(sessionProvider.notifier).unlockWithPassword(
            accountId: 'acct-1',
            password: 'correct-horse-battery-staple',
          );
      await tester.pumpAndSettle();

      // 4. DesktopEditRequested overlays updated draft password/URI onto existing item
      // while preserving existing notes, folderId, favorite, custom fields, URIs, and passkeys.
      fake.emitEvent(
        VaultUiEvent.desktopEditRequested(
          jsonEncode({
            'id': 'item-github',
            'type': 'login',
            'password': 'rotated-browser-password',
            'uri': 'https://github.com/settings/tokens',
          }),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(ItemEditorPane), findsOneWidget);

      final pwField = tester.widget<TextField>(
        find.byKey(const Key('editor_login_password_field')),
      );
      expect(pwField.controller!.text, 'rotated-browser-password');
      expect(pwField.enableSuggestions, isFalse);
      expect(pwField.autocorrect, isFalse);

      final totpField = tester.widget<TextField>(
        find.byKey(const Key('editor_login_totp_field')),
      );
      expect(totpField.enableSuggestions, isFalse);
      expect(totpField.autocorrect, isFalse);

      expect(
        tester
            .widget<TextField>(find.byKey(const Key('editor_name_field')))
            .controller!
            .text,
        'GitHub',
      );
      expect(
        tester
            .widget<TextField>(find.byKey(const Key('editor_notes_field')))
            .controller!
            .text,
        'Primary engineering GitHub account',
      );
      expect(
        tester
            .widget<TextField>(find.byKey(const Key('editor_uri_field_0')))
            .controller!
            .text,
        'https://github.com/login',
      );
      expect(
        tester
            .widget<TextField>(find.byKey(const Key('editor_uri_field_1')))
            .controller!
            .text,
        'https://github.com/settings/tokens',
      );

      // 5. Reactive DowngradeConfirmationRequired from updateItem keeps unsaved edits intact.
      bridge.updateItemError = const FreshWardenException(
        code: FreshWardenErrorCode.downgradeConfirmationRequired,
        message: 'Downgrade required',
      );
      await enterEditorText(
        tester,
        const Key('editor_notes_field'),
        'Unsaved user edits preserved',
      );
      ScaffoldMessenger.of(
        tester.element(find.byType(DesktopShell)),
      ).hideCurrentSnackBar();
      await tester.pumpAndSettle();
      await tapKey(tester, const Key('editor_save_button'));
      expect(find.byType(MoveToOrgDialog), findsNothing);
      expect(find.byType(ItemEditorPane), findsOneWidget);
      expect(
        tester
            .widget<TextField>(find.byKey(const Key('editor_notes_field')))
            .controller!
            .text,
        'Unsaved user edits preserved',
      );
      expect(
        find.textContaining('Your edits were kept'),
        findsOneWidget,
      );

      await tapKey(tester, const Key('editor_save_button'));
      final updated = await bridge.getItem('item-github');
      expect((updated.data as LoginData).password, 'rotated-browser-password');
      expect((updated.data as LoginData).fido2Credentials, hasLength(1));
      expect(updated.folderId, 'folder-work');
      expect(updated.favorite, isTrue);
      expect(updated.fields, hasLength(1));
      expect(
        (updated.data as LoginData).uris.map((u) => u.uri),
        containsAll([
          'https://github.com/login',
          'https://github.com/settings/tokens',
        ]),
      );
    });

    testWidgets(
        'test_editor_pins_revision_date_and_metadata_while_honoring_live_safety',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      fake.seedItem(
        const VaultItem(
          id: 'item-concurrency',
          name: 'Concurrency Login',
          organizationId: 'org-v1',
          collectionIds: ['col-shared'],
          revisionDate: '2026-12-01T10:00:00Z',
          data: LoginData(username: 'alice', password: 'pw-1'),
        ),
      );
      final bridge = _SpyBridge(fake);
      final container = await pumpDesktopApp(tester, bridge);

      await tapKey(tester, const Key('vault_list_item_item-concurrency'));
      await tapKey(tester, const Key('detail_edit_button'));
      await tester.pumpAndSettle();

      // Simulate a background sync updating selectedItem with a newer revisionDate
      // and changed org/collection metadata while the editor stays open.
      final currentVault = container.read(vaultProvider);
      final newerItem = currentVault.selectedItem!.copyWith(
        revisionDate: '2026-12-24T12:34:56Z',
        organizationId: 'org-v2',
        collectionIds: const ['col-v2-ops'],
      );
      container.read(vaultProvider.notifier).state = currentVault.copyWith(
        selectedItem: newerItem,
      );
      await tester.pumpAndSettle();

      await enterEditorText(
        tester,
        const Key('editor_notes_field'),
        'Edited against original snapshot',
      );
      await tapKey(tester, const Key('editor_save_button'));

      expect(bridge.updateCalls, hasLength(1));
      final call = bridge.updateCalls.single;
      expect(call.id, 'item-concurrency');
      expect(call.item.revisionDate, '2026-12-01T10:00:00Z');
      expect(call.item.organizationId, 'org-v1');
      expect(call.item.collectionIds, ['col-shared']);

      // Reopen and confirm live safety locks (e.g., invalid signature) still block saving.
      await tapKey(tester, const Key('detail_edit_button'));
      await tester.pumpAndSettle();
      final vaultBeforeSafety = container.read(vaultProvider);
      container.read(vaultProvider.notifier).state = vaultBeforeSafety.copyWith(
        selectedItem: vaultBeforeSafety.selectedItem!.copyWith(
          signature: SignatureStatus.invalid,
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('editor_signature_invalid_banner')), findsOneWidget);
      expect(
        tester
            .widget<ButtonStyleButton>(
              find.byKey(const Key('editor_save_button')),
            )
            .onPressed,
        isNull,
      );
    });

    testWidgets(
      'supports bank account, drivers license, passport, single-card secure note, and unnamed custom field',
      (tester) async {
        final fake = FakeFreshWardenBridge.seeded(
          initialAuthState: SessionAuthState.unlocked,
        );
        final bridge = _SpyBridge(fake);
        final container = await pumpDesktopApp(tester, bridge);

        // 1. Secure Note renders its note body once inside the Secure Note card
        //    and displays localized unnamed/linked custom field labels.
        final note = await container.read(vaultProvider.notifier).createItem(
              const NewVaultItem(
                name: 'Token Note',
                notes: 'single-rendered-secret-note',
                fields: [
                  CustomField(
                    fieldType: CustomFieldType.text,
                    name: 'token',
                    value: 'abc',
                  ),
                  CustomField(
                    fieldType: CustomFieldType.text,
                    name: '',
                    value: 'xyz',
                  ),
                  CustomField(
                    fieldType: CustomFieldType.linked,
                    name: 'linkedRef',
                    linkedId: 100,
                  ),
                ],
                data: SecureNoteData(),
              ),
            );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('detail_item_title')), findsOneWidget);
        expect(find.text('single-rendered-secret-note'), findsOneWidget);
        expect(find.text('Unnamed Field'), findsOneWidget);
        expect(find.text('Linked (#100)'), findsOneWidget);
        expect(find.text('Notes'), findsNothing);
        expect(note.cipherType, CipherType.secureNote);

        // 2. Create & display Bank Account, Driver's License, and Passport.
        await tapKey(tester, const Key('new_item_button'));
        await selectCipherType(tester, CipherType.bankAccount);
        await enterEditorText(tester, const Key('editor_name_field'), 'Checking');
        await enterEditorText(
          tester,
          const Key('editor_bank_name_field'),
          'Acme Bank',
        );
        await enterEditorText(
          tester,
          const Key('editor_bank_account_number_field'),
          '123456',
        );
        await tapKey(tester, const Key('editor_save_button'));
        final bank = container.read(vaultProvider).selectedItem!;
        expect(bank.cipherType, CipherType.bankAccount);
        expect((bank.data as BankAccountData).bankName, 'Acme Bank');

        await tapKey(tester, const Key('new_item_button'));
        await selectCipherType(tester, CipherType.driversLicense);
        await enterEditorText(tester, const Key('editor_name_field'), 'My DL');
        await enterEditorText(
          tester,
          const Key('editor_dl_number_field'),
          'DL-42',
        );
        await tapKey(tester, const Key('editor_save_button'));
        final dl = container.read(vaultProvider).selectedItem!;
        expect(dl.cipherType, CipherType.driversLicense);
        expect((dl.data as DriversLicenseData).licenseNumber, 'DL-42');

        await tapKey(tester, const Key('new_item_button'));
        await selectCipherType(tester, CipherType.passport);
        await enterEditorText(
          tester,
          const Key('editor_name_field'),
          'My Passport',
        );
        await enterEditorText(
          tester,
          const Key('editor_passport_number_field'),
          'P-99',
        );
        await tapKey(tester, const Key('editor_save_button'));
        final passport = container.read(vaultProvider).selectedItem!;
        expect(passport.cipherType, CipherType.passport);
        expect((passport.data as PassportData).passportNumber, 'P-99');
      },
    );
  });
}
