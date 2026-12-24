import 'dart:async';

import 'bridge.dart';
import 'models.dart';

/// Placeholder `flutter_rust_bridge` v2 adapter wired to native symbols in Task 8.
class FrbFreshWardenBridge implements FreshWardenBridge {
  FrbFreshWardenBridge();

  final StreamController<VaultUiEvent> _eventsController =
      StreamController<VaultUiEvent>.broadcast();

  Never _notWired(String operation) {
    throw FreshWardenException(
      code: FreshWardenErrorCode.notWired,
      message:
          'Native FRB binding for "$operation" is not wired yet (scheduled for Task 8 codegen integration).',
    );
  }

  @override
  Stream<VaultUiEvent> get events => _eventsController.stream;

  @override
  Future<SessionStatus> getStatus() async => _notWired('getStatus');

  @override
  Future<SessionStatus> loginPassword({
    required String serverUrl,
    String? customCaPem,
    required String email,
    required String password,
    TwoFactorSubmission? twoFactor,
    String? newDeviceOtp,
  }) async =>
      _notWired('loginPassword');

  @override
  Future<SessionStatus> loginApiKey({
    required String serverUrl,
    String? customCaPem,
    required String clientId,
    required String clientSecret,
  }) async =>
      _notWired('loginApiKey');

  @override
  Future<void> logout() async => _notWired('logout');

  @override
  Future<SessionStatus> unlockWithPassword({
    required String accountId,
    required String password,
  }) async =>
      _notWired('unlockWithPassword');

  @override
  Future<SessionStatus> unlockWithBiometrics({
    required String accountId,
  }) async =>
      _notWired('unlockWithBiometrics');

  @override
  Future<void> lock() async => _notWired('lock');

  @override
  Future<SessionStatus> sync() async => _notWired('sync');

  @override
  Future<List<VaultItemSummary>> listItems() async => _notWired('listItems');

  @override
  Future<VaultItem> getItem(String id) async => _notWired('getItem');

  @override
  Future<VaultItem> createItem(NewVaultItem item) async => _notWired('createItem');

  @override
  Future<VaultItem> updateItem(String id, NewVaultItem item) async =>
      _notWired('updateItem');

  @override
  Future<VaultItem> moveItemToOrg({
    required String id,
    required String orgId,
    required List<String> collectionIds,
    bool confirmV1Downgrade = false,
  }) async =>
      _notWired('moveItemToOrg');

  @override
  Future<void> trashItem(String id) async => _notWired('trashItem');

  @override
  Future<VaultItem> restoreItem(String id) async => _notWired('restoreItem');

  @override
  Future<void> deleteItem(String id) async => _notWired('deleteItem');

  @override
  Future<List<FolderDto>> listFolders() async => _notWired('listFolders');

  @override
  Future<FolderDto> createFolder(String name) async => _notWired('createFolder');

  @override
  Future<FolderDto> updateFolder(String id, String name) async =>
      _notWired('updateFolder');

  @override
  Future<void> deleteFolder(String id) async => _notWired('deleteFolder');

  @override
  Future<List<CollectionDto>> listCollections() async =>
      _notWired('listCollections');

  @override
  Future<List<OrganizationDto>> listOrganizations() async =>
      _notWired('listOrganizations');

  @override
  Future<AttachmentMeta> uploadAttachment({
    required String cipherId,
    required String fileName,
    required List<int> bytes,
  }) async =>
      _notWired('uploadAttachment');

  @override
  Future<List<int>> downloadAttachment({
    required String cipherId,
    required String attachmentId,
  }) async =>
      _notWired('downloadAttachment');

  @override
  Future<TotpCodeDto> computeTotp(String secretOrUri) async =>
      _notWired('computeTotp');

  @override
  Future<String> generatePassword(PasswordGenOptions options) async =>
      _notWired('generatePassword');

  @override
  Future<String> generatePassphrase(PassphraseGenOptions options) async =>
      _notWired('generatePassphrase');

  @override
  Future<String> generateUsername(UsernameGenOptions options) async =>
      _notWired('generateUsername');

  @override
  Future<OtpAuthSpecDto> scanQrFromScreen() async =>
      _notWired('scanQrFromScreen');

  @override
  Future<void> copySensitive(
    String text, {
    Duration autoClearAfter = const Duration(seconds: 30),
  }) async =>
      _notWired('copySensitive');

  @override
  Future<void> autoType({
    required String username,
    required String password,
    bool submit = false,
  }) async =>
      _notWired('autoType');

  @override
  Future<BiometricCapabilityDto> getBiometricCapability() async =>
      _notWired('getBiometricCapability');

  @override
  Future<BiometricCapabilityDto> setBiometricEnabled(bool enabled) async =>
      _notWired('setBiometricEnabled');

  @override
  void dispose() {
    _eventsController.close();
  }
}
