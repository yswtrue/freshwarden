import 'dart:async';
import 'dart:math';

import 'bridge.dart';
import 'models.dart';

/// Deterministic in-memory [FreshWardenBridge] implementation for development and widget tests.
class FakeFreshWardenBridge implements FreshWardenBridge {
  FakeFreshWardenBridge({
    SessionAuthState initialAuthState = SessionAuthState.loggedOut,
    String? accountId,
    String? email,
    String? serverUrl,
    bool online = true,
    BiometricCapabilityDto? biometricCapability,
  })  : _authState = initialAuthState,
        _accountId = accountId,
        _email = email,
        _serverUrl = serverUrl,
        _online = online,
        _biometricCapability = biometricCapability ??
            const BiometricCapabilityDto(
              available: true,
              enabledByUser: false,
              assurance: BiometricAssurance.softwareGated,
              notice:
                  'Linux biometric unlock uses local fprintd/Polkit gating and is not hardware-bound.',
            );

  /// Creates a bridge pre-populated with representative items across all 8 cipher types,
  /// folders, organizations (V1 + V2), collections (including read-only), and safety edge cases.
  factory FakeFreshWardenBridge.seeded({
    SessionAuthState initialAuthState = SessionAuthState.loggedOut,
    bool online = true,
    BiometricCapabilityDto? biometricCapability,
  }) {
    final bridge = FakeFreshWardenBridge(
      initialAuthState: initialAuthState,
      accountId: initialAuthState == SessionAuthState.loggedOut ? null : 'acct-1',
      email: initialAuthState == SessionAuthState.loggedOut
          ? null
          : 'alice@example.com',
      serverUrl: initialAuthState == SessionAuthState.loggedOut
          ? null
          : 'https://vault.example.com',
      online: online,
      biometricCapability: biometricCapability,
    );
    bridge._seedData();
    return bridge;
  }

  final StreamController<VaultUiEvent> _eventsController =
      StreamController<VaultUiEvent>.broadcast();

  SessionAuthState _authState;
  String? _accountId;
  String? _email;
  String? _serverUrl;
  bool _online;
  DateTime? _lastSyncUtc;
  BiometricCapabilityDto _biometricCapability;

  String _expectedPassword = 'correct-horse-battery-staple';
  List<TwoFactorProvider> _requiredTwoFactorProviders = const [];
  String _expectedTwoFactorCode = '123456';
  bool _requireNewDeviceOtp = false;
  String _expectedNewDeviceOtp = '654321';

  int _nextId = 100;
  final Map<String, VaultItem> _items = {};
  final Map<String, int> _lastUsedUtcById = {};
  final Map<String, FolderDto> _folders = {};
  final Map<String, OrganizationDto> _organizations = {};
  final Map<String, CollectionDto> _collections = {};
  final Map<String, List<int>> _attachmentBytes = {};

  OtpAuthSpecDto _nextQrScanSpec = const OtpAuthSpecDto(
    rawUri: 'otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
    issuer: 'GitHub',
    accountName: 'alice@example.com',
    algorithm: OtpAlgorithm.sha1,
    digits: 6,
    period: 30,
  );
  AutoTypeError? _autoTypeError;
  bool _nextBiometricAuthResult = false;
  SshAgentStatusDto _sshAgentStatus = const SshAgentStatusDto(running: false);

  final List<String> copiedSensitiveHistory = [];
  Duration? lastClipboardAutoClearAfter;
  ({String username, String password, bool submit})? lastAutoTyped;
  final List<
      ({
        String requestId,
        bool approved,
        int graceSeconds,
        bool untilLock,
      })> sshApprovalResponses = [];
  int? lastAutoLockTimeoutSeconds;
  final List<int> autoLockTimeoutUpdates = [];
  final List<({String requestId, bool approved, bool uvVerified})>
      passkeyUvResponses = [];
  final List<String?> passkeyUvMasterPasswords = [];
  String? passkeyUvExpectedMasterPassword;
  int biometricAuthCalls = 0;

  void _seedData() {
    _folders['folder-work'] = const FolderDto(
      id: 'folder-work',
      name: 'Work',
      revisionDate: '2026-12-20T10:00:00Z',
    );
    _folders['folder-personal'] = const FolderDto(
      id: 'folder-personal',
      name: 'Personal',
      revisionDate: '2026-12-20T10:00:00Z',
    );

    _organizations['org-v1'] = const OrganizationDto(
      id: 'org-v1',
      name: 'Acme Legacy Org',
      profile: EncryptionProfile.v1,
    );
    _organizations['org-v2'] = const OrganizationDto(
      id: 'org-v2',
      name: 'Fresh Labs V2',
      profile: EncryptionProfile.v2,
    );

    _collections['col-shared'] = const CollectionDto(
      id: 'col-shared',
      organizationId: 'org-v1',
      name: 'Engineering Shared',
      readOnly: false,
    );
    _collections['col-readonly'] = const CollectionDto(
      id: 'col-readonly',
      organizationId: 'org-v1',
      name: 'Compliance Read-Only',
      readOnly: true,
    );
    _collections['col-v2-ops'] = const CollectionDto(
      id: 'col-v2-ops',
      organizationId: 'org-v2',
      name: 'Ops V2',
      readOnly: false,
    );

    _items['item-github'] = const VaultItem(
      id: 'item-github',
      name: 'GitHub',
      notes: 'Primary engineering GitHub account',
      folderId: 'folder-work',
      favorite: true,
      revisionDate: '2026-12-23T12:00:00Z',
      fields: [
        CustomField(
          fieldType: CustomFieldType.hidden,
          name: 'Recovery Token',
          value: 'gh-rec-9912',
        ),
      ],
      attachments: [
        AttachmentMeta(
          id: 'att-1',
          fileName: 'recovery-codes.txt',
          size: 24,
          profile: EncryptionProfile.v2,
        ),
      ],
      data: LoginData(
        username: 'alice@example.com',
        password: 'gh-super-secret-password',
        totp: 'JBSWY3DPEHPK3PXP',
        uris: [
          LoginUri(
            uri: 'https://github.com/login',
            matchType: UriMatchType.baseDomain,
          ),
        ],
        fido2Credentials: [
          Fido2Credential(
            credentialId: 'cred-gh-1',
            keyType: 'public-key',
            keyAlgorithm: 'ECDSA',
            keyCurve: 'P-256',
            keyValue: 'mock-key-value',
            rpId: 'github.com',
            rpName: 'GitHub',
            userHandle: 'alice-handle',
            userName: 'alice@example.com',
            creationDate: '2026-12-01T00:00:00Z',
          ),
        ],
      ),
      profile: EncryptionProfile.v2,
      signature: SignatureStatus.verified,
    );
    _attachmentBytes['item-github:att-1'] = 'code-1\ncode-2\ncode-3\n'.codeUnits;

    _items['item-note'] = const VaultItem(
      id: 'item-note',
      name: 'Home Wi-Fi & Router',
      notes: 'SSID: FreshMesh-5G / Pass: birch-river-42',
      folderId: 'folder-personal',
      data: SecureNoteData(),
      profile: EncryptionProfile.v2,
      signature: SignatureStatus.verified,
    );

    _items['item-card'] = const VaultItem(
      id: 'item-card',
      name: 'Corporate Visa',
      folderId: 'folder-work',
      data: CardData(
        cardholderName: 'Alice Example',
        brand: 'Visa',
        number: '4111111111114242',
        expMonth: '09',
        expYear: '2029',
        code: '842',
      ),
      profile: EncryptionProfile.v1,
      signature: SignatureStatus.missing,
    );

    _items['item-identity'] = const VaultItem(
      id: 'item-identity',
      name: 'Alice Work Identity',
      folderId: 'folder-personal',
      data: IdentityData(
        firstName: 'Alice',
        lastName: 'Example',
        email: 'alice@example.com',
        company: 'Fresh Labs',
        city: 'Zurich',
        country: 'CH',
      ),
      profile: EncryptionProfile.v2,
      signature: SignatureStatus.verified,
    );

    _items['item-ssh'] = const VaultItem(
      id: 'item-ssh',
      name: 'Prod Bastion Ed25519',
      folderId: 'folder-work',
      data: SshKeyData(
        privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nMOCK\n-----END OPENSSH PRIVATE KEY-----',
        publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey alice@workstation',
        keyFingerprint: 'SHA256:mockFingerprintValue123456',
      ),
      profile: EncryptionProfile.v2,
      signature: SignatureStatus.verified,
    );

    _items['item-tampered'] = const VaultItem(
      id: 'item-tampered',
      name: 'Tampered Legacy Login',
      organizationId: 'org-v2',
      collectionIds: ['col-v2-ops'],
      data: LoginData(
        username: 'ops-admin',
        password: 'untrusted-password',
      ),
      profile: EncryptionProfile.v2,
      signature: SignatureStatus.invalid,
    );

    _items['item-readonly'] = const VaultItem(
      id: 'item-readonly',
      name: 'Compliance Portal',
      organizationId: 'org-v1',
      collectionIds: ['col-readonly'],
      data: LoginData(
        username: 'auditor@acme.test',
        password: 'readonly-secret',
      ),
      profile: EncryptionProfile.v1,
      signature: SignatureStatus.missing,
      readOnly: true,
    );
  }

  /// Injects an event onto [events] and updates internal lock state when appropriate.
  void emitEvent(VaultUiEvent event) {
    switch (event) {
      case VaultLockedEvent():
        if (_authState == SessionAuthState.unlocked) {
          _authState = SessionAuthState.locked;
        }
      case VaultUnlockedEvent():
        if (_accountId != null) {
          _authState = SessionAuthState.unlocked;
        }
      case VaultDisconnectedEvent():
        _online = false;
      case VaultSyncCompletedEvent():
      case VaultItemUsedEvent():
      case DesktopEditRequestedEvent():
      case SshApprovalRequestedEvent():
      case PasskeyUvRequestedEvent():
      case PasskeyUvCancelledEvent():
      case DesktopUnlockRequestedEvent():
        break;
    }
    if (!_eventsController.isClosed) {
      _eventsController.add(event);
    }
  }

  /// Toggles offline mode for testing read-only degraded operation.
  void setOffline(bool offline) {
    _online = !offline;
  }

  /// Configures the expected password for unlock/login checks.
  void setExpectedPassword(String password) {
    _expectedPassword = password;
  }

  /// Configures 2FA challenge behavior for subsequent `loginPassword` calls.
  void setTwoFactorChallenge({
    required List<TwoFactorProvider> providers,
    String expectedCode = '123456',
  }) {
    _requiredTwoFactorProviders = List.unmodifiable(providers);
    _expectedTwoFactorCode = expectedCode;
  }

  /// Configures new-device email OTP challenge behavior for `loginPassword`.
  void setNewDeviceOtpChallenge({
    required bool required,
    String expectedOtp = '654321',
  }) {
    _requireNewDeviceOtp = required;
    _expectedNewDeviceOtp = expectedOtp;
  }

  /// Overrides the biometric capability returned by the bridge.
  void setBiometricCapability(BiometricCapabilityDto capability) {
    _biometricCapability = capability;
  }

  /// Overrides the next `scanQrFromScreen` result.
  void setNextQrScanResult(OtpAuthSpecDto spec) {
    _nextQrScanSpec = spec;
  }

  /// Configures an [AutoTypeError] to throw on subsequent `autoType` calls.
  void setAutoTypeError(AutoTypeError? error) {
    _autoTypeError = error;
  }

  /// Configures the next `authenticateBiometrics` verification outcome.
  void setBiometricAuthResult(bool result) {
    _nextBiometricAuthResult = result;
  }

  /// Overrides the SSH Agent status returned by `sshAgentStatus`.
  void setSshAgentStatus(SshAgentStatusDto status) {
    _sshAgentStatus = status;
  }

  /// Seeds or replaces an item directly in the in-memory store for tests.
  void seedItem(VaultItem item) {
    _items[item.id] = item;
  }

  /// Seeds or replaces an organization directly in the in-memory store for tests.
  void seedOrganization(OrganizationDto org) {
    _organizations[org.id] = org;
  }

  /// Seeds or replaces a collection directly in the in-memory store for tests.
  void seedCollection(CollectionDto collection) {
    _collections[collection.id] = collection;
  }

  void _requireUnlocked() {
    if (_authState != SessionAuthState.unlocked) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.locked,
        message: 'Vault is locked',
      );
    }
  }

  void _requireOnline() {
    if (!_online) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.networkRequired,
        message: 'Network connection required',
      );
    }
  }

  void _requireMutableItem(VaultItem existing) {
    if (existing.signature == SignatureStatus.invalid) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.signatureInvalid,
        message: 'Item signature is invalid; modification blocked',
      );
    }
    if (existing.readOnly) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.readOnlyCollection,
        message: 'Collection is read-only',
      );
    }
  }

  SessionStatus _buildStatus() {
    return SessionStatus(
      authState: _authState,
      accountId: _accountId,
      email: _email,
      serverUrl: _serverUrl,
      online: _online,
      biometricEnabled: _biometricCapability.enabledByUser,
      lastSyncUtc: _lastSyncUtc,
      encryptionProfile: EncryptionProfile.v2,
    );
  }

  @override
  Stream<VaultUiEvent> get events => _eventsController.stream;

  @override
  Future<SessionStatus> getStatus() async => _buildStatus();

  @override
  Future<SessionStatus> loginPassword({
    required String serverUrl,
    String? customCaPem,
    required String email,
    required String password,
    TwoFactorSubmission? twoFactor,
    String? newDeviceOtp,
  }) async {
    _requireOnline();

    if (password.isEmpty) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'Master password cannot be empty',
      );
    }

    if (_requiredTwoFactorProviders.isNotEmpty) {
      if (twoFactor == null) {
        throw FreshWardenException(
          code: FreshWardenErrorCode.twoFactorRequired,
          message: 'Two-factor authentication required',
          twoFactorProviders: _requiredTwoFactorProviders,
        );
      }
      if (twoFactor.token != _expectedTwoFactorCode) {
        throw const FreshWardenException(
          code: FreshWardenErrorCode.unauthorized,
          message: 'Invalid two-factor verification code',
        );
      }
    }

    if (_requireNewDeviceOtp) {
      if (newDeviceOtp == null || newDeviceOtp.isEmpty) {
        throw const FreshWardenException(
          code: FreshWardenErrorCode.newDeviceVerificationRequired,
          message: 'New device verification code required',
        );
      }
      if (newDeviceOtp != _expectedNewDeviceOtp) {
        throw const FreshWardenException(
          code: FreshWardenErrorCode.unauthorized,
          message: 'Invalid new device verification code',
        );
      }
    }

    _expectedPassword = password;
    _accountId ??= 'acct-1';
    _email = email;
    _serverUrl = serverUrl;
    _authState = SessionAuthState.unlocked;
    _lastSyncUtc = DateTime.now().toUtc();
    if (_items.isEmpty) {
      _seedData();
    }
    emitEvent(const VaultUiEvent.unlocked());
    return _buildStatus();
  }

  @override
  Future<SessionStatus> loginApiKey({
    required String serverUrl,
    String? customCaPem,
    required String clientId,
    required String clientSecret,
  }) async {
    _requireOnline();
    if (clientId.trim().isEmpty || clientSecret.isEmpty) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'API client ID and secret are required',
      );
    }

    _accountId ??= 'acct-api-1';
    _email = clientId;
    _serverUrl = serverUrl;
    _authState = SessionAuthState.unlocked;
    _lastSyncUtc = DateTime.now().toUtc();
    if (_items.isEmpty) {
      _seedData();
    }
    emitEvent(const VaultUiEvent.unlocked());
    return _buildStatus();
  }

  @override
  Future<void> logout() async {
    _authState = SessionAuthState.loggedOut;
    _accountId = null;
    _email = null;
    _serverUrl = null;
    _lastSyncUtc = null;
    emitEvent(const VaultUiEvent.locked());
  }

  @override
  Future<SessionStatus> unlockWithPassword({
    required String accountId,
    required String password,
  }) async {
    if (_accountId == null || _accountId != accountId) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Account not found',
      );
    }
    if (password != _expectedPassword) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.unauthorized,
        message: 'Invalid master password',
      );
    }
    _authState = SessionAuthState.unlocked;
    emitEvent(const VaultUiEvent.unlocked());
    return _buildStatus();
  }

  @override
  Future<SessionStatus> unlockWithBiometrics({
    required String accountId,
  }) async {
    if (!_biometricCapability.available || !_biometricCapability.enabledByUser) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.platformUnavailable,
        message: 'Biometric unlock is not enabled',
      );
    }
    if (_accountId == null || _accountId != accountId) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Account not found',
      );
    }
    _authState = SessionAuthState.unlocked;
    emitEvent(const VaultUiEvent.unlocked());
    return _buildStatus();
  }

  @override
  Future<void> lock() async {
    if (_authState == SessionAuthState.unlocked) {
      _authState = SessionAuthState.locked;
      emitEvent(const VaultUiEvent.locked());
    }
  }

  @override
  Future<void> shutdownAgent() async {
    await lock();
  }

  @override
  Future<SessionStatus> sync() async {
    _requireUnlocked();
    _requireOnline();
    _lastSyncUtc = DateTime.now().toUtc();
    emitEvent(const VaultUiEvent.syncCompleted());
    return _buildStatus();
  }

  @override
  Future<List<VaultItemSummary>> listItems() async {
    _requireUnlocked();
    return _items.values
        .map(
          (item) => item.toSummary().copyWith(
                lastUsedUtc: _lastUsedUtcById[item.id],
              ),
        )
        .toList(growable: false);
  }

  @override
  Future<int> recordItemUse(String id, {int? usedAtMs}) async {
    _requireUnlocked();
    if (!_items.containsKey(id)) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Item "$id" not found',
      );
    }
    final candidate =
        (usedAtMs != null && usedAtMs > 0) ? usedAtMs : DateTime.now().millisecondsSinceEpoch;
    final existing = _lastUsedUtcById[id];
    final next = (existing != null && existing > candidate) ? existing : candidate;
    _lastUsedUtcById[id] = next;
    emitEvent(VaultUiEvent.itemUsed(id: id, lastUsedUtc: next));
    return next;
  }

  @override
  Future<VaultItem> getItem(String id) async {
    _requireUnlocked();
    final item = _items[id];
    if (item == null) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Item "$id" not found',
      );
    }
    return item;
  }

  @override
  Future<VaultItem> createItem(NewVaultItem item) async {
    _requireUnlocked();
    _requireOnline();

    if (item.collectionIds.any((cid) => _collections[cid]?.readOnly ?? false)) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.readOnlyCollection,
        message: 'Target collection is read-only',
      );
    }

    final id = 'item-${_nextId++}';
    final orgProfile = item.organizationId != null
        ? (_organizations[item.organizationId]?.profile ?? EncryptionProfile.v1)
        : EncryptionProfile.v2;

    final created = VaultItem(
      id: id,
      name: item.name,
      notes: item.notes,
      folderId: item.folderId,
      organizationId: item.organizationId,
      collectionIds: List.unmodifiable(item.collectionIds),
      favorite: item.favorite,
      reprompt: item.reprompt,
      revisionDate: DateTime.now().toUtc().toIso8601String(),
      fields: List.unmodifiable(item.fields),
      data: item.data,
      profile: orgProfile,
      signature: orgProfile == EncryptionProfile.v2
          ? SignatureStatus.verified
          : SignatureStatus.missing,
    );
    _items[id] = created;
    return created;
  }

  @override
  Future<VaultItem> updateItem(String id, NewVaultItem item) async {
    _requireUnlocked();
    _requireOnline();

    final existing = _items[id];
    if (existing == null) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Item "$id" not found',
      );
    }
    _requireMutableItem(existing);

    final updated = VaultItem(
      id: existing.id,
      name: item.name,
      notes: item.notes,
      folderId: item.folderId,
      organizationId: item.organizationId,
      collectionIds: List.unmodifiable(item.collectionIds),
      favorite: item.favorite,
      reprompt: item.reprompt,
      revisionDate: DateTime.now().toUtc().toIso8601String(),
      deletedDate: existing.deletedDate,
      fields: List.unmodifiable(item.fields),
      attachments: existing.attachments,
      data: item.data,
      profile: existing.profile,
      signature: existing.signature,
      readOnly: existing.readOnly,
    );
    _items[id] = updated;
    return updated;
  }

  @override
  Future<VaultItem> moveItemToOrg({
    required String id,
    required String orgId,
    required List<String> collectionIds,
    bool confirmV1Downgrade = false,
  }) async {
    _requireUnlocked();
    _requireOnline();

    final existing = _items[id];
    if (existing == null) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Item "$id" not found',
      );
    }
    _requireMutableItem(existing);

    final org = _organizations[orgId];
    if (org == null) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Organization "$orgId" not found',
      );
    }
    if (collectionIds.any((cid) => _collections[cid]?.readOnly ?? false)) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.readOnlyCollection,
        message: 'Target collection is read-only',
      );
    }
    if (existing.profile == EncryptionProfile.v2 &&
        org.profile == EncryptionProfile.v1 &&
        !confirmV1Downgrade) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.downgradeConfirmationRequired,
        message:
            'Explicit confirmation required to downgrade encryption from v2 to v1',
        downgradeFrom: EncryptionProfile.v2,
        downgradeTo: EncryptionProfile.v1,
      );
    }

    final moved = existing.copyWith(
      organizationId: orgId,
      collectionIds: List.unmodifiable(collectionIds),
      profile: org.profile,
      signature: org.profile == EncryptionProfile.v2
          ? SignatureStatus.verified
          : SignatureStatus.missing,
      revisionDate: DateTime.now().toUtc().toIso8601String(),
    );
    _items[id] = moved;
    return moved;
  }

  @override
  Future<void> trashItem(String id) async {
    _requireUnlocked();
    _requireOnline();
    final existing = _items[id];
    if (existing == null) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Item "$id" not found',
      );
    }
    _requireMutableItem(existing);
    _items[id] = existing.copyWith(
      deletedDate: DateTime.now().toUtc().toIso8601String(),
    );
  }

  @override
  Future<VaultItem> restoreItem(String id) async {
    _requireUnlocked();
    _requireOnline();
    final existing = _items[id];
    if (existing == null) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Item "$id" not found',
      );
    }
    _requireMutableItem(existing);
    final restored = VaultItem(
      id: existing.id,
      name: existing.name,
      notes: existing.notes,
      folderId: existing.folderId,
      organizationId: existing.organizationId,
      collectionIds: existing.collectionIds,
      favorite: existing.favorite,
      reprompt: existing.reprompt,
      revisionDate: DateTime.now().toUtc().toIso8601String(),
      deletedDate: null,
      fields: existing.fields,
      attachments: existing.attachments,
      data: existing.data,
      profile: existing.profile,
      signature: existing.signature,
      readOnly: existing.readOnly,
    );
    _items[id] = restored;
    return restored;
  }

  @override
  Future<void> deleteItem(String id) async {
    _requireUnlocked();
    _requireOnline();
    final existing = _items[id];
    if (existing == null) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Item "$id" not found',
      );
    }
    _requireMutableItem(existing);
    _items.remove(id);
    _lastUsedUtcById.remove(id);
  }

  @override
  Future<List<FolderDto>> listFolders() async {
    _requireUnlocked();
    return _folders.values.toList(growable: false);
  }

  @override
  Future<FolderDto> createFolder(String name) async {
    _requireUnlocked();
    _requireOnline();
    final trimmed = name.trim();
    if (trimmed.isEmpty) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'Folder name cannot be empty',
      );
    }
    final folder = FolderDto(
      id: 'folder-${_nextId++}',
      name: trimmed,
      revisionDate: DateTime.now().toUtc().toIso8601String(),
    );
    _folders[folder.id] = folder;
    return folder;
  }

  @override
  Future<FolderDto> updateFolder(String id, String name) async {
    _requireUnlocked();
    _requireOnline();
    final existing = _folders[id];
    if (existing == null) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Folder "$id" not found',
      );
    }
    final updated = existing.copyWith(
      name: name.trim(),
      revisionDate: DateTime.now().toUtc().toIso8601String(),
    );
    _folders[id] = updated;
    return updated;
  }

  @override
  Future<void> deleteFolder(String id) async {
    _requireUnlocked();
    _requireOnline();
    _folders.remove(id);
    for (final entry in _items.entries.toList()) {
      if (entry.value.folderId == id) {
        _items[entry.key] = VaultItem(
          id: entry.value.id,
          name: entry.value.name,
          notes: entry.value.notes,
          folderId: null,
          organizationId: entry.value.organizationId,
          collectionIds: entry.value.collectionIds,
          favorite: entry.value.favorite,
          reprompt: entry.value.reprompt,
          revisionDate: entry.value.revisionDate,
          deletedDate: entry.value.deletedDate,
          fields: entry.value.fields,
          attachments: entry.value.attachments,
          data: entry.value.data,
          profile: entry.value.profile,
          signature: entry.value.signature,
          readOnly: entry.value.readOnly,
        );
      }
    }
  }

  @override
  Future<List<CollectionDto>> listCollections() async {
    _requireUnlocked();
    return _collections.values.toList(growable: false);
  }

  @override
  Future<List<OrganizationDto>> listOrganizations() async {
    _requireUnlocked();
    return _organizations.values.toList(growable: false);
  }

  @override
  Future<AttachmentMeta> uploadAttachment({
    required String cipherId,
    required String fileName,
    required List<int> bytes,
  }) async {
    _requireUnlocked();
    _requireOnline();
    final existing = _items[cipherId];
    if (existing == null) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Item "$cipherId" not found',
      );
    }
    _requireMutableItem(existing);
    final att = AttachmentMeta(
      id: 'att-${_nextId++}',
      fileName: fileName,
      size: bytes.length,
      profile: existing.profile,
    );
    _attachmentBytes['$cipherId:${att.id}'] = List<int>.from(bytes);
    _items[cipherId] = existing.copyWith(
      attachments: [...existing.attachments, att],
    );
    return att;
  }

  @override
  Future<List<int>> downloadAttachment({
    required String cipherId,
    required String attachmentId,
  }) async {
    _requireUnlocked();
    final bytes = _attachmentBytes['$cipherId:$attachmentId'];
    if (bytes == null) {
      throw FreshWardenException(
        code: FreshWardenErrorCode.notFound,
        message: 'Attachment "$attachmentId" not found',
      );
    }
    return List<int>.from(bytes);
  }

  @override
  Future<TotpCodeDto> computeTotp(String secretOrUri) async {
    _requireUnlocked();
    final trimmed = secretOrUri.trim();
    if (trimmed.isEmpty) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'TOTP secret cannot be empty',
      );
    }
    final nowSec = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    const period = 30;
    final step = nowSec ~/ period;
    final remaining = period - (nowSec % period);
    final seed = trimmed.codeUnits.fold<int>(step, (acc, b) => (acc * 31 + b) & 0x7fffffff);
    final code = (seed % 1000000).toString().padLeft(6, '0');
    return TotpCodeDto(
      code: code,
      period: period,
      remainingSecs: remaining,
    );
  }

  @override
  Future<String> generatePassword(PasswordGenOptions options) async {
    const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const lower = 'abcdefghijklmnopqrstuvwxyz';
    const digits = '0123456789';
    const special = '!@#\$%^&*-_';
    final pool = StringBuffer();
    if (options.uppercase) pool.write(upper);
    if (options.lowercase) pool.write(lower);
    if (options.numbers) pool.write(digits);
    if (options.special) pool.write(special);
    final chars = pool.isEmpty ? lower : pool.toString();
    final rng = Random.secure();
    final length = options.length.clamp(4, 128);
    return List.generate(
      length,
      (_) => chars[rng.nextInt(chars.length)],
    ).join();
  }

  @override
  Future<String> generatePassphrase(PassphraseGenOptions options) async {
    const words = [
      'anchor',
      'birch',
      'cobalt',
      'delta',
      'ember',
      'fjord',
      'granite',
      'harbor',
      'iris',
      'juniper',
      'kestrel',
      'lumen',
    ];
    final rng = Random.secure();
    final count = options.numWords.clamp(3, 12);
    final selected = List.generate(count, (index) {
      var word = words[rng.nextInt(words.length)];
      if (options.capitalize && word.isNotEmpty) {
        word = word[0].toUpperCase() + word.substring(1);
      }
      if (options.includeNumber && index == count - 1) {
        word = '$word${rng.nextInt(90) + 10}';
      }
      return word;
    });
    return selected.join(options.separator);
  }

  @override
  Future<String> generateUsername(UsernameGenOptions options) async {
    final suffix = (_nextId++).toString();
    return switch (options) {
      PlusAddressedEmailOptions(:final baseEmail) => () {
          final parts = baseEmail.split('@');
          if (parts.length == 2) {
            return '${parts[0]}+fw$suffix@${parts[1]}';
          }
          return '$baseEmail+fw$suffix';
        }(),
      CatchAllEmailOptions(:final domain) => 'fw$suffix@$domain',
      RandomWordOptions(:final includeNumber) =>
        includeNumber ? 'brightotter$suffix' : 'brightotter',
    };
  }

  @override
  Future<OtpAuthSpecDto> scanQrFromScreen() async {
    _requireUnlocked();
    return _nextQrScanSpec;
  }

  @override
  Future<void> copySensitive(
    String text, {
    Duration autoClearAfter = const Duration(seconds: 30),
  }) async {
    copiedSensitiveHistory.add(text);
    lastClipboardAutoClearAfter = autoClearAfter;
  }

  @override
  Future<void> autoType({
    required String username,
    required String password,
    bool submit = false,
  }) async {
    if (_autoTypeError != null) {
      throw _autoTypeError!;
    }
    lastAutoTyped = (username: username, password: password, submit: submit);
  }

  @override
  Future<BiometricCapabilityDto> getBiometricCapability() async =>
      _biometricCapability;

  @override
  Future<BiometricCapabilityDto> setBiometricEnabled(bool enabled) async {
    _biometricCapability = _biometricCapability.copyWith(enabledByUser: enabled);
    return _biometricCapability;
  }

  @override
  Future<bool> authenticateBiometrics({required String reason}) async {
    biometricAuthCalls++;
    return _nextBiometricAuthResult;
  }

  @override
  Future<SshAgentStatusDto> sshAgentStatus() async => _sshAgentStatus;

  @override
  Future<void> respondSshApproval({
    required String requestId,
    required bool approved,
    int graceSeconds = 0,
    bool untilLock = false,
  }) async {
    if (requestId.trim().isEmpty) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'requestId must not be empty',
      );
    }
    sshApprovalResponses.add((
      requestId: requestId,
      approved: approved,
      graceSeconds:
          approved && !untilLock ? (graceSeconds < 0 ? 0 : graceSeconds) : 0,
      untilLock: approved && untilLock,
    ));
  }

  @override
  Future<void> setAutoLockTimeout(int idleTimeoutSecs) async {
    final normalized = idleTimeoutSecs < 0 ? 0 : idleTimeoutSecs;
    lastAutoLockTimeoutSeconds = normalized;
    autoLockTimeoutUpdates.add(normalized);
  }

  @override
  Future<void> respondPasskeyUv({
    required String requestId,
    required bool approved,
    required bool uvVerified,
    String? masterPassword,
  }) async {
    if (requestId.trim().isEmpty) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'requestId must not be empty',
      );
    }
    if (approved &&
        masterPassword != null &&
        passkeyUvExpectedMasterPassword != null &&
        masterPassword != passkeyUvExpectedMasterPassword) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.unauthorized,
        message: 'master password is incorrect',
      );
    }
    passkeyUvResponses.add((
      requestId: requestId,
      approved: approved,
      uvVerified: approved && (uvVerified || masterPassword != null),
    ));
    passkeyUvMasterPasswords.add(approved ? masterPassword : null);
  }

  /// Optional test hook allowing widget tests to simulate account-action failures.
  FreshWardenException? nextAccountActionError;
  int exportCalls = 0;
  int changePasswordCalls = 0;
  int deleteAccountCalls = 0;

  @override
  Future<ExportVaultResult> exportVault({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
  }) async {
    exportCalls += 1;
    if (nextAccountActionError != null) {
      final err = nextAccountActionError!;
      nextAccountActionError = null;
      throw err;
    }
    if (_authState != SessionAuthState.unlocked) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.locked,
        message: 'Vault is locked',
      );
    }
    if (masterPassword.isEmpty) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'Master password is required',
      );
    }
    if (format == ExportFormat.encryptedJson &&
        (exportPassword == null || exportPassword.isEmpty)) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'Export password is required for encrypted JSON',
      );
    }
    final data = switch (format) {
      ExportFormat.json => '{"encrypted":false,"folders":[],"items":[]}',
      ExportFormat.csv =>
        'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n',
      ExportFormat.encryptedJson =>
        '{"encrypted":true,"passwordProtected":true,"kdfType":0,"kdfIterations":600000,"salt":"00","encKeyValidation_DO_NOT_EDIT":"2.test","data":"2.test"}',
    };
    return ExportVaultResult(format: format.wireValue, data: data);
  }

  String? lastExportDestinationPath;
  String? lastExportData;

  @override
  Future<String> exportVaultToFile({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
    required String destinationPath,
  }) async {
    final trimmed = destinationPath.trim();
    if (trimmed.isEmpty) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'Destination path must not be empty',
      );
    }
    final exported = await exportVault(
      masterPassword: masterPassword,
      format: format,
      exportPassword: exportPassword,
    );
    lastExportDestinationPath = trimmed;
    lastExportData = exported.data;
    return exported.format;
  }

  @override
  Future<void> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
    String? newHint,
  }) async {
    changePasswordCalls += 1;
    if (nextAccountActionError != null) {
      final err = nextAccountActionError!;
      nextAccountActionError = null;
      throw err;
    }
    if (!_online) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.networkRequired,
        message: 'Network connection required',
      );
    }
    if (currentPassword.isEmpty || newPassword.isEmpty) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'Passwords must not be empty',
      );
    }
    _authState = SessionAuthState.locked;
    _eventsController.add(const VaultLockedEvent());
  }

  @override
  Future<void> deleteAccount({
    required String masterPassword,
  }) async {
    deleteAccountCalls += 1;
    if (nextAccountActionError != null) {
      final err = nextAccountActionError!;
      nextAccountActionError = null;
      throw err;
    }
    if (!_online) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.networkRequired,
        message: 'Network connection required',
      );
    }
    if (masterPassword.isEmpty) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'Master password is required',
      );
    }
    _authState = SessionAuthState.loggedOut;
    _accountId = null;
    _email = null;
    _serverUrl = null;
    _eventsController.add(const VaultLockedEvent());
  }

  bool _fakeDebugMode = false;
  final List<String> _fakeDebugLogs = <String>[
    'fw_agent: fake bridge initialized',
  ];
  NativeMessagingStatus _fakeNmStatus = const NativeMessagingStatus(
    fwBinaryPath: '/usr/local/bin/fw',
    browsers: [
      NativeMessagingBrowserStatus(
        browser: 'chromium',
        installed: false,
        manifestPath: '/home/user/.config/chromium/NativeMessagingHosts/com.freshwarden.nm.json',
      ),
      NativeMessagingBrowserStatus(
        browser: 'chrome',
        installed: false,
        manifestPath: '/home/user/.config/google-chrome/NativeMessagingHosts/com.freshwarden.nm.json',
      ),
      NativeMessagingBrowserStatus(
        browser: 'brave',
        installed: false,
        manifestPath: '/home/user/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.freshwarden.nm.json',
      ),
      NativeMessagingBrowserStatus(
        browser: 'edge',
        installed: false,
        manifestPath: '/home/user/.config/microsoft-edge/NativeMessagingHosts/com.freshwarden.nm.json',
      ),
      NativeMessagingBrowserStatus(
        browser: 'firefox',
        installed: false,
        manifestPath: '/home/user/.mozilla/native-messaging-hosts/com.freshwarden.nm.json',
      ),
    ],
  );

  @override
  Future<DebugLogsInfo> setDebugMode(bool enabled) async {
    _fakeDebugMode = enabled;
    _fakeDebugLogs.add('freshwarden::logging: debug mode set to $enabled');
    return DebugLogsInfo(
      debugMode: _fakeDebugMode,
      logFilePath: '/tmp/freshwarden-debug.log',
      entries: List<String>.from(_fakeDebugLogs),
    );
  }

  @override
  Future<DebugLogsInfo> getDebugLogs({int limit = 200}) async {
    final start =
        _fakeDebugLogs.length > limit ? _fakeDebugLogs.length - limit : 0;
    return DebugLogsInfo(
      debugMode: _fakeDebugMode,
      logFilePath: '/tmp/freshwarden-debug.log',
      entries: _fakeDebugLogs.sublist(start),
    );
  }

  @override
  Future<DebugLogsInfo> clearDebugLogs() async {
    _fakeDebugLogs.clear();
    return DebugLogsInfo(
      debugMode: _fakeDebugMode,
      logFilePath: '/tmp/freshwarden-debug.log',
      entries: const [],
    );
  }

  @override
  Future<NativeMessagingStatus> getNativeMessagingStatus() async =>
      _fakeNmStatus;

  @override
  Future<NativeMessagingStatus> installNativeMessagingManifest({
    required String browser,
    required String extensionId,
  }) async {
    const officialChrome = 'mklhjhmjolnhbfimjnnicbgejncfgjjk';
    const officialEdge = 'hcjnikmmbnbbaocapgdkcclhmboccelp';
    const officialFirefox = 'freshwarden@yswtrue.github.io';
    final trimmed = extensionId.trim();
    if (trimmed.isNotEmpty &&
        browser != 'firefox' &&
        browser != 'all' &&
        !RegExp(r'^[a-p]{32}$').hasMatch(trimmed)) {
      throw const FreshWardenException(
        code: FreshWardenErrorCode.invalidInput,
        message: 'Expected a 32-character lowercase Chromium extension ID (a-p).',
      );
    }
    List<String> allowedIdsFor(String name) {
      if (name == 'firefox') {
        return [trimmed.isEmpty || browser == 'all' ? officialFirefox : trimmed];
      }
      if (name == 'edge' && trimmed.isEmpty) {
        return const [
          'chrome-extension://$officialEdge/',
          'chrome-extension://$officialChrome/',
        ];
      }
      final effective = trimmed.isEmpty ? officialChrome : trimmed;
      return ['chrome-extension://$effective/'];
    }
    final updated = _fakeNmStatus.browsers.map((b) {
      if (browser == 'all' || b.browser == browser) {
        return NativeMessagingBrowserStatus(
          browser: b.browser,
          installed: true,
          manifestPath: b.manifestPath,
          hostPath: '/usr/local/bin/freshwarden-nm-host.sh',
          hostExecutableExists: true,
          allowedIds: allowedIdsFor(b.browser),
        );
      }
      return b;
    }).toList(growable: false);
    _fakeNmStatus = NativeMessagingStatus(
      fwBinaryPath: _fakeNmStatus.fwBinaryPath,
      browsers: updated,
    );
    return _fakeNmStatus;
  }

  @override
  void dispose() {
    _eventsController.close();
  }
}
