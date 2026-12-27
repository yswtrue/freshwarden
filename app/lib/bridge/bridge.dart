import 'models.dart';

/// Abstract bridge boundary decoupling the Flutter desktop UI from `fw-frb` / `fw-agent`.
abstract class FreshWardenBridge {
  /// Broadcast stream of asynchronous vault, sync, approval, and lock events.
  Stream<VaultUiEvent> get events;

  /// Returns the current session status from the backing agent.
  Future<SessionStatus> getStatus();

  /// Authenticates with email and master password, performs initial sync, and unlocks.
  Future<SessionStatus> loginPassword({
    required String serverUrl,
    String? customCaPem,
    required String email,
    required String password,
    TwoFactorSubmission? twoFactor,
    String? newDeviceOtp,
  });

  /// Authenticates with a Bitwarden API key pair.
  Future<SessionStatus> loginApiKey({
    required String serverUrl,
    String? customCaPem,
    required String clientId,
    required String clientSecret,
  });

  /// Clears stored tokens and resets the session to logged out.
  Future<void> logout();

  /// Unlocks an existing local account using its master password.
  Future<SessionStatus> unlockWithPassword({
    required String accountId,
    required String password,
  });

  /// Unlocks an existing local account using platform biometrics (when enabled).
  Future<SessionStatus> unlockWithBiometrics({
    required String accountId,
  });

  /// Locks the vault and zeroes in-memory secrets inside `fw-agent`.
  Future<void> lock();

  /// Gracefully locks and shuts down the backing `fw-agent` daemon.
  Future<void> shutdownAgent();

  /// Synchronizes encrypted vault state with the server.
  Future<SessionStatus> sync();

  /// Lists decrypted non-secret summaries for all items in the unlocked vault.
  Future<List<VaultItemSummary>> listItems();

  /// Records a local last-used timestamp (ms) for an item without contacting the server.
  Future<int> recordItemUse(String id, {int? usedAtMs});

  /// Fetches the full decrypted payload for a single vault item.
  Future<VaultItem> getItem(String id);

  /// Creates a new vault item on the server and updates local state.
  Future<VaultItem> createItem(NewVaultItem item);

  /// Updates an existing vault item on the server and updates local state.
  Future<VaultItem> updateItem(String id, NewVaultItem item);

  /// Moves a personal vault item into an organization and its target collections.
  Future<VaultItem> moveItemToOrg({
    required String id,
    required String orgId,
    required List<String> collectionIds,
    bool confirmV1Downgrade = false,
  });

  /// Soft-deletes a vault item by moving it to the trash.
  Future<void> trashItem(String id);

  /// Restores a trashed vault item back to active state.
  Future<VaultItem> restoreItem(String id);

  /// Permanently deletes a vault item.
  Future<void> deleteItem(String id);

  /// Lists folders in the unlocked vault.
  Future<List<FolderDto>> listFolders();

  /// Creates a new folder.
  Future<FolderDto> createFolder(String name);

  /// Renames an existing folder.
  Future<FolderDto> updateFolder(String id, String name);

  /// Deletes a folder.
  Future<void> deleteFolder(String id);

  /// Lists organization collections accessible to the unlocked account.
  Future<List<CollectionDto>> listCollections();

  /// Lists organizations accessible to the unlocked account.
  Future<List<OrganizationDto>> listOrganizations();

  /// Encrypts and uploads an attachment to an item.
  Future<AttachmentMeta> uploadAttachment({
    required String cipherId,
    required String fileName,
    required List<int> bytes,
  });

  /// Downloads and decrypts an attachment's bytes.
  Future<List<int>> downloadAttachment({
    required String cipherId,
    required String attachmentId,
  });

  /// Computes the current TOTP code for a Base32 secret or `otpauth://` URI.
  Future<TotpCodeDto> computeTotp(String secretOrUri);

  /// Generates a random password honoring the supplied options.
  Future<String> generatePassword(PasswordGenOptions options);

  /// Generates a Diceware-style passphrase honoring the supplied options.
  Future<String> generatePassphrase(PassphraseGenOptions options);

  /// Generates an offline username or alias.
  Future<String> generateUsername(UsernameGenOptions options);

  /// Captures a screen region and decodes an `otpauth://` QR code.
  Future<OtpAuthSpecDto> scanQrFromScreen();

  /// Copies sensitive text to the system clipboard with digest-checked auto-clear.
  Future<void> copySensitive(
    String text, {
    Duration autoClearAfter = const Duration(seconds: 30),
  });

  /// Types username and password into the focused window via OS Auto-Type.
  Future<void> autoType({
    required String username,
    required String password,
    bool submit = false,
  });

  /// Queries OS biometric availability, assurance level, and user opt-in status.
  Future<BiometricCapabilityDto> getBiometricCapability();

  /// Enables or disables biometric unlock for the current account.
  Future<BiometricCapabilityDto> setBiometricEnabled(bool enabled);

  /// Prompts interactive OS biometric verification without unlocking the vault.
  Future<bool> authenticateBiometrics({required String reason});

  /// Returns the current runtime status of the built-in SSH Agent.
  Future<SshAgentStatusDto> sshAgentStatus();

  /// Responds to a pending SSH signature approval request from `fw-agent`.
  Future<void> respondSshApproval({
    required String requestId,
    required bool approved,
    int graceSeconds = 0,
    bool untilLock = false,
  });

  /// Updates the runtime idle auto-lock timeout in seconds (`0` disables auto-lock until explicit lock or exit).
  Future<void> setAutoLockTimeout(int idleTimeoutSecs);

  /// Responds to a pending WebAuthn Passkey user-verification request.
  Future<void> respondPasskeyUv({
    required String requestId,
    required bool approved,
    required bool uvVerified,
    String? masterPassword,
  });

  /// Exports the unlocked vault after re-verifying the user's master password.
  Future<ExportVaultResult> exportVault({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
  });

  /// Exports the unlocked vault atomically to [destinationPath] with `0600`
  /// permissions on Unix inside Rust (never returning plaintext across FFI).
  Future<String> exportVaultToFile({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
    required String destinationPath,
  });

  /// Changes the authenticated account's master password and locks the session.
  Future<void> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
    String? newHint,
  });

  /// Permanently deletes the authenticated account and purges local storage.
  Future<void> deleteAccount({
    required String masterPassword,
  });

  /// Enables or disables verbose debug logging on the backing `fw-agent`.
  Future<DebugLogsInfo> setDebugMode(bool enabled);

  /// Fetches recent non-secret diagnostic log lines from `fw-agent`.
  Future<DebugLogsInfo> getDebugLogs({int limit = 200});

  /// Clears diagnostic logs on `fw-agent`.
  Future<DebugLogsInfo> clearDebugLogs();

  /// Inspects installed browser Native Messaging host manifests (desktop only).
  Future<NativeMessagingStatus> getNativeMessagingStatus();

  /// Installs or updates a browser Native Messaging host manifest via `fw`.
  Future<NativeMessagingStatus> installNativeMessagingManifest({
    required String browser,
    required String extensionId,
  });

  /// Releases any resources owned by this bridge instance.
  void dispose() {}
}
