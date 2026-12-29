import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart'
    show MissingPluginException, PlatformException;
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show ExternalLibrary;

import '../features/desktop/desktop_notification.dart' show desktopNativeChannel;
import '../features/mobile/mobile_platform_channel.dart';
import '../state/debug_log.dart';
import '../state/settings_notifier.dart';
import 'bridge.dart';
import 'frb_mappers.dart';
import 'generated/api.dart' as ffi_api;
import 'generated/dto.dart' as ffi_dto;
import 'generated/events.dart' as ffi_events;
import 'generated/ffi_types.dart' as ffi_types;
import 'generated/frb_generated.dart';
import 'macos_biometric_host.dart';
import 'models.dart';

export 'frb_mappers.dart' show parseTwoFactorProvidersFromMessage;
export 'macos_biometric_host.dart'
    show MacOsBiometricChannel, MacOsBiometricHost;

/// Production `flutter_rust_bridge` v2 adapter calling native `fw-frb` symbols.
class FrbFreshWardenBridge implements FreshWardenBridge {
  FrbFreshWardenBridge({
    this.endpoint,
    MobilePlatformHost? mobilePlatformHost,
    MacOsBiometricHost? macOsBiometricHost,
    this.forceMobileMode,
    this.forceMacOsMode,
    this.embeddedDbPath,
    this.embeddedIdleTimeoutSecs = 900,
    String biometricUnlockReason = 'Unlock FreshWarden vault',
    String biometricEnrollReason = 'Enable biometric unlock for FreshWarden',
    Future<void> Function({
      required String dbPath,
      String? serverUrl,
      required BigInt idleTimeoutSecs,
    })? configureEmbeddedClientFn,
    Future<void> Function()? initRustLibFn,
    Future<ffi_dto.BiometricStatusDto> Function()? getBiometricStatusFn,
    Future<ffi_dto.BiometricStatusDto> Function({required bool enabled})?
        setBiometricUnlockFn,
    Future<ffi_dto.SessionStatusDto> Function({required String accountId})?
        unlockWithHostVerifiedBiometricsFn,
    Future<void> Function({
      required String currentPassword,
      required String newPassword,
      String? newHint,
    })? changeMasterPasswordFn,
  })  : _mobilePlatformHost =
            mobilePlatformHost ?? const MobilePlatformChannel(),
        _macOsBiometricHost =
            macOsBiometricHost ?? const MacOsBiometricChannel(),
        _configureEmbeddedClientFn =
            configureEmbeddedClientFn ?? ffi_api.configureEmbeddedClient,
        _initRustLibFn = initRustLibFn ?? ensureRustLibInitialized,
        _getBiometricStatusFn =
            getBiometricStatusFn ?? ffi_api.getBiometricStatus,
        _setBiometricUnlockFn =
            setBiometricUnlockFn ?? ffi_api.setBiometricUnlock,
        _unlockWithHostVerifiedBiometricsFn =
            unlockWithHostVerifiedBiometricsFn ??
                ffi_api.unlockWithHostVerifiedBiometrics,
        _changeMasterPasswordFn =
            changeMasterPasswordFn ?? ffi_api.changeMasterPassword,
        _biometricUnlockReason = biometricUnlockReason,
        _biometricEnrollReason = biometricEnrollReason;

  /// Optional override for the `fw-agent` IPC socket / named-pipe endpoint.
  final String? endpoint;

  /// Optional platform-mode override for tests (defaults to [isMobilePlatform]).
  final bool? forceMobileMode;

  /// Optional macOS-mode override for tests (defaults to `Platform.isMacOS`).
  final bool? forceMacOsMode;

  /// Optional vault SQLite path passed to `configureEmbeddedClient` on mobile.
  final String? embeddedDbPath;

  /// Idle lock timeout in seconds for the embedded mobile client (`>= 1`).
  final int embeddedIdleTimeoutSecs;

  String _biometricUnlockReason;
  String _biometricEnrollReason;

  /// Updates the localized OS prompt strings shown during biometric unlock and enrollment.
  void setLocalizedBiometricReasons({
    required String unlockReason,
    required String enrollReason,
  }) {
    _biometricUnlockReason = unlockReason;
    _biometricEnrollReason = enrollReason;
  }

  final MobilePlatformHost _mobilePlatformHost;
  final MacOsBiometricHost _macOsBiometricHost;
  final Future<void> Function({
    required String dbPath,
    String? serverUrl,
    required BigInt idleTimeoutSecs,
  }) _configureEmbeddedClientFn;
  final Future<void> Function() _initRustLibFn;
  final Future<ffi_dto.BiometricStatusDto> Function() _getBiometricStatusFn;
  final Future<ffi_dto.BiometricStatusDto> Function({required bool enabled})
      _setBiometricUnlockFn;
  final Future<ffi_dto.SessionStatusDto> Function({required String accountId})
      _unlockWithHostVerifiedBiometricsFn;
  final Future<void> Function({
    required String currentPassword,
    required String newPassword,
    String? newHint,
  }) _changeMasterPasswordFn;

  bool get _isMobileMode => forceMobileMode ?? isMobilePlatform;

  bool get _isMacOsMode => forceMacOsMode ?? (!kIsWeb && Platform.isMacOS);

  bool get _usesHostVerifiedAuth => _isMobileMode || _isMacOsMode;

  final StreamController<VaultUiEvent> _eventsController =
      StreamController<VaultUiEvent>.broadcast();

  StreamSubscription<ffi_events.VaultUiEvent>? _eventSub;
  Timer? _eventReconnectTimer;
  int _eventReconnectAttempts = 0;
  Future<void>? _initFuture;
  bool _initialized = false;
  bool _disposed = false;
  bool _shuttingDown = false;
  String? _lastAccountId;

  List<CollectionDto>? _cachedCollections;
  // Caches non-secret item metadata (revisionDate, deletedDate, attachments,
  // profile, signature) from the last caller-visible fetch/save so updateItem
  // never silently refreshes and overwrites revisionDate from the server.
  final Map<String, _CachedItemMeta> _itemMetadataCache = {};

  void _clearSessionCaches() {
    _itemMetadataCache.clear();
    _cachedCollections = null;
  }

  static bool _rustLibInitialized = false;

  /// Initializes the underlying FRB dynamic library safely.
  static Future<void> ensureRustLibInitialized() async {
    if (_rustLibInitialized) return;
    ExternalLibrary? bundled;
    if (!kIsWeb && Platform.isIOS) {
      bundled = ExternalLibrary.process(iKnowHowToUseIt: true);
    } else {
      final exeDir = File(Platform.resolvedExecutable).parent.path;
      final candidatePath = switch (Platform.operatingSystem) {
        'linux' => '$exeDir/lib/libfw_frb.so',
        'macos' =>
          '${File(Platform.resolvedExecutable).parent.parent.path}/Frameworks/libfw_frb.dylib',
        'windows' => '$exeDir\\fw_frb.dll',
        _ => null,
      };
      if (candidatePath != null && File(candidatePath).existsSync()) {
        bundled = ExternalLibrary.open(candidatePath);
      }
    }
    await RustLib.init(externalLibrary: bundled);
    _rustLibInitialized = true;
  }

  Future<void> _ensureInitialized() {
    if (_initialized) return Future.value();
    return _initFuture ??= _doInitialize();
  }

  Future<String> _resolveEmbeddedDbPath() async {
    final override = embeddedDbPath?.trim();
    if (override != null && override.isNotEmpty) {
      return override;
    }
    final noBackupDir = await _mobilePlatformHost.getNoBackupDir();
    if (noBackupDir != null && noBackupDir.trim().isNotEmpty) {
      final normalized = noBackupDir.trim().endsWith('/')
          ? noBackupDir.trim().substring(0, noBackupDir.trim().length - 1)
          : noBackupDir.trim();
      return '$normalized/vault.db';
    }
    // Fail closed rather than falling back to iOS Documents/, which is included in iCloud Backup.
    throw const FreshWardenException(
      code: FreshWardenErrorCode.platformUnavailable,
      message: 'Unable to resolve mobile no-backup storage directory.',
    );
  }

  Future<void> _doInitialize() async {
    _shuttingDown = false;
    try {
      await _initRustLibFn();
      if (_isMobileMode) {
        final idleSecs =
            embeddedIdleTimeoutSecs < 1 ? 1 : embeddedIdleTimeoutSecs;
        final dbPath = await _resolveEmbeddedDbPath();
        // Cross-process noBackupFilesDir/App Group CallbackSecretStore enrollment follows docs/mobile-architecture-and-signing.md §5.
        await _configureEmbeddedClientFn(
          dbPath: dbPath,
          serverUrl: null,
          idleTimeoutSecs: BigInt.from(idleSecs),
        );
      } else if (endpoint != null) {
        await ffi_api.initDesktopAgent(endpoint: endpoint);
      }
      _initialized = true;
      _startEventStream();
    } catch (err) {
      _initFuture = null;
      throw mapFrbError(err);
    }
  }

  void _scheduleEventReconnect() {
    if (_disposed || _shuttingDown || !_initialized) return;
    if (_eventReconnectTimer != null || _eventSub != null) return;
    final delayMs =
        (250 << _eventReconnectAttempts.clamp(0, 5)).clamp(250, 8000);
    _eventReconnectAttempts++;
    _eventReconnectTimer = Timer(Duration(milliseconds: delayMs), () {
      _eventReconnectTimer = null;
      if (_disposed || _shuttingDown || !_initialized) return;
      _startEventStream();
    });
  }

  void _startEventStream() {
    if (_disposed || _shuttingDown || _eventSub != null) return;
    _eventReconnectTimer?.cancel();
    _eventReconnectTimer = null;
    try {
      _eventSub = ffi_api.subscribeEventsStream().listen(
        (event) {
          _eventReconnectAttempts = 0;
          if (event is ffi_events.VaultUiEvent_Locked) {
            _clearSessionCaches();
          }
          if (!_disposed) {
            _eventsController.add(fromFfiEvent(event));
          }
        },
        onError: (_) {
          _eventSub = null;
          if (!_disposed) {
            _eventsController.add(const VaultUiEvent.disconnected());
            _scheduleEventReconnect();
          }
        },
        onDone: () {
          _eventSub = null;
          if (!_disposed && !_shuttingDown) {
            _eventsController.add(const VaultUiEvent.disconnected());
            _scheduleEventReconnect();
          }
        },
        cancelOnError: true,
      );
    } catch (_) {
      _eventSub = null;
      _scheduleEventReconnect();
    }
  }

  Future<T> _guard<T>(Future<T> Function() action) async {
    await _ensureInitialized();
    if (_initialized && _eventSub == null && !_disposed && !_shuttingDown) {
      _startEventStream();
    }
    try {
      return await action();
    } catch (err) {
      throw mapFrbError(err);
    }
  }

  /// Probes OS Auto-Type availability and Wayland restriction state.
  AutoTypeStatusInfo probeAutoTypeStatus() {
    if (!_rustLibInitialized) {
      return const AutoTypeStatusInfo(
        available: false,
        session: 'uninitialized',
        notice: 'Native FreshWarden bridge is not initialized.',
      );
    }
    try {
      final status = ffi_api.getAutotypeStatus();
      return fromFfiAutoTypeStatus(status);
    } catch (err) {
      return AutoTypeStatusInfo(
        available: false,
        session: 'unknown',
        notice: err.toString(),
      );
    }
  }

  @override
  Stream<VaultUiEvent> get events => _eventsController.stream;

  @override
  Future<SessionStatus> getStatus() => _guard(() async {
        final status = await ffi_api.getStatus();
        return _fromFfiSessionStatus(status);
      });

  @override
  Future<SessionStatus> loginPassword({
    required String serverUrl,
    String? customCaPem,
    required String email,
    required String password,
    TwoFactorSubmission? twoFactor,
    String? newDeviceOtp,
  }) =>
      _guard(() async {
        _clearSessionCaches();
        final status = await ffi_api.loginPassword(
          serverUrl: serverUrl,
          customCaPem: customCaPem,
          email: email,
          password: password,
          twoFactor: twoFactor == null
              ? null
              : ffi_api.TwoFactorFfi(
                  provider: twoFactor.provider.index,
                  token: twoFactor.token,
                  remember: twoFactor.remember,
                ),
          newDeviceOtp: newDeviceOtp,
        );
        return _fromFfiSessionStatus(
          status,
          email: email,
          serverUrl: serverUrl,
        );
      });

  @override
  Future<SessionStatus> loginApiKey({
    required String serverUrl,
    String? customCaPem,
    required String clientId,
    required String clientSecret,
  }) =>
      _guard(() async {
        _clearSessionCaches();
        final status = await ffi_api.loginApiKey(
          serverUrl: serverUrl,
          customCaPem: customCaPem,
          clientId: clientId,
          clientSecret: clientSecret,
        );
        return _fromFfiSessionStatus(status, serverUrl: serverUrl);
      });

  @override
  Future<void> logout() => _guard(() async {
        final prevAccountId = _lastAccountId;
        _clearSessionCaches();
        _lastAccountId = null;
        await ffi_api.logout();
        if (_isMobileMode &&
            prevAccountId != null &&
            prevAccountId.isNotEmpty) {
          await _mobilePlatformHost.clearBiometricUserKey(
            accountId: prevAccountId,
          );
        }
      });

  @override
  Future<SessionStatus> unlockWithPassword({
    required String accountId,
    required String password,
  }) =>
      _guard(() async {
        final status = await ffi_api.unlockWithPassword(
          accountId: accountId,
          password: password,
        );
        return _fromFfiSessionStatus(status);
      });

  @override
  Future<SessionStatus> unlockWithBiometrics({
    required String accountId,
  }) async {
    if (_usesHostVerifiedAuth) {
      final cap = await getBiometricCapability();
      if (!cap.available) {
        throw FreshWardenException(
          code: FreshWardenErrorCode.platformUnavailable,
          message: cap.notice ??
              'System authentication unlock is unavailable on this device.',
        );
      }
      if (!cap.enabledByUser) {
        throw const FreshWardenException(
          code: FreshWardenErrorCode.invalidInput,
          message:
              'System authentication unlock is not enabled for this account.',
        );
      }
      final verified = await authenticateBiometrics(
        reason: _biometricUnlockReason,
      );
      if (!verified) {
        throw const FreshWardenException(
          code: FreshWardenErrorCode.platformUnavailable,
          message: 'System authentication was cancelled or not approved.',
        );
      }
      return _guard(() async {
        final status =
            await _unlockWithHostVerifiedBiometricsFn(accountId: accountId);
        return _fromFfiSessionStatus(status);
      });
    }
    return _guard(() async {
      // Delegates directly to fw-frb's gated unlock (capability + opt-in + OS auth).
      final status = await ffi_api.unlockWithBiometrics(accountId: accountId);
      return _fromFfiSessionStatus(status);
    });
  }

  @override
  Future<void> lock() => _guard(() async {
        _clearSessionCaches();
        await ffi_api.lockVault();
      });

  @override
  Future<void> shutdownAgent() async {
    _shuttingDown = true;
    _clearSessionCaches();
    _eventReconnectTimer?.cancel();
    _eventReconnectTimer = null;
    final sub = _eventSub;
    _eventSub = null;
    _initialized = false;
    _initFuture = null;
    try {
      await sub?.cancel();
    } catch (_) {}
    if (!_rustLibInitialized) return;
    try {
      await ffi_api.shutdownAgent();
    } catch (err) {
      throw mapFrbError(err);
    }
  }

  @override
  Future<SessionStatus> sync() => _guard(() async {
        await ffi_api.syncVault();
        final status = await ffi_api.getStatus();
        return _fromFfiSessionStatus(
          status,
          lastSyncUtc: DateTime.now().toUtc(),
        );
      });

  @override
  Future<List<VaultItemSummary>> listItems() => _guard(() async {
        final items = await ffi_api.listItems();
        return items
            .map(
              (s) => fromFfiSummary(
                s,
                readOnly: _isReadOnly(s.organizationId, s.collectionIds),
              ),
            )
            .toList(growable: false);
      });

  @override
  Future<int> recordItemUse(String id, {int? usedAtMs}) => _guard(() async {
        final persisted = await ffi_api.recordItemUse(
          id: id,
          usedAtMs: usedAtMs,
        );
        return persisted.toInt();
      });

  @override
  Future<VaultItem> getItem(String id) => _guard(() async {
        final item = await ffi_api.getItem(id: id);
        _cacheItemMeta(item);
        return fromFfiItem(
          item,
          readOnly: _isReadOnly(item.organizationId, item.collectionIds),
        );
      });

  @override
  Future<VaultItem> createItem(NewVaultItem item) => _guard(() async {
        final created = await ffi_api.createItem(item: toFfiNewItem(item));
        _cacheItemMeta(created);
        return fromFfiItem(
          created,
          readOnly: _isReadOnly(created.organizationId, created.collectionIds),
        );
      });

  @override
  Future<VaultItem> updateItem(String id, NewVaultItem item) => _guard(() async {
        // Preserve caller-supplied revisionDate (or last fetched cached metadata)
        // without silently fetching a fresh revision from the server.
        final cached = _itemMetadataCache[id];
        final updatedDto = ffi_types.VaultItemFfi(
          id: id,
          name: item.name,
          notes: item.notes,
          folderId: item.folderId,
          organizationId: item.organizationId,
          collectionIds: item.collectionIds,
          favorite: item.favorite,
          reprompt: item.reprompt,
          revisionDate: item.revisionDate ?? cached?.revisionDate,
          deletedDate: cached?.deletedDate,
          fields: item.fields.map(toFfiCustomField).toList(growable: false),
          attachments: cached?.attachments ?? const [],
          data: toFfiItemData(item.data),
          profile: cached?.profile ?? const ffi_dto.EncryptionProfileDto.v1(),
          signature:
              cached?.signature ?? const ffi_dto.SignatureStatusDto.missing(),
        );
        final saved = await ffi_api.updateItem(id: id, item: updatedDto);
        _cacheItemMeta(saved);
        return fromFfiItem(
          saved,
          readOnly: _isReadOnly(saved.organizationId, saved.collectionIds),
        );
      });

  @override
  Future<VaultItem> moveItemToOrg({
    required String id,
    required String orgId,
    required List<String> collectionIds,
    bool confirmV1Downgrade = false,
  }) =>
      _guard(() async {
        final moved = await ffi_api.moveItemToOrg(
          id: id,
          orgId: orgId,
          collectionIds: collectionIds,
          confirmV1Downgrade: confirmV1Downgrade,
        );
        _cacheItemMeta(moved);
        return fromFfiItem(
          moved,
          readOnly: _isReadOnly(moved.organizationId, moved.collectionIds),
        );
      });

  @override
  Future<void> trashItem(String id) => _guard(() async {
        await ffi_api.trashItem(id: id);
        _itemMetadataCache.remove(id);
      });

  @override
  Future<VaultItem> restoreItem(String id) => _guard(() async {
        final restored = await ffi_api.restoreItem(id: id);
        _cacheItemMeta(restored);
        return fromFfiItem(
          restored,
          readOnly: _isReadOnly(
            restored.organizationId,
            restored.collectionIds,
          ),
        );
      });

  @override
  Future<void> deleteItem(String id) => _guard(() async {
        await ffi_api.deleteItem(id: id);
        _itemMetadataCache.remove(id);
      });

  @override
  Future<List<FolderDto>> listFolders() => _guard(() async {
        final folders = await ffi_api.listFolders();
        return folders
            .map(
              (f) => FolderDto(
                id: f.id,
                name: f.name,
                revisionDate: f.revisionDate,
              ),
            )
            .toList(growable: false);
      });

  @override
  Future<FolderDto> createFolder(String name) => _guard(() async {
        final f = await ffi_api.createFolder(name: name);
        return FolderDto(id: f.id, name: f.name, revisionDate: f.revisionDate);
      });

  @override
  Future<FolderDto> updateFolder(String id, String name) => _guard(() async {
        final f = await ffi_api.updateFolder(id: id, name: name);
        return FolderDto(id: f.id, name: f.name, revisionDate: f.revisionDate);
      });

  @override
  Future<void> deleteFolder(String id) =>
      _guard(() => ffi_api.deleteFolder(id: id));

  @override
  Future<List<CollectionDto>> listCollections() => _guard(() async {
        final cols = await ffi_api.listCollections();
        final mapped = cols
            .map(
              (c) => CollectionDto(
                id: c.id,
                organizationId: c.organizationId,
                name: c.name,
                readOnly: c.readOnly,
                hidePasswords: c.hidePasswords,
                manage: c.manage,
              ),
            )
            .toList(growable: false);
        _cachedCollections = mapped;
        return mapped;
      });

  @override
  Future<List<OrganizationDto>> listOrganizations() => _guard(() async {
        final orgs = await ffi_api.listOrganizations();
        return orgs
            .map(
              (o) => OrganizationDto(
                id: o.id,
                name: o.name,
                profile: fromFfiProfile(o.profile),
                enabled: o.enabled,
              ),
            )
            .toList(growable: false);
      });

  @override
  Future<AttachmentMeta> uploadAttachment({
    required String cipherId,
    required String fileName,
    required List<int> bytes,
  }) =>
      _guard(() async {
        final updated = await ffi_api.uploadAttachment(
          cipherId: cipherId,
          fileName: fileName,
          bytes: Uint8List.fromList(bytes),
        );
        _cacheItemMeta(updated);
        final match = updated.attachments
                .where((a) => a.fileName == fileName)
                .lastOrNull ??
            updated.attachments.lastOrNull;
        if (match == null) {
          throw const FreshWardenException(
            code: FreshWardenErrorCode.internal,
            message: 'Uploaded attachment missing from response.',
          );
        }
        return fromFfiAttachment(match);
      });

  @override
  Future<List<int>> downloadAttachment({
    required String cipherId,
    required String attachmentId,
  }) =>
      _guard(() async {
        final bytes = await ffi_api.downloadAttachment(
          cipherId: cipherId,
          attachmentId: attachmentId,
        );
        return bytes;
      });

  @override
  Future<TotpCodeDto> computeTotp(String secretOrUri) => _guard(() async {
        final res = await ffi_api.computeTotp(secretOrUri: secretOrUri);
        return TotpCodeDto(
          code: res.code,
          period: res.period.toInt(),
          remainingSecs: res.remainingSecs.toInt(),
        );
      });

  @override
  Future<String> generatePassword(PasswordGenOptions options) => _guard(() {
        return ffi_api.generatePassword(
          opts: ffi_dto.PasswordGenOptionsDto(
            length: BigInt.from(options.length),
            uppercase: options.uppercase,
            lowercase: options.lowercase,
            numbers: options.numbers,
            special: options.special,
            minNumbers: BigInt.from(options.minNumbers),
            minSpecial: BigInt.from(options.minSpecial),
            avoidAmbiguous: options.avoidAmbiguous,
          ),
        );
      });

  @override
  Future<String> generatePassphrase(PassphraseGenOptions options) =>
      _guard(() async {
        return ffi_api.generatePassphrase(
          opts: ffi_dto.PassphraseGenOptionsDto(
            numWords: BigInt.from(options.numWords),
            separator: options.separator,
            capitalize: options.capitalize,
            includeNumber: options.includeNumber,
          ),
        );
      });

  @override
  Future<String> generateUsername(UsernameGenOptions options) =>
      _guard(() async {
        final ffiOpts = switch (options) {
          PlusAddressedEmailOptions(:final baseEmail) =>
            ffi_dto.UsernameGenOptionsDto.plusAddressedEmail(
              baseEmail: baseEmail,
            ),
          CatchAllEmailOptions(:final domain) =>
            ffi_dto.UsernameGenOptionsDto.catchAllEmail(domain: domain),
          RandomWordOptions(:final includeNumber) =>
            ffi_dto.UsernameGenOptionsDto.randomWord(
              includeNumber: includeNumber,
            ),
        };
        return ffi_api.generateUsername(opts: ffiOpts);
      });

  @override
  Future<OtpAuthSpecDto> scanQrFromScreen() => _guard(() async {
        final spec = await ffi_api.scanQrFromScreenshot();
        return OtpAuthSpecDto(
          rawUri: spec.rawUri,
          issuer: spec.issuer,
          accountName: spec.accountName,
          algorithm: switch (spec.algorithm) {
            ffi_dto.OtpAlgorithmDto.sha1 => OtpAlgorithm.sha1,
            ffi_dto.OtpAlgorithmDto.sha256 => OtpAlgorithm.sha256,
            ffi_dto.OtpAlgorithmDto.sha512 => OtpAlgorithm.sha512,
          },
          digits: spec.digits,
          period: spec.period.toInt(),
          isHotp: spec.isHotp,
          counter: spec.counter?.toInt(),
        );
      });

  @override
  Future<void> copySensitive(
    String text, {
    Duration autoClearAfter = const Duration(seconds: 30),
  }) async {
    if (_isMobileMode) {
      final effectiveTtl = autoClearAfter.inSeconds.clamp(1, 86400);
      try {
        await _mobilePlatformHost.copySensitiveClipboard(
          text: text,
          ttlSeconds: effectiveTtl,
        );
      } catch (err) {
        throw mapFrbError(err);
      }
      return;
    }
    if (!kIsWeb && Platform.isLinux) {
      final effectiveTtl = autoClearAfter.inSeconds.clamp(0, 86400);
      try {
        await desktopNativeChannel.invokeMethod<void>(
          'copySensitiveClipboard',
          <String, Object?>{
            'text': text,
            'ttlSeconds': effectiveTtl,
          },
        );
        return;
      } on MissingPluginException {
        // Headless tests or non-GTK hosts fall back to Rust ClipboardGuard.
      } on PlatformException {
        // Fall back to Rust wl-copy/xclip/xsel backend if GTK clipboard failed.
      }
    }
    return _guard(() => ffi_api.copySensitiveToClipboard(
          text: text,
          clearAfterSecs: BigInt.from(autoClearAfter.inSeconds.clamp(0, 86400)),
        ));
  }

  @override
  Future<void> autoType({
    required String username,
    required String password,
    bool submit = false,
  }) =>
      _guard(() => ffi_api.performAutotype(
            username: username,
            password: password,
            submit: submit,
          ));

  @override
  Future<BiometricCapabilityDto> getBiometricCapability() async {
    if (_usesHostVerifiedAuth) {
      try {
        final nativeCap = _isMobileMode
            ? await _mobilePlatformHost.biometricCapability()
            : await _macOsBiometricHost.capability();
        if (!nativeCap.available) {
          return nativeCap.copyWith(enabledByUser: false);
        }
        final status = await _guard(() => _getBiometricStatusFn());
        if (!status.available) {
          return BiometricCapabilityDto(
            available: false,
            enabledByUser: false,
            assurance: BiometricAssurance.unavailable,
            notice: nativeCap.notice ??
                'System authentication storage is unavailable on this device.',
          );
        }
        return BiometricCapabilityDto(
          available: true,
          enabledByUser: status.enabledByUser,
          assurance: nativeCap.assurance,
          notice: nativeCap.notice,
        );
      } catch (err) {
        throw mapFrbError(err);
      }
    }
    return _guard(() async {
      final cap = await ffi_api.getCombinedBiometricCapability();
      return fromFfiBiometricCapability(cap);
    });
  }

  @override
  Future<BiometricCapabilityDto> setBiometricEnabled(bool enabled) async {
    final status = await _guard(() => _setBiometricUnlockFn(enabled: enabled));
    final accountId = status.accountId ?? _lastAccountId;
    if (_isMobileMode && accountId != null && accountId.isNotEmpty) {
      if (enabled) {
        bool enrolled;
        try {
          enrolled = await _mobilePlatformHost.enrollBiometricUserKey(
            accountId: accountId,
            reason: _biometricEnrollReason,
          );
        } catch (err) {
          try {
            await _guard(() => _setBiometricUnlockFn(enabled: false));
          } catch (rollbackErr) {
            AppDebugLog.record(
              'biometrics',
              'rollback failed after enroll exception: ${rollbackErr.runtimeType}',
              isDebug: true,
            );
          }
          throw mapFrbError(err);
        }
        if (!enrolled) {
          try {
            await _guard(() => _setBiometricUnlockFn(enabled: false));
          } catch (rollbackErr) {
            AppDebugLog.record(
              'biometrics',
              'rollback failed after cancelled enroll: ${rollbackErr.runtimeType}',
              isDebug: true,
            );
          }
          throw const FreshWardenException(
            code: FreshWardenErrorCode.platformUnavailable,
            message: 'Biometric key enrollment was cancelled or failed.',
          );
        }
      } else {
        await _mobilePlatformHost.clearBiometricUserKey(accountId: accountId);
      }
    }
    return getBiometricCapability();
  }

  @override
  Future<bool> authenticateBiometrics({required String reason}) async {
    if (_isMobileMode) {
      try {
        return await _mobilePlatformHost.authenticateBiometrics(
          reason: reason,
        );
      } catch (err) {
        throw mapFrbError(err);
      }
    }
    if (_isMacOsMode) {
      try {
        return await _macOsBiometricHost.authenticate(
          reason: reason,
          allowDevicePasscode: true,
        );
      } catch (err) {
        throw mapFrbError(err);
      }
    }
    return _guard(() => ffi_api.authenticatePlatformBiometrics(reason: reason));
  }

  @override
  Future<SshAgentStatusDto> sshAgentStatus() => _guard(() async {
        final status = await ffi_api.sshAgentStatus();
        return SshAgentStatusDto(
          running: status.running,
          socketPath: status.socketPath,
          usingFallback: status.usingFallback,
          keyCount: status.keyCount.toInt(),
          notice: status.notice,
        );
      });

  @override
  Future<void> respondSshApproval({
    required String requestId,
    required bool approved,
    int graceSeconds = 0,
    bool untilLock = false,
  }) =>
      _guard(
        () => ffi_api.respondSshApproval(
          requestId: requestId,
          approved: approved,
          graceSeconds: BigInt.from(
            approved && !untilLock ? (graceSeconds < 0 ? 0 : graceSeconds) : 0,
          ),
          untilLock: approved && untilLock,
        ),
      );

  @override
  Future<void> setAutoLockTimeout(int idleTimeoutSecs) => _guard(
        () => ffi_api.setAutoLockTimeout(
          idleTimeoutSecs:
              BigInt.from(idleTimeoutSecs < 0 ? 0 : idleTimeoutSecs),
        ),
      );

  @override
  Future<void> respondPasskeyUv({
    required String requestId,
    required bool approved,
    required bool uvVerified,
    String? masterPassword,
  }) =>
      _guard(
        () => ffi_api.respondPasskeyUv(
          requestId: requestId,
          approved: approved,
          uvVerified: approved && (uvVerified || masterPassword != null),
          masterPassword: approved ? masterPassword : null,
        ),
      );

  @override
  Future<ExportVaultResult> exportVault({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
  }) =>
      _guard(() async {
        final ffiFormat = switch (format) {
          ExportFormat.json => ffi_dto.ExportFormatDto.json,
          ExportFormat.csv => ffi_dto.ExportFormatDto.csv,
          ExportFormat.encryptedJson => ffi_dto.ExportFormatDto.encryptedJson,
        };
        final res = await ffi_api.exportVault(
          masterPassword: masterPassword,
          format: ffiFormat,
          exportPassword: exportPassword,
        );
        return ExportVaultResult(format: res.format, data: res.data);
      });

  @override
  Future<String> exportVaultToFile({
    required String masterPassword,
    required ExportFormat format,
    String? exportPassword,
    required String destinationPath,
  }) =>
      _guard(() async {
        final ffiFormat = switch (format) {
          ExportFormat.json => ffi_dto.ExportFormatDto.json,
          ExportFormat.csv => ffi_dto.ExportFormatDto.csv,
          ExportFormat.encryptedJson => ffi_dto.ExportFormatDto.encryptedJson,
        };
        return ffi_api.exportVaultToFile(
          masterPassword: masterPassword,
          format: ffiFormat,
          exportPassword: exportPassword,
          destinationPath: destinationPath,
        );
      });

  @override
  Future<void> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
    String? newHint,
  }) =>
      _guard(() async {
        final prevAccountId = _lastAccountId;
        await _changeMasterPasswordFn(
          currentPassword: currentPassword,
          newPassword: newPassword,
          newHint: newHint,
        );
        _clearSessionCaches();
        if (_isMobileMode &&
            prevAccountId != null &&
            prevAccountId.isNotEmpty) {
          await _mobilePlatformHost.clearBiometricUserKey(
            accountId: prevAccountId,
          );
        }
      });

  @override
  Future<void> deleteAccount({
    required String masterPassword,
  }) =>
      _guard(() async {
        final prevAccountId = _lastAccountId;
        await ffi_api.deleteAccount(masterPassword: masterPassword);
        _clearSessionCaches();
        _lastAccountId = null;
        if (_isMobileMode &&
            prevAccountId != null &&
            prevAccountId.isNotEmpty) {
          await _mobilePlatformHost.clearBiometricUserKey(
            accountId: prevAccountId,
          );
        }
      });

  @override
  Future<DebugLogsInfo> setDebugMode(bool enabled) => _guard(() async {
        final dto = await ffi_api.setDebugMode(enabled: enabled);
        return fromFfiDebugLogs(dto);
      });

  @override
  Future<DebugLogsInfo> getDebugLogs({int limit = 200}) => _guard(() async {
        final dto = await ffi_api.getDebugLogs(limit: limit);
        return fromFfiDebugLogs(dto);
      });

  @override
  Future<DebugLogsInfo> clearDebugLogs() => _guard(() async {
        final dto = await ffi_api.clearDebugLogs();
        return fromFfiDebugLogs(dto);
      });

  @override
  Future<NativeMessagingStatus> getNativeMessagingStatus() => _guard(() async {
        final dto = ffi_api.getNativeMessagingStatus();
        return fromFfiNmStatus(dto);
      });

  @override
  Future<NativeMessagingStatus> installNativeMessagingManifest({
    required String browser,
    required String extensionId,
  }) =>
      _guard(() async {
        final dto = await ffi_api.installNativeMessagingManifest(
          browser: browser,
          extensionId: extensionId,
        );
        return fromFfiNmStatus(dto);
      });

  @override
  void dispose() {
    _disposed = true;
    _eventReconnectTimer?.cancel();
    _eventReconnectTimer = null;
    _eventSub?.cancel();
    _eventSub = null;
    _clearSessionCaches();
    _eventsController.close();
  }

  void _cacheItemMeta(ffi_types.VaultItemFfi item) {
    _itemMetadataCache[item.id] = _CachedItemMeta(
      revisionDate: item.revisionDate,
      deletedDate: item.deletedDate,
      attachments: item.attachments,
      profile: item.profile,
      signature: item.signature,
    );
  }

  bool _isReadOnly(String? organizationId, List<String> collectionIds) {
    if (organizationId == null || organizationId.isEmpty) return false;
    final collections = _cachedCollections;
    if (collections == null) return true;
    return isOrgItemReadOnly(
      organizationId: organizationId,
      collectionIds: collectionIds,
      collections: collections,
    );
  }

  SessionStatus _fromFfiSessionStatus(
    ffi_dto.SessionStatusDto status, {
    String? email,
    String? serverUrl,
    DateTime? lastSyncUtc,
  }) {
    _lastAccountId = status.accountId;
    final authState = status.unlocked
        ? SessionAuthState.unlocked
        : (status.accountId != null
            ? SessionAuthState.locked
            : SessionAuthState.loggedOut);
    final parsedSyncUtc = lastSyncUtc ??
        (status.lastSyncUtc != null
            ? DateTime.fromMillisecondsSinceEpoch(
                status.lastSyncUtc!.toInt() * 1000,
                isUtc: true,
              )
            : null);
    final profile = status.encryptionProfile != null
        ? fromFfiProfile(status.encryptionProfile!)
        : EncryptionProfile.v1;
    return SessionStatus(
      authState: authState,
      accountId: status.accountId,
      email: email ?? status.email,
      serverUrl: serverUrl ?? status.serverUrl,
      online: status.online,
      lastSyncUtc: parsedSyncUtc,
      encryptionProfile: profile,
    );
  }
}

class _CachedItemMeta {
  const _CachedItemMeta({
    required this.revisionDate,
    required this.deletedDate,
    required this.attachments,
    required this.profile,
    required this.signature,
  });

  final String? revisionDate;
  final String? deletedDate;
  final List<ffi_types.AttachmentMetaFfi> attachments;
  final ffi_dto.EncryptionProfileDto profile;
  final ffi_dto.SignatureStatusDto signature;
}
