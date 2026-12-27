import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show kIsWeb, visibleForTesting;
import 'package:flutter/services.dart'
    show MethodChannel, MissingPluginException, PlatformException;
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show AnyhowException, ExternalLibrary, FrbException;

import '../features/desktop/desktop_notification.dart' show desktopNativeChannel;
import '../features/mobile/mobile_platform_channel.dart';
import '../state/settings_notifier.dart';
import 'bridge.dart';
import 'generated/api.dart' as ffi_api;
import 'generated/dto.dart' as ffi_dto;
import 'generated/events.dart' as ffi_events;
import 'generated/ffi_types.dart' as ffi_types;
import 'generated/frb_generated.dart';
import 'generated/platform/autotype.dart' as ffi_autotype;
import 'generated/platform/biometrics.dart' as ffi_bio;
import 'models.dart';

/// Injectable interface for macOS `LocalAuthentication` bridged over
/// `MethodChannel('com.freshwarden/biometrics')`.
abstract class MacOsBiometricHost {
  Future<BiometricCapabilityDto> capability();

  Future<bool> authenticate({
    required String reason,
    bool allowDevicePasscode = true,
  });
}

/// Production [MacOsBiometricHost] backed by `MethodChannel('com.freshwarden/biometrics')`.
class MacOsBiometricChannel implements MacOsBiometricHost {
  const MacOsBiometricChannel({
    MethodChannel channel = const MethodChannel(channelName),
  }) : _channel = channel;

  static const String channelName = 'com.freshwarden/biometrics';

  final MethodChannel _channel;

  @override
  Future<BiometricCapabilityDto> capability() async {
    try {
      final result =
          await _channel.invokeMapMethod<String, dynamic>('capability');
      if (result == null) {
        return const BiometricCapabilityDto(
          available: false,
          enabledByUser: false,
          assurance: BiometricAssurance.unavailable,
        );
      }
      final available = result['available'] == true;
      final rawAssurance = result['assurance'];
      final assurance = switch (
          rawAssurance is String ? rawAssurance.toLowerCase().replaceAll('_', '') : '') {
        _ when !available => BiometricAssurance.unavailable,
        'hardwarebound' => BiometricAssurance.hardwareBound,
        'softwaregated' => BiometricAssurance.softwareGated,
        'unavailable' => BiometricAssurance.unavailable,
        _ => BiometricAssurance.softwareGated,
      };
      final notice =
          result['notice'] is String ? result['notice'] as String : null;
      return BiometricCapabilityDto(
        available: available,
        enabledByUser: false,
        assurance: assurance,
        notice: notice,
      );
    } on MissingPluginException catch (e) {
      return BiometricCapabilityDto(
        available: false,
        enabledByUser: false,
        assurance: BiometricAssurance.unavailable,
        notice: e.message,
      );
    } on PlatformException catch (e) {
      return BiometricCapabilityDto(
        available: false,
        enabledByUser: false,
        assurance: BiometricAssurance.unavailable,
        notice: e.message,
      );
    }
  }

  @override
  Future<bool> authenticate({
    required String reason,
    bool allowDevicePasscode = true,
  }) async {
    try {
      final ok = await _channel.invokeMethod<bool>(
        'authenticate',
        <String, Object?>{
          'reason': reason,
          'allowDevicePasscode': allowDevicePasscode,
        },
      );
      return ok ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }
}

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
                ffi_api.unlockWithHostVerifiedBiometrics;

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

  bool get _isMobileMode => forceMobileMode ?? isMobilePlatform;

  bool get _isMacOsMode =>
      forceMacOsMode ?? (!kIsWeb && Platform.isMacOS);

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

  bool _collectionsLoaded = false;
  Set<String> _knownCollectionIds = const {};
  Set<String> _readOnlyCollectionIds = const {};
  Map<String, String> _collectionOrgById = const {};
  // Caches non-secret item metadata (revisionDate, deletedDate, attachments,
  // profile, signature) from the last caller-visible fetch/save so updateItem
  // never silently refreshes and overwrites revisionDate from the server.
  final Map<String, _CachedItemMeta> _itemMetadataCache = {};

  void _clearSessionCaches() {
    _itemMetadataCache.clear();
    _collectionsLoaded = false;
    _knownCollectionIds = const {};
    _readOnlyCollectionIds = const {};
    _collectionOrgById = const {};
  }

  static bool _rustLibInitialized = false;

  /// Initializes the underlying FRB dynamic library safely.
  static Future<void> ensureRustLibInitialized() async {
    if (_rustLibInitialized) return;
    ExternalLibrary? bundled;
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
    final home = Platform.environment['HOME']?.trim();
    if (home != null && home.isNotEmpty) {
      final normalized = home == '/'
          ? ''
          : (home.endsWith('/') ? home.substring(0, home.length - 1) : home);
      return '$normalized/Documents/vault.db';
    }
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
      throw _mapError(err);
    }
  }

  void _scheduleEventReconnect() {
    if (_disposed || _shuttingDown || !_initialized) return;
    if (_eventReconnectTimer != null || _eventSub != null) return;
    final delayMs = (250 << _eventReconnectAttempts.clamp(0, 5)).clamp(250, 8000);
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
            _eventsController.add(_fromFfiEvent(event));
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
      throw _mapError(err);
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
      return _fromFfiAutoTypeStatus(status);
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
        return _fromFfiSessionStatus(status, email: email, serverUrl: serverUrl);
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
          message: 'System authentication unlock is not enabled for this account.',
        );
      }
      final verified = await authenticateBiometrics(
        reason: 'Unlock FreshWarden vault',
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
      throw _mapError(err);
    }
  }

  @override
  Future<SessionStatus> sync() => _guard(() async {
        await ffi_api.syncVault();
        final status = await ffi_api.getStatus();
        return _fromFfiSessionStatus(status, lastSyncUtc: DateTime.now().toUtc());
      });

  @override
  Future<List<VaultItemSummary>> listItems() => _guard(() async {
        final items = await ffi_api.listItems();
        return items.map(_fromFfiSummary).toList(growable: false);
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
        return _fromFfiItem(item);
      });

  @override
  Future<VaultItem> createItem(NewVaultItem item) => _guard(() async {
        final created = await ffi_api.createItem(item: _toFfiNewItem(item));
        _cacheItemMeta(created);
        return _fromFfiItem(created);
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
          fields: item.fields.map(_toFfiCustomField).toList(growable: false),
          attachments: cached?.attachments ?? const [],
          data: _toFfiItemData(item.data),
          profile: cached?.profile ?? const ffi_dto.EncryptionProfileDto.v1(),
          signature:
              cached?.signature ?? const ffi_dto.SignatureStatusDto.missing(),
        );
        final saved = await ffi_api.updateItem(id: id, item: updatedDto);
        _cacheItemMeta(saved);
        return _fromFfiItem(saved);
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
        return _fromFfiItem(moved);
      });

  @override
  Future<void> trashItem(String id) => _guard(() => ffi_api.trashItem(id: id));

  @override
  Future<VaultItem> restoreItem(String id) => _guard(() async {
        final restored = await ffi_api.restoreItem(id: id);
        _cacheItemMeta(restored);
        return _fromFfiItem(restored);
      });

  @override
  Future<void> deleteItem(String id) => _guard(() => ffi_api.deleteItem(id: id));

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
        _collectionsLoaded = true;
        _knownCollectionIds = {for (final c in cols) c.id};
        _readOnlyCollectionIds = {
          for (final c in cols)
            if (c.readOnly) c.id,
        };
        _collectionOrgById = {
          for (final c in cols) c.id: c.organizationId,
        };
        return cols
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
      });

  @override
  Future<List<OrganizationDto>> listOrganizations() => _guard(() async {
        final orgs = await ffi_api.listOrganizations();
        return orgs
            .map(
              (o) => OrganizationDto(
                id: o.id,
                name: o.name,
                profile: _fromFfiProfile(o.profile),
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
        return _fromFfiAttachment(match);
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
        throw _mapError(err);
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
        throw _mapError(err);
      }
    }
    return _guard(() async {
      final cap = await ffi_api.getCombinedBiometricCapability();
      return _fromFfiBiometricCapability(cap);
    });
  }

  @override
  Future<BiometricCapabilityDto> setBiometricEnabled(bool enabled) async {
    final status = await _guard(() => _setBiometricUnlockFn(enabled: enabled));
    final accountId = status.accountId ?? _lastAccountId;
    if (_isMobileMode && accountId != null && accountId.isNotEmpty) {
      if (enabled) {
        final enrolled = await _mobilePlatformHost.enrollBiometricUserKey(
          accountId: accountId,
          reason: 'Enable biometric unlock for FreshWarden',
        );
        if (!enrolled) {
          try {
            await _guard(() => _setBiometricUnlockFn(enabled: false));
          } catch (_) {}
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
        throw _mapError(err);
      }
    }
    if (_isMacOsMode) {
      try {
        return await _macOsBiometricHost.authenticate(
          reason: reason,
          allowDevicePasscode: true,
        );
      } catch (err) {
        throw _mapError(err);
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
          idleTimeoutSecs: BigInt.from(idleTimeoutSecs < 0 ? 0 : idleTimeoutSecs),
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
        await ffi_api.changeMasterPassword(
          currentPassword: currentPassword,
          newPassword: newPassword,
          newHint: newHint,
        );
        _clearSessionCaches();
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
        return _fromFfiDebugLogs(dto);
      });

  @override
  Future<DebugLogsInfo> getDebugLogs({int limit = 200}) => _guard(() async {
        final dto = await ffi_api.getDebugLogs(limit: limit);
        return _fromFfiDebugLogs(dto);
      });

  @override
  Future<DebugLogsInfo> clearDebugLogs() => _guard(() async {
        final dto = await ffi_api.clearDebugLogs();
        return _fromFfiDebugLogs(dto);
      });

  @override
  Future<NativeMessagingStatus> getNativeMessagingStatus() => _guard(() async {
        final dto = ffi_api.getNativeMessagingStatus();
        return _fromFfiNmStatus(dto);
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
        return _fromFfiNmStatus(dto);
      });

  DebugLogsInfo _fromFfiDebugLogs(ffi_dto.DebugLogsDto dto) => DebugLogsInfo(
        debugMode: dto.debugMode,
        logFilePath: dto.logFilePath,
        entries: dto.entries,
      );

  NativeMessagingStatus _fromFfiNmStatus(ffi_dto.NativeMessagingStatusDto dto) =>
      NativeMessagingStatus(
        fwBinaryPath: dto.fwBinaryPath,
        browsers: dto.browsers
            .map(
              (b) => NativeMessagingBrowserStatus(
                browser: b.browser,
                installed: b.installed,
                manifestPath: b.manifestPath,
                hostPath: b.hostPath,
                hostExecutableExists: b.hostExecutableExists,
                allowedIds: b.allowedIds,
              ),
            )
            .toList(growable: false),
      );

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
    if (!_collectionsLoaded || collectionIds.isEmpty) return true;
    return collectionIds.any(
      (id) =>
          !_knownCollectionIds.contains(id) ||
          _readOnlyCollectionIds.contains(id) ||
          _collectionOrgById[id] != organizationId,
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
        ? _fromFfiProfile(status.encryptionProfile!)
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

  VaultItemSummary _fromFfiSummary(ffi_dto.VaultItemSummaryDto s) {
    return VaultItemSummary(
      id: s.id,
      cipherType: switch (s.cipherType) {
        ffi_dto.CipherTypeDto.login => CipherType.login,
        ffi_dto.CipherTypeDto.secureNote => CipherType.secureNote,
        ffi_dto.CipherTypeDto.card => CipherType.card,
        ffi_dto.CipherTypeDto.identity => CipherType.identity,
        ffi_dto.CipherTypeDto.sshKey => CipherType.sshKey,
        ffi_dto.CipherTypeDto.bankAccount => CipherType.bankAccount,
        ffi_dto.CipherTypeDto.driversLicense => CipherType.driversLicense,
        ffi_dto.CipherTypeDto.passport => CipherType.passport,
      },
      name: s.name,
      subtitle: s.subtitle,
      uris: s.uris,
      folderId: s.folderId,
      organizationId: s.organizationId,
      collectionIds: s.collectionIds,
      favorite: s.favorite,
      revisionDate: s.revisionDate,
      deletedDate: s.deletedDate,
      lastUsedUtc: s.lastUsedUtc?.toInt(),
      hasTotp: s.hasTotp,
      hasPasskey: s.hasPasskey,
      profile: _fromFfiProfile(s.profile),
      signature: _fromFfiSignature(s.signature),
      readOnly: _isReadOnly(s.organizationId, s.collectionIds),
    );
  }

  VaultItem _fromFfiItem(ffi_types.VaultItemFfi item) {
    return VaultItem(
      id: item.id,
      name: item.name,
      notes: item.notes,
      folderId: item.folderId,
      organizationId: item.organizationId,
      collectionIds: item.collectionIds,
      favorite: item.favorite,
      reprompt: item.reprompt,
      revisionDate: item.revisionDate,
      deletedDate: item.deletedDate,
      fields: item.fields
          .map(
            (f) => CustomField(
              fieldType: f.fieldType,
              name: f.name,
              value: f.value,
              linkedId: f.linkedId,
            ),
          )
          .toList(growable: false),
      attachments:
          item.attachments.map(_fromFfiAttachment).toList(growable: false),
      data: _fromFfiItemData(item.data),
      profile: _fromFfiProfile(item.profile),
      signature: _fromFfiSignature(item.signature),
      readOnly: _isReadOnly(item.organizationId, item.collectionIds),
    );
  }

  AttachmentMeta _fromFfiAttachment(ffi_types.AttachmentMetaFfi a) {
    return AttachmentMeta(
      id: a.id,
      fileName: a.fileName,
      size: a.size?.toInt(),
      key: a.key,
      profile: _fromFfiProfile(a.profile),
    );
  }

  VaultItemData _fromFfiItemData(ffi_types.VaultItemDataFfi data) =>
      switch (data) {
        ffi_types.VaultItemDataFfi_Login(:final field0) => LoginData(
            username: field0.username,
            password: field0.password,
            totp: field0.totp,
            uris: field0.uris
                .map(
                  (u) => LoginUri(
                    uri: u.uri,
                    matchType: u.matchType == null
                        ? null
                        : _fromFfiUriMatch(u.matchType!),
                  ),
                )
                .toList(growable: false),
            fido2Credentials: field0.fido2Credentials
                .map(
                  (c) => Fido2Credential(
                    credentialId: c.credentialId,
                    keyType: c.keyType,
                    keyAlgorithm: c.keyAlgorithm,
                    keyCurve: c.keyCurve,
                    keyValue: c.keyValue,
                    rpId: c.rpId,
                    rpName: c.rpName,
                    userHandle: c.userHandle,
                    userName: c.userName,
                    userDisplayName: c.userDisplayName,
                    counter: c.counter,
                    discoverable: c.discoverable,
                    creationDate: c.creationDate,
                  ),
                )
                .toList(growable: false),
          ),
        ffi_types.VaultItemDataFfi_SecureNote(:final field0) =>
          SecureNoteData(noteType: field0.noteType),
        ffi_types.VaultItemDataFfi_Card(:final field0) => CardData(
            cardholderName: field0.cardholderName,
            brand: field0.brand,
            number: field0.number,
            expMonth: field0.expMonth,
            expYear: field0.expYear,
            code: field0.code,
          ),
        ffi_types.VaultItemDataFfi_Identity(:final field0) => IdentityData(
            title: field0.title,
            firstName: field0.firstName,
            middleName: field0.middleName,
            lastName: field0.lastName,
            address1: field0.address1,
            address2: field0.address2,
            address3: field0.address3,
            city: field0.city,
            state: field0.state,
            postalCode: field0.postalCode,
            country: field0.country,
            company: field0.company,
            email: field0.email,
            phone: field0.phone,
            ssn: field0.ssn,
            username: field0.username,
            passportNumber: field0.passportNumber,
            licenseNumber: field0.licenseNumber,
          ),
        ffi_types.VaultItemDataFfi_SshKey(:final field0) => SshKeyData(
            privateKey: field0.privateKey,
            publicKey: field0.publicKey,
            keyFingerprint: field0.keyFingerprint,
          ),
        ffi_types.VaultItemDataFfi_BankAccount(:final field0) =>
          BankAccountData(
            bankName: field0.bankName,
            nameOnAccount: field0.nameOnAccount,
            accountType: field0.accountType,
            accountNumber: field0.accountNumber,
            routingNumber: field0.routingNumber,
            branchNumber: field0.branchNumber,
            pin: field0.pin,
            swiftCode: field0.swiftCode,
            iban: field0.iban,
            bankContactPhone: field0.bankContactPhone,
          ),
        ffi_types.VaultItemDataFfi_DriversLicense(:final field0) =>
          DriversLicenseData(
            firstName: field0.firstName,
            middleName: field0.middleName,
            lastName: field0.lastName,
            dateOfBirth: field0.dateOfBirth,
            licenseNumber: field0.licenseNumber,
            issuingCountry: field0.issuingCountry,
            issuingState: field0.issuingState,
            issueDate: field0.issueDate,
            expirationDate: field0.expirationDate,
            issuingAuthority: field0.issuingAuthority,
            licenseClass: field0.licenseClass,
          ),
        ffi_types.VaultItemDataFfi_Passport(:final field0) => PassportData(
            surname: field0.surname,
            givenName: field0.givenName,
            dateOfBirth: field0.dateOfBirth,
            sex: field0.sex,
            birthPlace: field0.birthPlace,
            nationality: field0.nationality,
            issuingCountry: field0.issuingCountry,
            passportNumber: field0.passportNumber,
            passportType: field0.passportType,
            nationalIdentificationNumber: field0.nationalIdentificationNumber,
            issuingAuthority: field0.issuingAuthority,
            issueDate: field0.issueDate,
            expirationDate: field0.expirationDate,
          ),
      };

  ffi_types.NewVaultItemFfi _toFfiNewItem(NewVaultItem item) {
    return ffi_types.NewVaultItemFfi(
      name: item.name,
      notes: item.notes,
      folderId: item.folderId,
      organizationId: item.organizationId,
      collectionIds: item.collectionIds,
      favorite: item.favorite,
      reprompt: item.reprompt,
      fields: item.fields.map(_toFfiCustomField).toList(growable: false),
      data: _toFfiItemData(item.data),
    );
  }

  ffi_types.CustomFieldFfi _toFfiCustomField(CustomField f) {
    return ffi_types.CustomFieldFfi(
      fieldType: f.fieldType,
      name: f.name,
      value: f.value,
      linkedId: f.linkedId,
    );
  }

  ffi_types.VaultItemDataFfi _toFfiItemData(VaultItemData data) =>
      switch (data) {
        LoginData() => ffi_types.VaultItemDataFfi.login(
            ffi_types.LoginDataFfi(
              username: data.username,
              password: data.password,
              totp: data.totp,
              uris: data.uris
                  .map(
                    (u) => ffi_dto.LoginUriDto(
                      uri: u.uri,
                      matchType: u.matchType == null
                          ? null
                          : _toFfiUriMatch(u.matchType!),
                    ),
                  )
                  .toList(growable: false),
              fido2Credentials: data.fido2Credentials
                  .map(
                    (c) => ffi_types.Fido2CredentialFfi(
                      credentialId: c.credentialId,
                      keyType: c.keyType,
                      keyAlgorithm: c.keyAlgorithm,
                      keyCurve: c.keyCurve,
                      keyValue: c.keyValue,
                      rpId: c.rpId,
                      rpName: c.rpName,
                      userHandle: c.userHandle,
                      userName: c.userName,
                      userDisplayName: c.userDisplayName,
                      counter: c.counter,
                      discoverable: c.discoverable,
                      creationDate: c.creationDate,
                    ),
                  )
                  .toList(growable: false),
            ),
          ),
        SecureNoteData() => ffi_types.VaultItemDataFfi.secureNote(
            ffi_dto.SecureNoteDataDto(noteType: data.noteType),
          ),
        CardData() => ffi_types.VaultItemDataFfi.card(
            ffi_types.CardDataFfi(
              cardholderName: data.cardholderName,
              brand: data.brand,
              number: data.number,
              expMonth: data.expMonth,
              expYear: data.expYear,
              code: data.code,
            ),
          ),
        IdentityData() => ffi_types.VaultItemDataFfi.identity(
            ffi_types.IdentityDataFfi(
              title: data.title,
              firstName: data.firstName,
              middleName: data.middleName,
              lastName: data.lastName,
              address1: data.address1,
              address2: data.address2,
              address3: data.address3,
              city: data.city,
              state: data.state,
              postalCode: data.postalCode,
              country: data.country,
              company: data.company,
              email: data.email,
              phone: data.phone,
              ssn: data.ssn,
              username: data.username,
              passportNumber: data.passportNumber,
              licenseNumber: data.licenseNumber,
            ),
          ),
        SshKeyData() => ffi_types.VaultItemDataFfi.sshKey(
            ffi_types.SshKeyDataFfi(
              privateKey: data.privateKey,
              publicKey: data.publicKey,
              keyFingerprint: data.keyFingerprint,
            ),
          ),
        BankAccountData() => ffi_types.VaultItemDataFfi.bankAccount(
            ffi_types.BankAccountDataFfi(
              bankName: data.bankName,
              nameOnAccount: data.nameOnAccount,
              accountType: data.accountType,
              accountNumber: data.accountNumber,
              routingNumber: data.routingNumber,
              branchNumber: data.branchNumber,
              pin: data.pin,
              swiftCode: data.swiftCode,
              iban: data.iban,
              bankContactPhone: data.bankContactPhone,
            ),
          ),
        DriversLicenseData() => ffi_types.VaultItemDataFfi.driversLicense(
            ffi_types.DriversLicenseDataFfi(
              firstName: data.firstName,
              middleName: data.middleName,
              lastName: data.lastName,
              dateOfBirth: data.dateOfBirth,
              licenseNumber: data.licenseNumber,
              issuingCountry: data.issuingCountry,
              issuingState: data.issuingState,
              issueDate: data.issueDate,
              expirationDate: data.expirationDate,
              issuingAuthority: data.issuingAuthority,
              licenseClass: data.licenseClass,
            ),
          ),
        PassportData() => ffi_types.VaultItemDataFfi.passport(
            ffi_types.PassportDataFfi(
              surname: data.surname,
              givenName: data.givenName,
              dateOfBirth: data.dateOfBirth,
              sex: data.sex,
              birthPlace: data.birthPlace,
              nationality: data.nationality,
              issuingCountry: data.issuingCountry,
              passportNumber: data.passportNumber,
              passportType: data.passportType,
              nationalIdentificationNumber: data.nationalIdentificationNumber,
              issuingAuthority: data.issuingAuthority,
              issueDate: data.issueDate,
              expirationDate: data.expirationDate,
            ),
          ),
      };

  static EncryptionProfile _fromFfiProfile(ffi_dto.EncryptionProfileDto p) =>
      switch (p) {
        ffi_dto.EncryptionProfileDto_V1() => EncryptionProfile.v1,
        ffi_dto.EncryptionProfileDto_V2() => EncryptionProfile.v2,
        ffi_dto.EncryptionProfileDto_Unknown() => EncryptionProfile.unknown,
      };

  static SignatureStatus _fromFfiSignature(ffi_dto.SignatureStatusDto s) =>
      switch (s) {
        ffi_dto.SignatureStatusDto_Verified() => SignatureStatus.verified,
        ffi_dto.SignatureStatusDto_Missing() => SignatureStatus.missing,
        ffi_dto.SignatureStatusDto_Invalid() => SignatureStatus.invalid,
      };

  static UriMatchType _fromFfiUriMatch(ffi_dto.UriMatchTypeDto m) =>
      switch (m) {
        ffi_dto.UriMatchTypeDto.baseDomain => UriMatchType.baseDomain,
        ffi_dto.UriMatchTypeDto.host => UriMatchType.host,
        ffi_dto.UriMatchTypeDto.startsWith => UriMatchType.startsWith,
        ffi_dto.UriMatchTypeDto.exact => UriMatchType.exact,
        ffi_dto.UriMatchTypeDto.regex => UriMatchType.regex,
        ffi_dto.UriMatchTypeDto.never => UriMatchType.never,
      };

  static ffi_dto.UriMatchTypeDto _toFfiUriMatch(UriMatchType m) => switch (m) {
        UriMatchType.baseDomain => ffi_dto.UriMatchTypeDto.baseDomain,
        UriMatchType.host => ffi_dto.UriMatchTypeDto.host,
        UriMatchType.startsWith => ffi_dto.UriMatchTypeDto.startsWith,
        UriMatchType.exact => ffi_dto.UriMatchTypeDto.exact,
        UriMatchType.regex => ffi_dto.UriMatchTypeDto.regex,
        UriMatchType.never => ffi_dto.UriMatchTypeDto.never,
      };

  static BiometricCapabilityDto _fromFfiBiometricCapability(
    ffi_bio.BiometricCapability cap,
  ) =>
      BiometricCapabilityDto(
        available: cap.available,
        enabledByUser: cap.enabledByUser,
        assurance: switch (cap.assurance) {
          ffi_bio.BiometricAssurance.hardwareBound =>
            BiometricAssurance.hardwareBound,
          ffi_bio.BiometricAssurance.softwareGated =>
            BiometricAssurance.softwareGated,
          ffi_bio.BiometricAssurance.unavailable =>
            BiometricAssurance.unavailable,
        },
        notice: cap.notice,
      );

  static AutoTypeStatusInfo _fromFfiAutoTypeStatus(
    ffi_autotype.AutoTypeStatus status,
  ) =>
      AutoTypeStatusInfo(
        available: status.available,
        session: status.session,
        notice: status.notice,
      );

  static VaultUiEvent _fromFfiEvent(ffi_events.VaultUiEvent event) =>
      switch (event) {
        ffi_events.VaultUiEvent_Locked() => const VaultUiEvent.locked(),
        ffi_events.VaultUiEvent_Unlocked() => const VaultUiEvent.unlocked(),
        ffi_events.VaultUiEvent_SyncCompleted() =>
          const VaultUiEvent.syncCompleted(),
        ffi_events.VaultUiEvent_ItemUsed(:final id, :final lastUsedUtc) =>
          VaultUiEvent.itemUsed(
            id: id,
            lastUsedUtc: lastUsedUtc.toInt(),
          ),
        ffi_events.VaultUiEvent_DesktopEditRequested(:final draftJson) =>
          VaultUiEvent.desktopEditRequested(draftJson),
        ffi_events.VaultUiEvent_SshApprovalRequested(
          :final requestId,
          :final keyName,
          :final host,
        ) =>
          VaultUiEvent.sshApprovalRequested(
            requestId: requestId,
            keyName: keyName,
            host: host,
          ),
        ffi_events.VaultUiEvent_PasskeyUvRequested(
          :final requestId,
          :final rpId,
          :final origin,
          :final action,
          :final userName,
          :final persistMode,
          :final targetItemName,
          :final uvRequired,
        ) =>
          VaultUiEvent.passkeyUvRequested(
            requestId: requestId,
            rpId: rpId,
            origin: origin,
            action: action,
            userName: userName,
            persistMode: persistMode,
            targetItemName: targetItemName,
            uvRequired: uvRequired,
          ),
        ffi_events.VaultUiEvent_DesktopUnlockRequested(:final reason) =>
          VaultUiEvent.desktopUnlockRequested(reason: reason),
        ffi_events.VaultUiEvent_Disconnected() =>
          const VaultUiEvent.disconnected(),
      };

  static FreshWardenException _mapError(Object err) {
    if (err is FreshWardenException) return err;
    if (err is ffi_dto.FrbError) {
      return switch (err) {
        ffi_dto.FrbError_Locked(:final message) => FreshWardenException(
            code: FreshWardenErrorCode.locked,
            message: message,
          ),
        ffi_dto.FrbError_NetworkRequired(:final message) =>
          FreshWardenException(
            code: FreshWardenErrorCode.networkRequired,
            message: message,
          ),
        ffi_dto.FrbError_DowngradeConfirmationRequired(
          :final message,
          :final downgradeFrom,
          :final downgradeTo,
        ) =>
          FreshWardenException(
            code: FreshWardenErrorCode.downgradeConfirmationRequired,
            message: message,
            downgradeFrom:
                downgradeFrom == null ? null : _fromFfiProfile(downgradeFrom),
            downgradeTo:
                downgradeTo == null ? null : _fromFfiProfile(downgradeTo),
          ),
        ffi_dto.FrbError_ReadOnlyCollection(:final message) =>
          FreshWardenException(
            code: FreshWardenErrorCode.readOnlyCollection,
            message: message,
          ),
        ffi_dto.FrbError_SignatureInvalid(:final message) =>
          FreshWardenException(
            code: FreshWardenErrorCode.signatureInvalid,
            message: message,
          ),
        ffi_dto.FrbError_TwoFactorRequired(:final message) =>
          FreshWardenException(
            code: FreshWardenErrorCode.twoFactorRequired,
            message: message,
            twoFactorProviders: parseTwoFactorProvidersFromMessage(message),
          ),
        ffi_dto.FrbError_NewDeviceVerificationRequired(:final message) =>
          FreshWardenException(
            code: FreshWardenErrorCode.newDeviceVerificationRequired,
            message: message,
          ),
        ffi_dto.FrbError_Unauthorized(:final message) => FreshWardenException(
            code: FreshWardenErrorCode.unauthorized,
            message: message,
          ),
        ffi_dto.FrbError_VersionMismatch(:final message) =>
          FreshWardenException(
            code: FreshWardenErrorCode.versionMismatch,
            message: message,
          ),
        ffi_dto.FrbError_PlatformUnavailable(:final message) =>
          FreshWardenException(
            code: FreshWardenErrorCode.platformUnavailable,
            message: message,
          ),
        ffi_dto.FrbError_InvalidInput(:final message) => FreshWardenException(
            code: FreshWardenErrorCode.invalidInput,
            message: message,
          ),
        ffi_dto.FrbError_NotFound(:final message) => FreshWardenException(
            code: FreshWardenErrorCode.notFound,
            message: message,
          ),
        ffi_dto.FrbError_Conflict(:final message) => FreshWardenException(
            code: FreshWardenErrorCode.conflict,
            message: message,
          ),
        ffi_dto.FrbError_Internal(:final message) => FreshWardenException(
            code: FreshWardenErrorCode.internal,
            message: message,
          ),
      };
    }
    if (err is AnyhowException) {
      return FreshWardenException(
        code: FreshWardenErrorCode.internal,
        message: err.message,
      );
    }
    if (err is FrbException) {
      return FreshWardenException(
        code: FreshWardenErrorCode.internal,
        message: err.toString(),
      );
    }
    return FreshWardenException(
      code: FreshWardenErrorCode.platformUnavailable,
      message: err.toString(),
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

/// Parses Bitwarden 2FA provider identifiers from `fw-agent`/`fw-frb` error messages.
///
/// Expected formats include `providers: Authenticator (0), Email (1)` or bare provider names.
@visibleForTesting
List<TwoFactorProvider> parseTwoFactorProvidersFromMessage(String message) {
  final idx = message.toLowerCase().indexOf('providers:');
  if (idx == -1) return const [];
  final rawList = message.substring(idx + 'providers:'.length);
  final result = <TwoFactorProvider>[];
  for (final token in rawList.split(',')) {
    final trimmed = token.trim().toLowerCase();
    if (trimmed.isEmpty) continue;
    TwoFactorProvider? matched;
    if (trimmed.startsWith('authenticator') || trimmed.contains('(0)')) {
      matched = TwoFactorProvider.authenticator;
    } else if (trimmed.startsWith('email') || trimmed.contains('(1)')) {
      matched = TwoFactorProvider.email;
    } else if (trimmed.startsWith('organizationduo') ||
        trimmed.startsWith('organization_duo') ||
        trimmed.contains('(6)')) {
      matched = TwoFactorProvider.organizationDuo;
    } else if (trimmed.startsWith('duo') || trimmed.contains('(2)')) {
      matched = TwoFactorProvider.duo;
    } else if (trimmed.startsWith('yubikey') || trimmed.contains('(3)')) {
      matched = TwoFactorProvider.yubiKey;
    } else if (trimmed.startsWith('u2f') || trimmed.contains('(4)')) {
      matched = TwoFactorProvider.u2f;
    } else if (trimmed.startsWith('remember') || trimmed.contains('(5)')) {
      matched = TwoFactorProvider.remember;
    } else if (trimmed.startsWith('webauthn') || trimmed.contains('(7)')) {
      matched = TwoFactorProvider.webAuthn;
    }
    if (matched != null && !result.contains(matched)) {
      result.add(matched);
    }
  }
  return result;
}
