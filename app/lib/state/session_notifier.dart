import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../bridge/bridge.dart';
import '../bridge/models.dart';
import '../features/mobile/mobile_platform_channel.dart';
import 'debug_log.dart';
import 'providers.dart';

@immutable
class SessionState {
  const SessionState({
    this.authState = SessionAuthState.loggedOut,
    this.accountId,
    this.email,
    this.serverUrl,
    this.online = true,
    this.isBusy = false,
    this.biometricCapability,
    this.lastSyncUtc,
    this.encryptionProfile = EncryptionProfile.v1,
    this.error,
    this.pendingDesktopEditDraftJson,
    this.pendingSshApproval,
    this.pendingPasskeyUv,
    this.pendingDesktopUnlockReason,
    this.desktopUnlockRequestSeq = 0,
    this.suppressAutoPromptOnLock = false,
    this.systemAuthPromptForce = false,
    this.systemAuthPromptSeq = 0,
  });

  final SessionAuthState authState;
  final String? accountId;
  final String? email;
  final String? serverUrl;
  final bool online;
  final bool isBusy;
  final BiometricCapabilityDto? biometricCapability;
  final DateTime? lastSyncUtc;
  final EncryptionProfile encryptionProfile;
  final FreshWardenException? error;
  final String? pendingDesktopEditDraftJson;
  final SshApprovalRequestedEvent? pendingSshApproval;
  final PasskeyUvRequestedEvent? pendingPasskeyUv;
  final String? pendingDesktopUnlockReason;
  final int desktopUnlockRequestSeq;
  final bool suppressAutoPromptOnLock;
  final bool systemAuthPromptForce;
  final int systemAuthPromptSeq;

  bool get isUnlocked => authState == SessionAuthState.unlocked;
  bool get isLocked => authState == SessionAuthState.locked;
  bool get isLoggedOut => authState == SessionAuthState.loggedOut;

  SessionState copyWith({
    SessionAuthState? authState,
    String? accountId,
    bool clearAccountId = false,
    String? email,
    bool clearEmail = false,
    String? serverUrl,
    bool clearServerUrl = false,
    bool? online,
    bool? isBusy,
    BiometricCapabilityDto? biometricCapability,
    bool clearBiometricCapability = false,
    DateTime? lastSyncUtc,
    bool clearLastSyncUtc = false,
    EncryptionProfile? encryptionProfile,
    FreshWardenException? error,
    bool clearError = false,
    String? pendingDesktopEditDraftJson,
    bool clearPendingDesktopEdit = false,
    SshApprovalRequestedEvent? pendingSshApproval,
    bool clearPendingSshApproval = false,
    PasskeyUvRequestedEvent? pendingPasskeyUv,
    bool clearPendingPasskeyUv = false,
    String? pendingDesktopUnlockReason,
    bool clearPendingDesktopUnlockReason = false,
    int? desktopUnlockRequestSeq,
    bool? suppressAutoPromptOnLock,
    bool? systemAuthPromptForce,
    int? systemAuthPromptSeq,
  }) {
    return SessionState(
      authState: authState ?? this.authState,
      accountId: clearAccountId ? null : (accountId ?? this.accountId),
      email: clearEmail ? null : (email ?? this.email),
      serverUrl: clearServerUrl ? null : (serverUrl ?? this.serverUrl),
      online: online ?? this.online,
      isBusy: isBusy ?? this.isBusy,
      biometricCapability: clearBiometricCapability
          ? null
          : (biometricCapability ?? this.biometricCapability),
      lastSyncUtc: clearLastSyncUtc ? null : (lastSyncUtc ?? this.lastSyncUtc),
      encryptionProfile: encryptionProfile ?? this.encryptionProfile,
      error: clearError ? null : (error ?? this.error),
      pendingDesktopEditDraftJson: clearPendingDesktopEdit
          ? null
          : (pendingDesktopEditDraftJson ?? this.pendingDesktopEditDraftJson),
      pendingSshApproval: clearPendingSshApproval
          ? null
          : (pendingSshApproval ?? this.pendingSshApproval),
      pendingPasskeyUv: clearPendingPasskeyUv
          ? null
          : (pendingPasskeyUv ?? this.pendingPasskeyUv),
      pendingDesktopUnlockReason: clearPendingDesktopUnlockReason
          ? null
          : (pendingDesktopUnlockReason ?? this.pendingDesktopUnlockReason),
      desktopUnlockRequestSeq:
          desktopUnlockRequestSeq ?? this.desktopUnlockRequestSeq,
      suppressAutoPromptOnLock:
          suppressAutoPromptOnLock ?? this.suppressAutoPromptOnLock,
      systemAuthPromptForce:
          systemAuthPromptForce ?? this.systemAuthPromptForce,
      systemAuthPromptSeq: systemAuthPromptSeq ?? this.systemAuthPromptSeq,
    );
  }
}

class SessionNotifier extends Notifier<SessionState> {
  StreamSubscription<VaultUiEvent>? _eventSub;
  bool _disposed = false;
  int _epoch = 0;
  int _stateActionSeq = 0;

  FreshWardenBridge get _bridge => ref.read(bridgeProvider);

  @override
  SessionState build() {
    _disposed = false;
    _epoch++;
    final bridge = ref.watch(bridgeProvider);
    _eventSub?.cancel();
    _eventSub = bridge.events.listen(_handleUiEvent);
    ref.onDispose(() {
      _disposed = true;
      _eventSub?.cancel();
      _eventSub = null;
    });
    return const SessionState();
  }

  void _handleUiEvent(VaultUiEvent event) {
    if (_disposed) return;
    switch (event) {
      case VaultLockedEvent():
        // Security invariant: wipe all decrypted vault state in memory on lock.
        _epoch++;
        ref.read(vaultProvider.notifier).clear();
        state = state.copyWith(
          authState: state.isLoggedOut
              ? SessionAuthState.loggedOut
              : SessionAuthState.locked,
          isBusy: false,
          clearError: true,
          clearPendingDesktopEdit: true,
          clearPendingSshApproval: true,
          clearPendingPasskeyUv: true,
        );
      case VaultUnlockedEvent():
        if (!state.isLoggedOut) {
          _stateActionSeq++;
          final shouldHydrate = !state.isUnlocked && !state.isBusy;
          state = state.copyWith(
            authState: SessionAuthState.unlocked,
            clearPendingDesktopUnlockReason: true,
            suppressAutoPromptOnLock: false,
            systemAuthPromptForce: false,
            clearError: true,
          );
          if (shouldHydrate) {
            unawaited(_hydrateExternalUnlock());
          }
        }
      case VaultSyncCompletedEvent():
        if (state.isUnlocked) {
          unawaited(refreshStatus());
          unawaited(ref.read(vaultProvider.notifier).loadAll());
        }
      case VaultItemUsedEvent(:final id, :final lastUsedUtc):
        if (state.isUnlocked) {
          ref.read(vaultProvider.notifier).applyItemUsed(id, lastUsedUtc);
        }
      case DesktopEditRequestedEvent(:final draftJson):
        if (state.isUnlocked) {
          state = state.copyWith(pendingDesktopEditDraftJson: draftJson);
        }
      case SshApprovalRequestedEvent():
        if (state.isUnlocked) {
          state = state.copyWith(pendingSshApproval: event);
        }
      case PasskeyUvRequestedEvent():
        if (state.isUnlocked) {
          state = state.copyWith(pendingPasskeyUv: event);
        }
      case PasskeyUvCancelledEvent(:final requestId):
        if (state.pendingPasskeyUv?.requestId == requestId) {
          state = state.copyWith(clearPendingPasskeyUv: true);
        }
      case DesktopUnlockRequestedEvent(:final reason):
        _stateActionSeq++;
        state = state.copyWith(
          pendingDesktopUnlockReason: reason,
          desktopUnlockRequestSeq: state.desktopUnlockRequestSeq + 1,
        );
      case VaultDisconnectedEvent():
        state = state.copyWith(online: false);
    }
  }

  Future<void> initialize() async {
    final startEpoch = _epoch;
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      final status = await _bridge.getStatus();
      if (_disposed || _epoch != startEpoch) return;
      final bio = await _safeGetBiometricCapability();
      if (_disposed || _epoch != startEpoch) return;
      _applyStatus(status, biometricCapability: bio);
      if (status.isUnlocked) {
        await ref.read(vaultProvider.notifier).loadAll();
      } else {
        ref.read(vaultProvider.notifier).clear();
      }
    } on FreshWardenException catch (e) {
      if (!_disposed && _epoch == startEpoch) {
        state = state.copyWith(isBusy: false, error: e);
      }
    }
  }

  Future<void> refreshStatus() async {
    final startEpoch = _epoch;
    try {
      final status = await _bridge.getStatus();
      if (_disposed || _epoch != startEpoch) return;
      _applyStatus(status);
    } on FreshWardenException catch (e) {
      if (!_disposed && _epoch == startEpoch) {
        state = state.copyWith(error: e);
      }
    }
  }

  Future<void> _hydrateExternalUnlock() async {
    final startEpoch = _epoch;
    await refreshStatus();
    if (_disposed || _epoch != startEpoch || !state.isUnlocked) return;
    await refreshBiometricCapability();
    if (_disposed || _epoch != startEpoch || !state.isUnlocked) return;
    await ref.read(vaultProvider.notifier).loadAll();
  }

  Future<void> loginPassword({
    required String serverUrl,
    String? customCaPem,
    required String email,
    required String password,
    TwoFactorSubmission? twoFactor,
    String? newDeviceOtp,
  }) async {
    _stateActionSeq++;
    final startEpoch = _epoch;
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      final status = await _bridge.loginPassword(
        serverUrl: serverUrl,
        customCaPem: customCaPem,
        email: email,
        password: password,
        twoFactor: twoFactor,
        newDeviceOtp: newDeviceOtp,
      );
      if (_disposed || _epoch != startEpoch) return;
      final bio = await _safeGetBiometricCapability();
      if (_disposed || _epoch != startEpoch) return;
      _applyStatus(status, biometricCapability: bio);
      await ref.read(vaultProvider.notifier).loadAll();
    } on FreshWardenException catch (e) {
      if (!_disposed && _epoch == startEpoch) {
        state = state.copyWith(isBusy: false, error: e);
      }
      rethrow;
    }
  }

  Future<void> loginApiKey({
    required String serverUrl,
    String? customCaPem,
    required String clientId,
    required String clientSecret,
  }) async {
    _stateActionSeq++;
    final startEpoch = _epoch;
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      final status = await _bridge.loginApiKey(
        serverUrl: serverUrl,
        customCaPem: customCaPem,
        clientId: clientId,
        clientSecret: clientSecret,
      );
      if (_disposed || _epoch != startEpoch) return;
      final bio = await _safeGetBiometricCapability();
      if (_disposed || _epoch != startEpoch) return;
      _applyStatus(status, biometricCapability: bio);
      if (status.isUnlocked) {
        await ref.read(vaultProvider.notifier).loadAll();
      } else {
        ref.read(vaultProvider.notifier).clear();
      }
    } on FreshWardenException catch (e) {
      if (!_disposed && _epoch == startEpoch) {
        state = state.copyWith(isBusy: false, error: e);
      }
      rethrow;
    }
  }

  Future<void> unlockWithPassword({
    required String accountId,
    required String password,
  }) async {
    _stateActionSeq++;
    final startEpoch = _epoch;
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      final status = await _bridge.unlockWithPassword(
        accountId: accountId,
        password: password,
      );
      if (_disposed || _epoch != startEpoch) return;
      final bio = await _safeGetBiometricCapability();
      if (_disposed || _epoch != startEpoch) return;
      _applyStatus(status, biometricCapability: bio);
      await ref.read(vaultProvider.notifier).loadAll();
    } on FreshWardenException catch (e) {
      if (!_disposed && _epoch == startEpoch) {
        if (state.isUnlocked) {
          state = state.copyWith(isBusy: false, clearError: true);
          await _hydrateExternalUnlock();
        } else {
          state = state.copyWith(isBusy: false, error: e);
        }
      }
      rethrow;
    }
  }

  Future<void> unlockWithBiometrics({required String accountId}) async {
    _stateActionSeq++;
    final startEpoch = _epoch;
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      final status = await _bridge.unlockWithBiometrics(accountId: accountId);
      if (_disposed || _epoch != startEpoch) return;
      final cachedBio = state.biometricCapability;
      final bio = (cachedBio != null &&
              cachedBio.available &&
              cachedBio.enabledByUser)
          ? cachedBio
          : await _safeGetBiometricCapability();
      if (_disposed || _epoch != startEpoch) return;
      _applyStatus(status, biometricCapability: bio);
      await ref.read(vaultProvider.notifier).loadAll();
      if (!_disposed &&
          _epoch == startEpoch &&
          state.isUnlocked &&
          !status.online) {
        unawaited(_reconnectOnlineSilently(startEpoch));
      }
    } on FreshWardenException catch (e) {
      if (!_disposed && _epoch == startEpoch) {
        if (state.isUnlocked) {
          state = state.copyWith(isBusy: false, clearError: true);
          await _hydrateExternalUnlock();
        } else {
          state = state.copyWith(isBusy: false, error: e);
        }
      }
      rethrow;
    }
  }

  Future<void> _reconnectOnlineSilently(int startEpoch) async {
    try {
      await _bridge.sync();
    } catch (_) {
      // Stay quietly in offline read-only mode when server/network is unreachable.
      return;
    }
    if (_disposed || _epoch != startEpoch || !state.isUnlocked) return;
    if (!state.online) {
      await refreshStatus();
      if (_disposed || _epoch != startEpoch || !state.isUnlocked) return;
      await ref.read(vaultProvider.notifier).loadAll();
    }
  }

  Future<void> lock({bool manual = false}) async {
    final actionSeq = ++_stateActionSeq;
    _epoch++;
    ref.read(vaultProvider.notifier).clear();
    state = state.copyWith(
      authState: state.isLoggedOut
          ? SessionAuthState.loggedOut
          : SessionAuthState.locked,
      isBusy: false,
      suppressAutoPromptOnLock: manual,
      systemAuthPromptForce: false,
      clearError: true,
      clearPendingDesktopEdit: true,
      clearPendingSshApproval: true,
      clearPendingPasskeyUv: true,
    );
    try {
      await _bridge.lock();
    } catch (_) {
      // Fail-closed: vault state is already cleared and locked locally even if IPC fails.
    } finally {
      if (!_disposed &&
          !state.isUnlocked &&
          !state.isBusy &&
          _stateActionSeq == actionSeq) {
        ref.read(vaultProvider.notifier).clear();
        state = state.copyWith(
          authState: state.isLoggedOut
              ? SessionAuthState.loggedOut
              : SessionAuthState.locked,
          isBusy: false,
          suppressAutoPromptOnLock: manual,
          systemAuthPromptForce: false,
          clearError: true,
          clearPendingDesktopEdit: true,
          clearPendingSshApproval: true,
          clearPendingPasskeyUv: true,
        );
      }
    }
  }

  /// Signals [LockScreen] to trigger one OS system authentication prompt when
  /// opted in (on foreground resume or explicit external unlock request).
  void requestSystemAuthAutoPrompt({bool force = false}) {
    if (_disposed || !state.isLocked) return;
    _stateActionSeq++;
    state = state.copyWith(
      suppressAutoPromptOnLock: false,
      systemAuthPromptForce: force,
      systemAuthPromptSeq: state.systemAuthPromptSeq + 1,
    );
  }

  Future<void> changeMasterPassword({
    required String currentPassword,
    required String newPassword,
    String? newHint,
  }) async {
    _stateActionSeq++;
    state = state.copyWith(suppressAutoPromptOnLock: true);
    try {
      await _bridge.changeMasterPassword(
        currentPassword: currentPassword,
        newPassword: newPassword,
        newHint: newHint,
      );
    } catch (_) {
      if (!_disposed && state.isUnlocked) {
        state = state.copyWith(suppressAutoPromptOnLock: false);
      }
      rethrow;
    }
    if (_disposed) return;
    _stateActionSeq++;
    _epoch++;
    ref.read(vaultProvider.notifier).clear();
    ref.read(settingsProvider.notifier).resetBiometricUnlockEnabled();
    state = state.copyWith(
      authState: state.isLoggedOut
          ? SessionAuthState.loggedOut
          : SessionAuthState.locked,
      isBusy: false,
      clearBiometricCapability: true,
      suppressAutoPromptOnLock: true,
      systemAuthPromptForce: false,
      clearError: true,
      clearPendingDesktopEdit: true,
      clearPendingSshApproval: true,
      clearPendingPasskeyUv: true,
    );
    await refreshStatus();
  }

  Future<void> deleteAccount({
    required String masterPassword,
  }) async {
    _stateActionSeq++;
    state = state.copyWith(suppressAutoPromptOnLock: true);
    try {
      await _bridge.deleteAccount(masterPassword: masterPassword);
    } catch (_) {
      if (!_disposed && state.isUnlocked) {
        state = state.copyWith(suppressAutoPromptOnLock: false);
      }
      rethrow;
    }
    if (_disposed) return;
    _stateActionSeq++;
    _epoch++;
    ref.read(vaultProvider.notifier).clear();
    ref.read(settingsProvider.notifier).resetBiometricUnlockEnabled();
    state = const SessionState(authState: SessionAuthState.loggedOut);
    await refreshStatus();
  }

  Future<void> logout() async {
    final actionSeq = ++_stateActionSeq;
    final prevAccountId = state.accountId;
    _epoch++;
    ref.read(vaultProvider.notifier).clear();
    ref.read(settingsProvider.notifier).resetBiometricUnlockEnabled();
    state = const SessionState(authState: SessionAuthState.loggedOut);
    try {
      await _bridge.logout();
    } catch (_) {
      // Fail-closed: keep local session logged out even if IPC fails.
    } finally {
      if (isMobilePlatform &&
          prevAccountId != null &&
          prevAccountId.isNotEmpty) {
        try {
          await ref
              .read(mobilePlatformHostProvider)
              .clearBiometricUserKey(accountId: prevAccountId);
        } catch (_) {}
      }
      if (!_disposed &&
          state.isLoggedOut &&
          !state.isBusy &&
          _stateActionSeq == actionSeq) {
        ref.read(vaultProvider.notifier).clear();
        ref.read(settingsProvider.notifier).resetBiometricUnlockEnabled();
        state = const SessionState(authState: SessionAuthState.loggedOut);
      }
    }
  }

  Future<void> sync() async {
    final startEpoch = _epoch;
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      final status = await _bridge.sync();
      if (_disposed || _epoch != startEpoch) return;
      _applyStatus(status);
      await ref.read(vaultProvider.notifier).loadAll();
    } on FreshWardenException catch (e) {
      if (_disposed || _epoch != startEpoch) return;
      if (e.code == FreshWardenErrorCode.networkRequired) {
        state = state.copyWith(
          online: false,
          isBusy: false,
          error: e,
        );
        return;
      }
      state = state.copyWith(isBusy: false, error: e);
      rethrow;
    }
  }

  Future<void> refreshBiometricCapability() async {
    final startEpoch = _epoch;
    final bio = await _safeGetBiometricCapability();
    if (!_disposed && _epoch == startEpoch && bio != null) {
      state = state.copyWith(biometricCapability: bio);
    }
  }

  void consumePendingDesktopEdit() {
    state = state.copyWith(clearPendingDesktopEdit: true);
  }

  void consumePendingSshApproval() {
    state = state.copyWith(clearPendingSshApproval: true);
  }

  void consumePendingPasskeyUv() {
    state = state.copyWith(clearPendingPasskeyUv: true);
  }

  void consumePendingDesktopUnlockReason() {
    state = state.copyWith(clearPendingDesktopUnlockReason: true);
  }

  void clearError() {
    state = state.copyWith(clearError: true);
  }

  void _applyStatus(
    SessionStatus status, {
    BiometricCapabilityDto? biometricCapability,
  }) {
    final accountChanged =
        state.accountId != null && status.accountId != state.accountId;
    final clearIdentity =
        status.authState == SessionAuthState.loggedOut || accountChanged;
    final shouldClearSecrets = !status.isUnlocked || accountChanged;

    if (shouldClearSecrets) {
      ref.read(vaultProvider.notifier).clear();
    }
    if (clearIdentity) {
      ref.read(settingsProvider.notifier).resetBiometricUnlockEnabled();
    }

    state = state.copyWith(
      authState: status.authState,
      accountId: status.accountId,
      clearAccountId: status.accountId == null,
      email: status.email,
      clearEmail: clearIdentity && status.email == null,
      serverUrl: status.serverUrl,
      clearServerUrl: clearIdentity && status.serverUrl == null,
      online: status.online,
      isBusy: false,
      biometricCapability: biometricCapability,
      clearBiometricCapability: biometricCapability == null && clearIdentity,
      lastSyncUtc: status.lastSyncUtc,
      clearLastSyncUtc: clearIdentity && status.lastSyncUtc == null,
      encryptionProfile: status.encryptionProfile,
      clearPendingDesktopEdit: shouldClearSecrets,
      clearPendingSshApproval: shouldClearSecrets,
      clearPendingPasskeyUv: shouldClearSecrets,
      clearPendingDesktopUnlockReason: status.isUnlocked || clearIdentity,
      suppressAutoPromptOnLock: (status.isUnlocked ||
              status.authState == SessionAuthState.loggedOut)
          ? false
          : state.suppressAutoPromptOnLock,
      systemAuthPromptForce: (status.isUnlocked ||
              status.authState == SessionAuthState.loggedOut)
          ? false
          : state.systemAuthPromptForce,
      clearError: true,
    );
    AppDebugLog.record(
      'session',
      'authState=${status.authState.name} online=${status.online} account=${status.accountId ?? "-"}',
      isDebug: true,
    );
  }

  Future<BiometricCapabilityDto?> _safeGetBiometricCapability() async {
    try {
      return await _bridge.getBiometricCapability();
    } on FreshWardenException {
      return null;
    }
  }
}
