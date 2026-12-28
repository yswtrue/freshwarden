import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../bridge/bridge.dart';
import '../bridge/frb_bridge.dart';
import '../bridge/models.dart';
import '../features/desktop/desktop_notification.dart';
import '../features/mobile/mobile_platform_channel.dart';
import 'session_notifier.dart';
import 'settings_notifier.dart';
import 'vault_filtering.dart';
import 'vault_notifier.dart';

export 'vault_filtering.dart' show VaultSidebarCounts, filterAndRankItems;

/// Provides the active [FreshWardenBridge] implementation.
///
/// Defaults to [FrbFreshWardenBridge] in production and is overridden with
/// [FakeFreshWardenBridge] in widget/unit tests.
final bridgeProvider = Provider<FreshWardenBridge>((ref) {
  final mobilePlatformHost = ref.watch(mobilePlatformHostProvider);
  final bridge = FrbFreshWardenBridge(
    mobilePlatformHost: mobilePlatformHost,
  );
  ref.onDispose(bridge.dispose);
  return bridge;
});

/// Manages authentication, lock/unlock lifecycle, online/offline status, and agent events.
final sessionProvider = NotifierProvider<SessionNotifier, SessionState>(
  SessionNotifier.new,
);

/// Manages decrypted vault summaries, selected item details, filters, folders, and orgs.
final vaultProvider = NotifierProvider<VaultNotifier, VaultState>(
  VaultNotifier.new,
);

/// Derived filtered, sorted, and fuzzy-ranked vault items with pre-parsed
/// `revisionDate` timestamps. Recomputes only when `items`, `filter`, or
/// `vaultSortOrder` changes.
final filteredVaultItemsProvider = Provider<List<VaultItemSummary>>((ref) {
  final items = ref.watch(vaultProvider.select((v) => v.items));
  final filter = ref.watch(vaultProvider.select((v) => v.filter));
  final sortOrder = ref.watch(settingsProvider.select((s) => s.vaultSortOrder));
  return filterAndRankItems(
    items: items,
    filter: filter,
    sortOrder: sortOrder,
  );
});

/// Single-pass sidebar item counts watching only `vault.items`.
final vaultSidebarCountsProvider = Provider<VaultSidebarCounts>((ref) {
  final items = ref.watch(vaultProvider.select((v) => v.items));
  return VaultSidebarCounts.fromItems(items);
});

/// Manages desktop user preferences (theme, timeouts, biometrics opt-in, hotkey, tray).
final settingsProvider = NotifierProvider<SettingsNotifier, AppSettings>(
  SettingsNotifier.new,
);

/// Persistence backend for non-secret desktop and mobile preferences.
final settingsStorageProvider = Provider<SettingsStorage>(
  (ref) => JsonFileSettingsStorage(
    mobilePlatformHost: ref.watch(mobilePlatformHostProvider),
  ),
);

/// Provides current OS Auto-Type availability and Wayland restriction status.
final autoTypeStatusProvider = Provider<AutoTypeStatusInfo>((ref) {
  final bridge = ref.watch(bridgeProvider);
  if (bridge is FrbFreshWardenBridge) {
    return bridge.probeAutoTypeStatus();
  }
  return const AutoTypeStatusInfo(
    available: true,
    session: 'desktop',
  );
});

/// Fetches built-in SSH Agent runtime status from `fw-agent`, refreshing on lock/unlock transitions.
final sshAgentStatusProvider =
    FutureProvider.autoDispose<SshAgentStatusDto>((ref) async {
  final bridge = ref.watch(bridgeProvider);
  ref.watch(sessionProvider.select((s) => s.isUnlocked));
  return bridge.sshAgentStatus();
});

/// Provides platform-channel access to OS permission checks & settings links.
final desktopPermissionHostProvider = Provider<DesktopPermissionHost>(
  (_) => const NativeDesktopPermissionHost(),
);

/// Provides platform-channel access to native mobile biometrics, sensitive
/// clipboard, camera QR scanning, and Keystore/Keychain secret storage.
final mobilePlatformHostProvider = Provider<MobilePlatformHost>(
  (ref) => const MobilePlatformChannel(),
);

/// Controls whether the vault locks automatically when the mobile app moves to
/// the background (`AppLifecycleState.paused` / `hidden`). Defaults to `true`
/// and persists through [settingsProvider].
class MobileLockOnBackgroundNotifier extends Notifier<bool> {
  @override
  bool build() =>
      ref.watch(settingsProvider.select((s) => s.mobileLockOnBackground));

  void setEnabled(bool enabled) {
    ref.read(settingsProvider.notifier).setMobileLockOnBackground(enabled);
  }
}

final mobileLockOnBackgroundProvider =
    NotifierProvider<MobileLockOnBackgroundNotifier, bool>(
  MobileLockOnBackgroundNotifier.new,
);

/// Default maximum duration a single background auto-lock suppression lease
/// (e.g. an external camera QR scanner activity) may remain active.
final backgroundAutoLockSuppressionTimeoutProvider = Provider<Duration>(
  (_) => const Duration(minutes: 2),
);

@immutable
class BackgroundAutoLockSuppressionState {
  const BackgroundAutoLockSuppressionState({
    this.activeCount = 0,
    this.timeoutSeq = 0,
  });

  final int activeCount;
  final int timeoutSeq;

  bool get isSuppressed => activeCount > 0;
}

/// Temporarily suppresses mobile background auto-lock while an intentional
/// in-app native activity (such as the camera QR scanner) is active.
class BackgroundAutoLockSuppressionNotifier
    extends Notifier<BackgroundAutoLockSuppressionState> {
  final Map<int, Timer> _timers = <int, Timer>{};
  int _nextToken = 0;
  bool _disposed = false;

  @override
  BackgroundAutoLockSuppressionState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
      for (final timer in _timers.values) {
        timer.cancel();
      }
      _timers.clear();
    });
    return const BackgroundAutoLockSuppressionState();
  }

  /// Acquires a suppression lease and returns an idempotent release callback.
  VoidCallback acquire({Duration? timeout}) {
    final Duration effectiveTimeout =
        timeout ?? ref.read(backgroundAutoLockSuppressionTimeoutProvider);
    final token = ++_nextToken;
    var released = false;

    void release({required bool timedOut}) {
      if (released) return;
      released = true;
      final timer = _timers.remove(token);
      timer?.cancel();
      if (_disposed) return;
      final nextCount = state.activeCount > 0 ? state.activeCount - 1 : 0;
      state = BackgroundAutoLockSuppressionState(
        activeCount: nextCount,
        timeoutSeq: timedOut ? state.timeoutSeq + 1 : state.timeoutSeq,
      );
    }

    state = BackgroundAutoLockSuppressionState(
      activeCount: state.activeCount + 1,
      timeoutSeq: state.timeoutSeq,
    );
    _timers[token] = Timer(
      effectiveTimeout,
      () => release(timedOut: true),
    );
    return () => release(timedOut: false);
  }
}

final backgroundAutoLockSuppressionProvider = NotifierProvider<
    BackgroundAutoLockSuppressionNotifier, BackgroundAutoLockSuppressionState>(
  BackgroundAutoLockSuppressionNotifier.new,
);
