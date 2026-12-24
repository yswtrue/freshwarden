import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../bridge/bridge.dart';
import '../bridge/frb_bridge.dart';
import 'session_notifier.dart';
import 'settings_notifier.dart';
import 'vault_notifier.dart';

/// Provides the active [FreshWardenBridge] implementation.
///
/// Defaults to [FrbFreshWardenBridge] in production and is overridden with
/// [FakeFreshWardenBridge] in widget/unit tests.
final bridgeProvider = Provider<FreshWardenBridge>((ref) {
  final bridge = FrbFreshWardenBridge();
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

/// Manages desktop user preferences (theme, timeouts, biometrics opt-in, hotkey, tray).
final settingsProvider = NotifierProvider<SettingsNotifier, AppSettings>(
  SettingsNotifier.new,
);
