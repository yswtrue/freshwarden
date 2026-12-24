import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'providers.dart';

enum AppThemeMode {
  system,
  light,
  dark,
}

@immutable
class AppSettings {
  const AppSettings({
    this.themeMode = AppThemeMode.system,
    this.autoLockTimeoutSeconds = 300,
    this.clipboardClearSeconds = 30,
    this.biometricUnlockEnabled = false,
    this.globalHotkey = 'Ctrl+Shift+Space',
    this.closeToTray = true,
  });

  final AppThemeMode themeMode;
  final int autoLockTimeoutSeconds;
  final int clipboardClearSeconds;
  final bool biometricUnlockEnabled;
  final String globalHotkey;
  final bool closeToTray;

  Duration get clipboardClearDuration =>
      Duration(seconds: clipboardClearSeconds);

  AppSettings copyWith({
    AppThemeMode? themeMode,
    int? autoLockTimeoutSeconds,
    int? clipboardClearSeconds,
    bool? biometricUnlockEnabled,
    String? globalHotkey,
    bool? closeToTray,
  }) {
    return AppSettings(
      themeMode: themeMode ?? this.themeMode,
      autoLockTimeoutSeconds:
          autoLockTimeoutSeconds ?? this.autoLockTimeoutSeconds,
      clipboardClearSeconds:
          clipboardClearSeconds ?? this.clipboardClearSeconds,
      biometricUnlockEnabled:
          biometricUnlockEnabled ?? this.biometricUnlockEnabled,
      globalHotkey: globalHotkey ?? this.globalHotkey,
      closeToTray: closeToTray ?? this.closeToTray,
    );
  }
}

class SettingsNotifier extends Notifier<AppSettings> {
  @override
  AppSettings build() => const AppSettings();

  void setThemeMode(AppThemeMode mode) {
    state = state.copyWith(themeMode: mode);
  }

  void setAutoLockTimeoutSeconds(int seconds) {
    state = state.copyWith(autoLockTimeoutSeconds: seconds.clamp(30, 86400));
  }

  void setClipboardClearSeconds(int seconds) {
    state = state.copyWith(clipboardClearSeconds: seconds.clamp(5, 300));
  }

  Future<void> setBiometricUnlockEnabled(bool enabled) async {
    final capability =
        await ref.read(bridgeProvider).setBiometricEnabled(enabled);
    state = state.copyWith(biometricUnlockEnabled: capability.enabledByUser);
    await ref.read(sessionProvider.notifier).refreshBiometricCapability();
  }

  void setGlobalHotkey(String hotkey) {
    state = state.copyWith(globalHotkey: hotkey);
  }

  void setCloseToTray(bool closeToTray) {
    state = state.copyWith(closeToTray: closeToTray);
  }
}
