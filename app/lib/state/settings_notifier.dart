import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../features/desktop/window_lifecycle.dart';
import '../features/mobile/mobile_platform_channel.dart';
import '../l10n/app_localizations.dart';
import 'debug_log.dart';
import 'providers.dart';

enum AppThemeMode {
  system,
  light,
  dark,
}

enum VaultSortOrder {
  nameAsc,
  recentlyUsed,
  recentlyModified,
}

/// Abstract persistence backend for non-secret desktop preferences.
///
/// Secrets (master passwords, keys, tokens, biometric opt-in) must never be
/// stored here.
abstract class SettingsStorage {
  Future<Map<String, Object?>?> read();
  Future<void> write(Map<String, Object?> values);
}

/// In-memory [SettingsStorage] used by tests and fallback environments.
class InMemorySettingsStorage implements SettingsStorage {
  Map<String, Object?>? _data;

  @override
  Future<Map<String, Object?>?> read() async =>
      _data == null ? null : Map<String, Object?>.from(_data!);

  @override
  Future<void> write(Map<String, Object?> values) async {
    _data = Map<String, Object?>.from(values);
  }
}

/// JSON file-backed [SettingsStorage] for desktop and mobile user preferences.
class JsonFileSettingsStorage implements SettingsStorage {
  JsonFileSettingsStorage({
    File? file,
    MobilePlatformHost? mobilePlatformHost,
  })  : _explicitFile = file,
        _mobilePlatformHost = mobilePlatformHost;

  final File? _explicitFile;
  final MobilePlatformHost? _mobilePlatformHost;
  File? _cachedFile;
  Future<void> _writeQueue = Future<void>.value();
  int _tempSeq = 0;

  Future<File?> _resolveFile() async {
    if (_explicitFile != null) return _explicitFile;
    if (_cachedFile != null) return _cachedFile;
    if (kIsWeb) return null;
    try {
      final env = Platform.environment;
      if (Platform.isLinux) {
        final xdg = env['XDG_CONFIG_HOME'];
        final base = (xdg != null && xdg.isNotEmpty)
            ? xdg
            : '${env['HOME'] ?? ''}/.config';
        if (base.startsWith('/.config')) return null;
        return _cachedFile = File('$base/freshwarden/settings.json');
      }
      if (Platform.isMacOS) {
        final home = env['HOME'];
        if (home == null || home.isEmpty) return null;
        return _cachedFile =
            File('$home/Library/Application Support/FreshWarden/settings.json');
      }
      if (Platform.isWindows) {
        final appData = env['APPDATA'];
        if (appData == null || appData.isEmpty) return null;
        return _cachedFile = File('$appData\\FreshWarden\\settings.json');
      }
      if (Platform.isAndroid || Platform.isIOS) {
        final dir = await _mobilePlatformHost?.getNoBackupDir();
        if (dir != null && dir.trim().isNotEmpty) {
          final normalized = dir.trim().endsWith('/')
              ? dir.trim().substring(0, dir.trim().length - 1)
              : dir.trim();
          return _cachedFile = File('$normalized/settings.json');
        }
        if (Platform.isIOS) {
          final home = env['HOME'];
          if (home != null && home.isNotEmpty) {
            return _cachedFile = File('$home/Documents/settings.json');
          }
        }
        return null;
      }
    } catch (_) {
      return null;
    }
    return null;
  }

  @override
  Future<Map<String, Object?>?> read() async {
    final file = await _resolveFile();
    if (file == null) return null;
    try {
      if (!await file.exists()) return null;
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is Map<String, Object?>) return decoded;
      if (decoded is Map) {
        return decoded.map((k, v) => MapEntry(k.toString(), v));
      }
      return null;
    } catch (_) {
      return null;
    }
  }

  @override
  Future<void> write(Map<String, Object?> values) {
    final encoded = jsonEncode(values);
    final next = _writeQueue.then((_) => _writeAtomic(encoded));
    _writeQueue = next.catchError((_) {});
    return next;
  }

  Future<void> _writeAtomic(String encoded) async {
    final file = await _resolveFile();
    if (file == null) return;
    File? tmpFile;
    try {
      await file.parent.create(recursive: true);
      tmpFile = File('${file.path}.tmp.$pid.${++_tempSeq}');
      await tmpFile.writeAsString(encoded, flush: true);
      await tmpFile.rename(file.path);
    } catch (_) {
      if (tmpFile != null) {
        try {
          if (await tmpFile.exists()) {
            await tmpFile.delete();
          }
        } catch (_) {}
      }
      // Ignore read-only/sandboxed filesystem errors gracefully.
    }
  }
}

/// Non-secret availability report for OS Auto-Type (Settings / Quick Access).
@immutable
class AutoTypeStatusInfo {
  const AutoTypeStatusInfo({
    required this.available,
    required this.session,
    this.notice,
  });

  final bool available;
  final String session;
  final String? notice;
}

@immutable
class AppSettings {
  const AppSettings({
    this.themeMode = AppThemeMode.system,
    this.language = AppLanguage.system,
    this.autoLockTimeoutSeconds = 300,
    this.autoLockOnExitOnly = false,
    this.clipboardClearSeconds = 30,
    this.biometricUnlockEnabled = false,
    this.autoPromptSystemAuthOnLock = false,
    this.globalHotkey = 'Ctrl+Shift+Space',
    this.closeToTray = true,
    this.mobileLockOnBackground = true,
    this.debugMode = false,
    this.vaultSortOrder = VaultSortOrder.nameAsc,
  });

  final AppThemeMode themeMode;
  final AppLanguage language;
  final int autoLockTimeoutSeconds;
  final bool autoLockOnExitOnly;
  final int clipboardClearSeconds;
  final bool biometricUnlockEnabled;
  final bool autoPromptSystemAuthOnLock;
  final String globalHotkey;
  final bool closeToTray;
  final bool mobileLockOnBackground;
  final bool debugMode;
  final VaultSortOrder vaultSortOrder;

  Duration get clipboardClearDuration =>
      Duration(seconds: clipboardClearSeconds);

  Duration get autoLockTimeoutDuration => autoLockOnExitOnly
      ? Duration.zero
      : Duration(seconds: autoLockTimeoutSeconds);

  int get effectiveAutoLockTimeoutSeconds =>
      autoLockOnExitOnly ? 0 : autoLockTimeoutSeconds;

  Map<String, Object?> toJson() => {
        'themeMode': themeMode.name,
        'language': language.name,
        'autoLockTimeoutSeconds': autoLockTimeoutSeconds,
        'autoLockOnExitOnly': autoLockOnExitOnly,
        'clipboardClearSeconds': clipboardClearSeconds,
        'autoPromptSystemAuthOnLock': autoPromptSystemAuthOnLock,
        'globalHotkey': globalHotkey,
        'closeToTray': closeToTray,
        'mobileLockOnBackground': mobileLockOnBackground,
        'debugMode': debugMode,
        'vaultSortOrder': vaultSortOrder.name,
      };

  AppSettings copyWith({
    AppThemeMode? themeMode,
    AppLanguage? language,
    int? autoLockTimeoutSeconds,
    bool? autoLockOnExitOnly,
    int? clipboardClearSeconds,
    bool? biometricUnlockEnabled,
    bool? autoPromptSystemAuthOnLock,
    String? globalHotkey,
    bool? closeToTray,
    bool? mobileLockOnBackground,
    bool? debugMode,
    VaultSortOrder? vaultSortOrder,
  }) {
    return AppSettings(
      themeMode: themeMode ?? this.themeMode,
      language: language ?? this.language,
      autoLockTimeoutSeconds:
          autoLockTimeoutSeconds ?? this.autoLockTimeoutSeconds,
      autoLockOnExitOnly: autoLockOnExitOnly ?? this.autoLockOnExitOnly,
      clipboardClearSeconds:
          clipboardClearSeconds ?? this.clipboardClearSeconds,
      biometricUnlockEnabled:
          biometricUnlockEnabled ?? this.biometricUnlockEnabled,
      autoPromptSystemAuthOnLock:
          autoPromptSystemAuthOnLock ?? this.autoPromptSystemAuthOnLock,
      globalHotkey: globalHotkey ?? this.globalHotkey,
      closeToTray: closeToTray ?? this.closeToTray,
      mobileLockOnBackground:
          mobileLockOnBackground ?? this.mobileLockOnBackground,
      debugMode: debugMode ?? this.debugMode,
      vaultSortOrder: vaultSortOrder ?? this.vaultSortOrder,
    );
  }
}

class SettingsNotifier extends Notifier<AppSettings> {
  final Set<String> _dirtyFields = <String>{};

  SettingsStorage get _storage => ref.read(settingsStorageProvider);

  @override
  AppSettings build() {
    _dirtyFields.clear();
    return const AppSettings();
  }

  /// Loads persisted non-secret preferences from [settingsStorageProvider].
  Future<void> loadFromStorage() async {
    final raw = await _storage.read();
    if (raw == null) return;

    final themeName = raw['themeMode'];
    final themeMode = _dirtyFields.contains('themeMode')
        ? state.themeMode
        : (AppThemeMode.values
                .where((m) => m.name == themeName)
                .firstOrNull ??
            state.themeMode);

    final languageName = raw['language'];
    final language = _dirtyFields.contains('language')
        ? state.language
        : (AppLanguage.values
                .where((l) => l.name == languageName)
                .firstOrNull ??
            state.language);

    final autoLockRaw = raw['autoLockTimeoutSeconds'];
    final autoLock = _dirtyFields.contains('autoLockTimeoutSeconds')
        ? state.autoLockTimeoutSeconds
        : (autoLockRaw is num
            ? autoLockRaw.toInt().clamp(30, 86400)
            : state.autoLockTimeoutSeconds);

    final autoLockOnExitRaw = raw['autoLockOnExitOnly'];
    final autoLockOnExitOnly = _dirtyFields.contains('autoLockOnExitOnly')
        ? state.autoLockOnExitOnly
        : (autoLockOnExitRaw is bool
            ? autoLockOnExitRaw
            : state.autoLockOnExitOnly);

    final clipRaw = raw['clipboardClearSeconds'];
    final clipSecs = _dirtyFields.contains('clipboardClearSeconds')
        ? state.clipboardClearSeconds
        : (clipRaw is num
            ? clipRaw.toInt().clamp(5, 300)
            : state.clipboardClearSeconds);

    final hotkeyRaw = raw['globalHotkey'];
    final trimmedHotkey = hotkeyRaw is String ? hotkeyRaw.trim() : '';
    final hotkey = _dirtyFields.contains('globalHotkey')
        ? state.globalHotkey
        : ((trimmedHotkey.isNotEmpty &&
                parseHotkeyAccelerator(trimmedHotkey) != null)
            ? trimmedHotkey
            : state.globalHotkey);

    final autoPromptRaw = raw['autoPromptSystemAuthOnLock'];
    final autoPromptSystemAuthOnLock =
        _dirtyFields.contains('autoPromptSystemAuthOnLock')
            ? state.autoPromptSystemAuthOnLock
            : (autoPromptRaw is bool
                ? autoPromptRaw
                : state.autoPromptSystemAuthOnLock);

    final closeRaw = raw['closeToTray'];
    final closeToTray = _dirtyFields.contains('closeToTray')
        ? state.closeToTray
        : (closeRaw is bool ? closeRaw : state.closeToTray);

    final mobileLockRaw = raw['mobileLockOnBackground'];
    final mobileLockOnBackground =
        _dirtyFields.contains('mobileLockOnBackground')
            ? state.mobileLockOnBackground
            : (mobileLockRaw is bool
                ? mobileLockRaw
                : state.mobileLockOnBackground);

    final debugRaw = raw['debugMode'];
    final debugMode = _dirtyFields.contains('debugMode')
        ? state.debugMode
        : (debugRaw is bool ? debugRaw : state.debugMode);
    final sortRaw = raw['vaultSortOrder'];
    final vaultSortOrder = _dirtyFields.contains('vaultSortOrder')
        ? state.vaultSortOrder
        : (VaultSortOrder.values
                .where((o) => o.name == sortRaw)
                .firstOrNull ??
            state.vaultSortOrder);

    state = state.copyWith(
      themeMode: themeMode,
      language: language,
      autoLockTimeoutSeconds: autoLock,
      autoLockOnExitOnly: autoLockOnExitOnly,
      clipboardClearSeconds: clipSecs,
      autoPromptSystemAuthOnLock: autoPromptSystemAuthOnLock,
      globalHotkey: hotkey,
      closeToTray: closeToTray,
      mobileLockOnBackground: mobileLockOnBackground,
      debugMode: debugMode,
      vaultSortOrder: vaultSortOrder,
    );
    AppDebugLog.debugMode.value = debugMode;
    if (_dirtyFields.isNotEmpty) {
      unawaited(_persist());
    }
    if (debugMode) {
      try {
        await ref.read(bridgeProvider).setDebugMode(true);
      } catch (_) {
        // Ignore if backing agent is unavailable during early startup.
      }
    }
  }

  /// Syncs the effective auto-lock timeout (`0` when exit-only) to the backing agent/core.
  Future<void> syncAutoLockTimeout() async {
    final secs = state.effectiveAutoLockTimeoutSeconds;
    try {
      await ref.read(bridgeProvider).setAutoLockTimeout(secs);
    } catch (_) {
      // Ignore if backing agent/core is unavailable during early startup or tests.
    }
  }

  Future<void> _persist() => _storage.write(state.toJson());

  void setThemeMode(AppThemeMode mode) {
    _dirtyFields.add('themeMode');
    state = state.copyWith(themeMode: mode);
    _persist();
  }

  void setLanguage(AppLanguage language) {
    _dirtyFields.add('language');
    state = state.copyWith(language: language);
    _persist();
  }

  void setAutoLockTimeoutSeconds(int seconds) {
    _dirtyFields.add('autoLockTimeoutSeconds');
    state = state.copyWith(autoLockTimeoutSeconds: seconds.clamp(30, 86400));
    _persist();
    unawaited(syncAutoLockTimeout());
  }

  void setAutoLockOnExitOnly(bool enabled) {
    _dirtyFields.add('autoLockOnExitOnly');
    state = state.copyWith(autoLockOnExitOnly: enabled);
    _persist();
    unawaited(syncAutoLockTimeout());
  }

  void setClipboardClearSeconds(int seconds) {
    _dirtyFields.add('clipboardClearSeconds');
    state = state.copyWith(clipboardClearSeconds: seconds.clamp(5, 300));
    _persist();
  }

  Future<void> setBiometricUnlockEnabled(bool enabled) async {
    final capability =
        await ref.read(bridgeProvider).setBiometricEnabled(enabled);
    state = state.copyWith(biometricUnlockEnabled: capability.enabledByUser);
    await ref.read(sessionProvider.notifier).refreshBiometricCapability();
  }

  void resetBiometricUnlockEnabled() {
    if (state.biometricUnlockEnabled) {
      state = state.copyWith(biometricUnlockEnabled: false);
    }
  }

  void setMobileLockOnBackground(bool enabled) {
    _dirtyFields.add('mobileLockOnBackground');
    state = state.copyWith(mobileLockOnBackground: enabled);
    _persist();
  }

  void setAutoPromptSystemAuthOnLock(bool enabled) {
    _dirtyFields.add('autoPromptSystemAuthOnLock');
    state = state.copyWith(autoPromptSystemAuthOnLock: enabled);
    _persist();
  }

  void setGlobalHotkey(String hotkey) {
    final trimmed = hotkey.trim();
    if (trimmed.isEmpty || parseHotkeyAccelerator(trimmed) == null) return;
    _dirtyFields.add('globalHotkey');
    state = state.copyWith(globalHotkey: trimmed);
    _persist();
  }

  void setCloseToTray(bool closeToTray) {
    _dirtyFields.add('closeToTray');
    state = state.copyWith(closeToTray: closeToTray);
    _persist();
  }

  void setVaultSortOrder(VaultSortOrder order) {
    _dirtyFields.add('vaultSortOrder');
    state = state.copyWith(vaultSortOrder: order);
    _persist();
  }

  Future<void> setDebugMode(bool enabled) async {
    _dirtyFields.add('debugMode');
    AppDebugLog.debugMode.value = enabled;
    AppDebugLog.record('settings', 'debug mode set to $enabled');
    state = state.copyWith(debugMode: enabled);
    await _persist();
    try {
      await ref.read(bridgeProvider).setDebugMode(enabled);
    } catch (_) {
      // Surfacing agent IPC errors is handled directly inside SettingsScreen.
    }
  }
}
