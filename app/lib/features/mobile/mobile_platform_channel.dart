import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import '../../bridge/models.dart';

/// Shared breakpoint separating mobile single-pane layout from desktop multi-pane layout.
const double kMobileBreakpointWidth = 720.0;

/// Strict runtime guard ensuring desktop-only native plugins (window, tray, hotkey)
/// are never initialized or invoked on Android, iOS, or web.
bool get isDesktopPlatform =>
    !kIsWeb && (Platform.isLinux || Platform.isMacOS || Platform.isWindows);

/// Returns `true` only when running natively on Android or iOS.
bool get isMobilePlatform =>
    !kIsWeb && (Platform.isAndroid || Platform.isIOS);

/// Returns `true` when the active viewport should render the single-pane mobile layout.
bool isMobileViewport(BuildContext context) {
  if (isMobilePlatform) return true;
  return MediaQuery.sizeOf(context).width < kMobileBreakpointWidth;
}

/// Abstract injectable interface for Android/iOS native capabilities bridged
/// over `MethodChannel('com.freshwarden/mobile_platform')`.
abstract class MobilePlatformHost {
  Future<BiometricCapabilityDto> biometricCapability();

  Future<bool> authenticateBiometrics({required String reason});

  Future<void> copySensitiveClipboard({
    required String text,
    required int ttlSeconds,
  });

  /// Launches the native camera QR scanner and returns the raw scanned string
  /// (for example an `otpauth://` URI), or `null` if cancelled.
  Future<String?> scanQrCode();

  /// Drains pending non-secret AutoFill usage timestamps recorded by native extensions.
  Future<List<Map<String, Object?>>> drainPendingAutofillUsage({
    String? accountId,
  });

  /// Returns the host's backup-excluded local storage directory (Android `noBackupFilesDir`
  /// or iOS Application Support/App Group container), or `null` if unavailable.
  Future<String?> getNoBackupDir();

  /// Wraps the account's native biometric user key using OS biometric authentication
  /// strictly inside native code so secrets never cross the Dart isolate.
  Future<bool> enrollBiometricUserKey({
    required String accountId,
    required String reason,
  });

  /// Removes any natively wrapped biometric user key for [accountId].
  Future<void> clearBiometricUserKey({required String accountId});
}

/// Production [MobilePlatformHost] backed by `MethodChannel('com.freshwarden/mobile_platform')`.
class MobilePlatformChannel implements MobilePlatformHost {
  const MobilePlatformChannel({
    MethodChannel channel = const MethodChannel(channelName),
  }) : _channel = channel;

  static const String channelName = 'com.freshwarden/mobile_platform';

  final MethodChannel _channel;

  @override
  Future<BiometricCapabilityDto> biometricCapability() async {
    try {
      final result =
          await _channel.invokeMapMethod<String, dynamic>('biometricCapability');
      if (result == null) {
        return const BiometricCapabilityDto(
          available: false,
          enabledByUser: false,
          assurance: BiometricAssurance.unavailable,
        );
      }
      final available = result['available'] == true;
      final enabledByUser = result['enabledByUser'] == true ||
          result['enabled_by_user'] == true;
      final assuranceRaw = result['assurance'];
      final assurance = _parseAssurance(assuranceRaw, available: available);
      final notice = result['notice'] is String
          ? result['notice'] as String
          : null;
      return BiometricCapabilityDto(
        available: available,
        enabledByUser: enabledByUser,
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
  Future<bool> authenticateBiometrics({required String reason}) async {
    try {
      final ok = await _channel.invokeMethod<bool>(
        'authenticateBiometrics',
        <String, Object?>{'reason': reason},
      );
      return ok ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<void> copySensitiveClipboard({
    required String text,
    required int ttlSeconds,
  }) {
    return _channel.invokeMethod<void>(
      'copySensitiveClipboard',
      <String, Object?>{
        'text': text,
        'ttlSeconds': ttlSeconds,
      },
    );
  }

  @override
  Future<String?> scanQrCode() {
    return _channel.invokeMethod<String>('scanQrCode');
  }

  @override
  Future<List<Map<String, Object?>>> drainPendingAutofillUsage({
    String? accountId,
  }) async {
    try {
      final raw = await _channel.invokeListMethod<dynamic>(
        'drainPendingAutofillUsage',
        <String, Object?>{'accountId': accountId},
      );
      if (raw == null) return const [];
      final entries = <Map<String, Object?>>[];
      for (final item in raw) {
        if (item is Map) {
          entries.add(item.map((k, v) => MapEntry(k.toString(), v)));
        }
      }
      return entries;
    } on MissingPluginException {
      return const [];
    } on PlatformException {
      return const [];
    }
  }

  @override
  Future<String?> getNoBackupDir() async {
    try {
      final dir = await _channel.invokeMethod<String>('getNoBackupDir');
      final trimmed = dir?.trim();
      return (trimmed != null && trimmed.isNotEmpty) ? trimmed : null;
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  @override
  Future<bool> enrollBiometricUserKey({
    required String accountId,
    required String reason,
  }) async {
    try {
      final ok = await _channel.invokeMethod<bool>(
        'enrollBiometricUserKey',
        <String, Object?>{
          'accountId': accountId,
          'reason': reason,
        },
      );
      return ok ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<void> clearBiometricUserKey({required String accountId}) async {
    try {
      await _channel.invokeMethod<void>(
        'clearBiometricUserKey',
        <String, Object?>{'accountId': accountId},
      );
    } on MissingPluginException {
      // Ignore on unsupported/test hosts.
    } on PlatformException {
      // Ignore native cleanup errors gracefully.
    }
  }

  static BiometricAssurance _parseAssurance(
    Object? raw, {
    required bool available,
  }) {
    if (!available) {
      return BiometricAssurance.unavailable;
    }
    if (raw is String) {
      return switch (raw.toLowerCase().replaceAll('_', '')) {
        'hardwarebound' => BiometricAssurance.hardwareBound,
        'softwaregated' => BiometricAssurance.softwareGated,
        'unavailable' => BiometricAssurance.unavailable,
        _ => BiometricAssurance.softwareGated,
      };
    }
    return BiometricAssurance.softwareGated;
  }
}
