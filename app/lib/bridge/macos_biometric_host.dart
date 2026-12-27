import 'package:flutter/services.dart'
    show MethodChannel, MissingPluginException, PlatformException;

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
      final assurance = switch (rawAssurance is String
          ? rawAssurance.toLowerCase().replaceAll('_', '')
          : '') {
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
