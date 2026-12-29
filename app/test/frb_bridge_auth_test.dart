import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/bridge/frb_bridge.dart';
import 'package:freshwarden_app/bridge/generated/dto.dart' as ffi_dto;
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/mobile/mobile_platform_channel.dart';

class _FakeMobileHost implements MobilePlatformHost {
  BiometricCapabilityDto nextCapability = const BiometricCapabilityDto(
    available: true,
    enabledByUser: false,
    assurance: BiometricAssurance.hardwareBound,
  );
  bool nextAuthResult = false;
  bool nextEnrollResult = true;
  String? noBackupDir = '/data/user/10/com.freshwarden/no_backup';
  int authCalls = 0;
  final List<({String accountId, String reason})> enrollCalls = [];
  final List<String> clearCalls = [];

  @override
  Future<BiometricCapabilityDto> biometricCapability() async => nextCapability;

  @override
  Future<bool> authenticateBiometrics({required String reason}) async {
    authCalls++;
    return nextAuthResult;
  }

  @override
  Future<void> copySensitiveClipboard({
    required String text,
    required int ttlSeconds,
  }) async {}

  @override
  Future<String?> scanQrCode() async => null;

  @override
  Future<List<Map<String, Object?>>> drainPendingAutofillUsage({
    String? accountId,
  }) async =>
      const [];

  @override
  Future<String?> getNoBackupDir() async => noBackupDir;

  @override
  Future<bool> enrollBiometricUserKey({
    required String accountId,
    required String reason,
  }) async {
    enrollCalls.add((accountId: accountId, reason: reason));
    return nextEnrollResult;
  }

  @override
  Future<void> clearBiometricUserKey({required String accountId}) async {
    clearCalls.add(accountId);
  }
}

class _FakeMacOsHost implements MacOsBiometricHost {
  BiometricCapabilityDto nextCapability = const BiometricCapabilityDto(
    available: true,
    enabledByUser: false,
    assurance: BiometricAssurance.hardwareBound,
    notice: 'Touch ID or macOS login password available.',
  );
  bool nextAuthResult = false;
  bool? lastAllowDevicePasscode;
  int authCalls = 0;

  @override
  Future<BiometricCapabilityDto> capability() async => nextCapability;

  @override
  Future<bool> authenticate({
    required String reason,
    bool allowDevicePasscode = true,
  }) async {
    authCalls++;
    lastAllowDevicePasscode = allowDevicePasscode;
    return nextAuthResult;
  }
}

ffi_dto.SessionStatusDto _unlockedStatus(String accountId) =>
    ffi_dto.SessionStatusDto(
      accountId: accountId,
      unlocked: true,
      online: true,
      protocolVersion: 1,
    );

void main() {
  test('mobile mode merges native capability with Rust status and gates unlock',
      () async {
    final mobileHost = _FakeMobileHost();
    var rustStatus = const ffi_dto.BiometricStatusDto(
      available: true,
      enabledByUser: false,
      accountId: 'acct-1',
    );
    var hostUnlockCalls = 0;

    final bridge = FrbFreshWardenBridge(
      forceMobileMode: true,
      forceMacOsMode: false,
      mobilePlatformHost: mobileHost,
      initRustLibFn: () async {},
      configureEmbeddedClientFn: ({
        required String dbPath,
        String? serverUrl,
        required BigInt idleTimeoutSecs,
      }) async {},
      getBiometricStatusFn: () async => rustStatus,
      setBiometricUnlockFn: ({required bool enabled}) async {
        rustStatus = ffi_dto.BiometricStatusDto(
          available: true,
          enabledByUser: enabled,
          accountId: 'acct-1',
        );
        return rustStatus;
      },
      unlockWithHostVerifiedBiometricsFn: ({required String accountId}) async {
        hostUnlockCalls++;
        return _unlockedStatus(accountId);
      },
    );
    addTearDown(bridge.dispose);

    // Disabled by default -> capability reflects enabledByUser=false and unlock fails closed.
    final initial = await bridge.getBiometricCapability();
    expect(initial.available, isTrue);
    expect(initial.enabledByUser, isFalse);
    expect(initial.assurance, BiometricAssurance.hardwareBound);

    await expectLater(
      bridge.unlockWithBiometrics(accountId: 'acct-1'),
      throwsA(
        isA<FreshWardenException>()
            .having((e) => e.code, 'code', FreshWardenErrorCode.invalidInput),
      ),
    );
    expect(mobileHost.authCalls, 0);
    expect(hostUnlockCalls, 0);

    // Opt in -> invokes native enrollBiometricUserKey and returns enabledByUser=true.
    final enabled = await bridge.setBiometricEnabled(true);
    expect(enabled.available, isTrue);
    expect(enabled.enabledByUser, isTrue);
    expect(mobileHost.enrollCalls, hasLength(1));
    expect(mobileHost.enrollCalls.single.accountId, 'acct-1');

    // Disabling invokes native clearBiometricUserKey.
    final disabled = await bridge.setBiometricEnabled(false);
    expect(disabled.enabledByUser, isFalse);
    expect(mobileHost.clearCalls, ['acct-1']);

    // Failed native enrollment rolls back Rust opt-in and throws PlatformUnavailable.
    mobileHost.nextEnrollResult = false;
    await expectLater(
      bridge.setBiometricEnabled(true),
      throwsA(
        isA<FreshWardenException>().having(
          (e) => e.code,
          'code',
          FreshWardenErrorCode.platformUnavailable,
        ),
      ),
    );
    expect(rustStatus.enabledByUser, isFalse);

    // Re-enable cleanly for unlock assertions below.
    mobileHost.nextEnrollResult = true;
    await bridge.setBiometricEnabled(true);

    // Cancelled/failed native auth must NOT call host-verified Rust unlock.
    mobileHost.nextAuthResult = false;
    await expectLater(
      bridge.unlockWithBiometrics(accountId: 'acct-1'),
      throwsA(
        isA<FreshWardenException>().having(
          (e) => e.code,
          'code',
          FreshWardenErrorCode.platformUnavailable,
        ),
      ),
    );
    expect(mobileHost.authCalls, 1);
    expect(hostUnlockCalls, 0);

    // Approved native auth calls host-verified Rust unlock and succeeds.
    mobileHost.nextAuthResult = true;
    final status = await bridge.unlockWithBiometrics(accountId: 'acct-1');
    expect(status.authState, SessionAuthState.unlocked);
    expect(status.accountId, 'acct-1');
    expect(mobileHost.authCalls, 2);
    expect(hostUnlockCalls, 1);
  });

  test('macOS mode merges capability, allows passcode, and gates unlock',
      () async {
    final macHost = _FakeMacOsHost();
    var rustStatus = const ffi_dto.BiometricStatusDto(
      available: true,
      enabledByUser: true,
      accountId: 'acct-mac',
    );
    var hostUnlockCalls = 0;

    final bridge = FrbFreshWardenBridge(
      forceMobileMode: false,
      forceMacOsMode: true,
      macOsBiometricHost: macHost,
      initRustLibFn: () async {},
      getBiometricStatusFn: () async => rustStatus,
      setBiometricUnlockFn: ({required bool enabled}) async {
        rustStatus = ffi_dto.BiometricStatusDto(
          available: true,
          enabledByUser: enabled,
          accountId: 'acct-mac',
        );
        return rustStatus;
      },
      unlockWithHostVerifiedBiometricsFn: ({required String accountId}) async {
        hostUnlockCalls++;
        return _unlockedStatus(accountId);
      },
    );
    addTearDown(bridge.dispose);

    final cap = await bridge.getBiometricCapability();
    expect(cap.available, isTrue);
    expect(cap.enabledByUser, isTrue);
    expect(cap.assurance, BiometricAssurance.hardwareBound);

    macHost.nextAuthResult = false;
    await expectLater(
      bridge.unlockWithBiometrics(accountId: 'acct-mac'),
      throwsA(isA<FreshWardenException>()),
    );
    expect(macHost.lastAllowDevicePasscode, isTrue);
    expect(hostUnlockCalls, 0);

    macHost.nextAuthResult = true;
    final unlocked = await bridge.unlockWithBiometrics(accountId: 'acct-mac');
    expect(unlocked.authState, SessionAuthState.unlocked);
    expect(hostUnlockCalls, 1);
  });

  test('MacOsBiometricChannel invokes capability and authenticate methods',
      () async {
    TestWidgetsFlutterBinding.ensureInitialized();
    const channel = MethodChannel(MacOsBiometricChannel.channelName);
    final recorded = <MethodCall>[];

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      recorded.add(call);
      return switch (call.method) {
        'capability' => <String, Object?>{
            'available': true,
            'assurance': 'softwareGated',
            'notice': 'macOS login password authentication available.',
          },
        'authenticate' => true,
        _ => null,
      };
    });
    addTearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
    });

    const host = MacOsBiometricChannel();
    final cap = await host.capability();
    expect(cap.available, isTrue);
    expect(cap.enabledByUser, isFalse);
    expect(cap.assurance, BiometricAssurance.softwareGated);

    final ok = await host.authenticate(reason: 'Unlock vault');
    expect(ok, isTrue);
    expect(recorded.map((c) => c.method).toList(), ['capability', 'authenticate']);
    expect(recorded[1].arguments, {
      'reason': 'Unlock vault',
      'allowDevicePasscode': true,
    });
  });

  test('mobile setBiometricEnabled rolls back Rust opt-in when enrollment throws',
      () async {
    final mobileHost = _ThrowingEnrollMobileHost();
    var rustStatus = const ffi_dto.BiometricStatusDto(
      available: true,
      enabledByUser: false,
      accountId: 'acct-throw',
    );
    final bridge = FrbFreshWardenBridge(
      forceMobileMode: true,
      forceMacOsMode: false,
      mobilePlatformHost: mobileHost,
      initRustLibFn: () async {},
      configureEmbeddedClientFn: ({
        required String dbPath,
        String? serverUrl,
        required BigInt idleTimeoutSecs,
      }) async {},
      getBiometricStatusFn: () async => rustStatus,
      setBiometricUnlockFn: ({required bool enabled}) async {
        rustStatus = ffi_dto.BiometricStatusDto(
          available: true,
          enabledByUser: enabled,
          accountId: 'acct-throw',
        );
        return rustStatus;
      },
    );
    addTearDown(bridge.dispose);

    await expectLater(
      bridge.setBiometricEnabled(true),
      throwsA(isA<FreshWardenException>()),
    );
    expect(rustStatus.enabledByUser, isFalse);
  });

  test('mobile bridge fails closed when getNoBackupDir returns null', () async {
    final mobileHost = _FakeMobileHost()..noBackupDir = null;
    final bridge = FrbFreshWardenBridge(
      forceMobileMode: true,
      forceMacOsMode: false,
      mobilePlatformHost: mobileHost,
      initRustLibFn: () async {},
      configureEmbeddedClientFn: ({
        required String dbPath,
        String? serverUrl,
        required BigInt idleTimeoutSecs,
      }) async {},
    );
    addTearDown(bridge.dispose);

    await expectLater(
      bridge.getStatus(),
      throwsA(
        isA<FreshWardenException>().having(
          (e) => e.code,
          'code',
          FreshWardenErrorCode.platformUnavailable,
        ),
      ),
    );
  });
}

class _ThrowingEnrollMobileHost extends _FakeMobileHost {
  @override
  Future<bool> enrollBiometricUserKey({
    required String accountId,
    required String reason,
  }) async {
    throw PlatformException(code: 'KEYSTORE_ERROR', message: 'boom');
  }
}
