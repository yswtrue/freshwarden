import 'dart:async';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'app.dart';
import 'bridge/frb_bridge.dart';
import 'bridge/generated/api.dart' as ffi_api;
import 'features/desktop/quick_access_window.dart';
import 'features/mobile/mobile_platform_channel.dart';

var _shuttingDownFromSignal = false;

Future<void> _handleExitSignal(ProcessSignal _) async {
  if (_shuttingDownFromSignal) return;
  _shuttingDownFromSignal = true;
  try {
    await ffi_api.shutdownAgent().timeout(const Duration(seconds: 2));
  } catch (_) {
    // Ignore errors when fw-agent is already stopped or unreachable.
  }
  exit(0);
}

void _registerDesktopSignalHandlers() {
  if (!isDesktopPlatform) return;
  try {
    ProcessSignal.sigint.watch().listen(_handleExitSignal);
  } catch (_) {}
  if (!Platform.isWindows) {
    try {
      ProcessSignal.sigterm.watch().listen(_handleExitSignal);
    } catch (_) {}
  }
}

Future<void> main() async {
  enableDesktopMultiWindowIfSupported();
  WidgetsFlutterBinding.ensureInitialized();
  try {
    await FrbFreshWardenBridge.ensureRustLibInitialized();
  } catch (_) {
    // Bridge surfaces initialization errors cleanly via FreshWardenException.
  }
  _registerDesktopSignalHandlers();
  runApp(
    ProviderScope(
      child: FreshWardenApp(enableDesktopHosts: isDesktopPlatform),
    ),
  );
}
