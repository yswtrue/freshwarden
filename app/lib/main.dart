import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'app.dart';
import 'bridge/frb_bridge.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    await FrbFreshWardenBridge.ensureRustLibInitialized();
  } catch (_) {
    // Bridge surfaces initialization errors cleanly via FreshWardenException.
  }
  runApp(
    const ProviderScope(
      child: FreshWardenApp(enableDesktopHosts: true),
    ),
  );
}
