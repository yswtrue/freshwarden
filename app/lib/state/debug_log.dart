import 'dart:developer' as developer;

import 'package:flutter/foundation.dart';

/// In-memory non-secret ring buffer for Flutter UI diagnostic logs.
///
/// Mirrors entries to `dart:developer` `log()` (never `print()`), and MUST
/// never be passed passwords, tokens, keys, TOTP secrets, or decrypted vault fields.
class AppDebugLog {
  AppDebugLog._();

  static const int _maxEntries = 300;
  static final List<String> _entries = <String>[];
  static final ValueNotifier<bool> debugMode = ValueNotifier<bool>(false);

  static void record(
    String category,
    String message, {
    bool isDebug = false,
  }) {
    if (isDebug && !debugMode.value) return;
    final ts = DateTime.now().toUtc().toIso8601String();
    final level = isDebug ? 'DEBUG' : 'INFO';
    final line = '$ts [$level] ui::$category: $message';
    if (_entries.length >= _maxEntries) {
      _entries.removeAt(0);
    }
    _entries.add(line);
    developer.log(
      message,
      name: 'freshwarden.$category',
      level: isDebug ? 500 : 800,
    );
  }

  static List<String> entries() => List<String>.unmodifiable(_entries);

  static void clear() {
    _entries.clear();
  }
}
