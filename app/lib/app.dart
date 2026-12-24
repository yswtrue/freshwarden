import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'bridge/models.dart';
import 'features/auth/lock_screen.dart';
import 'features/auth/login_screen.dart';
import 'features/vault/desktop_shell.dart';
import 'state/providers.dart';
import 'state/settings_notifier.dart';
import 'theme/desktop_theme.dart';

/// Root FreshWarden desktop application routed by [sessionProvider].
class FreshWardenApp extends ConsumerStatefulWidget {
  const FreshWardenApp({super.key});

  @override
  ConsumerState<FreshWardenApp> createState() => _FreshWardenAppState();
}

class _FreshWardenAppState extends ConsumerState<FreshWardenApp> {
  @override
  void initState() {
    super.initState();
    Future.microtask(() => ref.read(sessionProvider.notifier).initialize());
  }

  @override
  Widget build(BuildContext context) {
    final settings = ref.watch(settingsProvider);
    final session = ref.watch(sessionProvider);

    final themeMode = switch (settings.themeMode) {
      AppThemeMode.system => ThemeMode.system,
      AppThemeMode.light => ThemeMode.light,
      AppThemeMode.dark => ThemeMode.dark,
    };

    return MaterialApp(
      title: 'FreshWarden',
      debugShowCheckedModeBanner: false,
      theme: FreshWardenTheme.light(),
      darkTheme: FreshWardenTheme.dark(),
      themeMode: themeMode,
      home: switch (session.authState) {
        SessionAuthState.loggedOut => const LoginScreen(),
        SessionAuthState.locked => const LockScreen(),
        SessionAuthState.unlocked => const DesktopShell(),
      },
    );
  }
}
