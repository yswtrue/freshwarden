import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'bridge/models.dart';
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
        SessionAuthState.loggedOut => const _PlaceholderScreen(
            title: 'FreshWarden — Sign In',
            subtitle: 'Authentication flow will be wired in Task 5.',
          ),
        SessionAuthState.locked => _PlaceholderScreen(
            title: 'FreshWarden — Locked',
            subtitle: session.email != null
                ? 'Locked account: ${session.email}'
                : 'Vault locked.',
          ),
        SessionAuthState.unlocked => _PlaceholderScreen(
            title: 'FreshWarden — Vault Unlocked',
            subtitle: session.online ? 'Online' : 'Offline (Read-Only)',
          ),
      },
    );
  }
}

class _PlaceholderScreen extends StatelessWidget {
  const _PlaceholderScreen({
    required this.title,
    required this.subtitle,
  });

  final String title;
  final String subtitle;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(title, style: Theme.of(context).textTheme.headlineSmall),
            const SizedBox(height: 8),
            Text(subtitle, style: Theme.of(context).textTheme.bodyMedium),
          ],
        ),
      ),
    );
  }
}
