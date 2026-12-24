import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'bridge/models.dart';
import 'features/auth/lock_screen.dart';
import 'features/auth/login_screen.dart';
import 'state/providers.dart';
import 'state/settings_notifier.dart';
import 'theme/desktop_theme.dart';
import 'widgets/offline_banner.dart';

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
        SessionAuthState.unlocked => const _UnlockedVaultPreview(),
      },
    );
  }
}

/// Interim unlocked vault view used until Task 6 replaces it with the three-pane shell.
class _UnlockedVaultPreview extends ConsumerStatefulWidget {
  const _UnlockedVaultPreview();

  @override
  ConsumerState<_UnlockedVaultPreview> createState() =>
      _UnlockedVaultPreviewState();
}

class _UnlockedVaultPreviewState extends ConsumerState<_UnlockedVaultPreview> {
  bool _revealPassword = false;
  String? _lastItemId;

  @override
  Widget build(BuildContext context) {
    final session = ref.watch(sessionProvider);
    final vault = ref.watch(vaultProvider);

    if (_lastItemId != vault.selectedItem?.id) {
      _lastItemId = vault.selectedItem?.id;
      _revealPassword = false;
    }

    final selected = vault.selectedItem;
    final loginData = selected?.data is LoginData
        ? selected!.data as LoginData
        : null;

    return Scaffold(
      appBar: AppBar(
        title: const Text('FreshWarden — Vault Unlocked'),
        actions: [
          Tooltip(
            message: session.online
                ? 'Create a new vault item'
                : 'Disabled in offline read-only mode',
            child: FilledButton.icon(
              key: const Key('new_item_button'),
              onPressed: session.online ? () {} : null,
              icon: const Icon(Icons.add, size: 18),
              label: const Text('New Item'),
            ),
          ),
          const SizedBox(width: 8),
          IconButton(
            key: const Key('sync_vault_button'),
            tooltip: 'Sync Vault',
            onPressed: session.isBusy
                ? null
                : () async {
                    try {
                      await ref.read(sessionProvider.notifier).sync();
                    } on FreshWardenException {
                      // Error is recorded in sessionProvider.error.
                    }
                  },
            icon: const Icon(Icons.sync),
          ),
          IconButton(
            key: const Key('lock_vault_button'),
            tooltip: 'Lock Vault',
            onPressed: () => ref.read(sessionProvider.notifier).lock(),
            icon: const Icon(Icons.lock_outline),
          ),
          const SizedBox(width: 8),
        ],
      ),
      body: Column(
        children: [
          const OfflineBanner(),
          Expanded(
            child: Row(
              children: [
                SizedBox(
                  width: 260,
                  child: ListView.builder(
                    itemCount: vault.items.length,
                    itemBuilder: (context, index) {
                      final item = vault.items[index];
                      return ListTile(
                        selected: item.id == vault.selectedItemId,
                        title: Text(item.name),
                        subtitle: item.subtitle != null
                            ? Text(item.subtitle!)
                            : null,
                        onTap: () => ref
                            .read(vaultProvider.notifier)
                            .selectItem(item.id),
                      );
                    },
                  ),
                ),
                const VerticalDivider(width: 1),
                Expanded(
                  child: selected == null
                      ? const Center(
                          child: Text('Select an item to inspect details.'),
                        )
                      : Padding(
                          padding: const EdgeInsets.all(24),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                selected.name,
                                style:
                                    Theme.of(context).textTheme.headlineSmall,
                              ),
                              const SizedBox(height: 16),
                              if (loginData != null) ...[
                                if (loginData.username != null) ...[
                                  Text(
                                    'Username',
                                    style:
                                        Theme.of(context).textTheme.labelMedium,
                                  ),
                                  const SizedBox(height: 4),
                                  Text(loginData.username!),
                                  const SizedBox(height: 12),
                                ],
                                if (loginData.password != null) ...[
                                  Text(
                                    'Password',
                                    style:
                                        Theme.of(context).textTheme.labelMedium,
                                  ),
                                  const SizedBox(height: 4),
                                  Row(
                                    children: [
                                      Expanded(
                                        child: Text(
                                          _revealPassword
                                              ? loginData.password!
                                              : '••••••••••••',
                                          style: FreshWardenTheme.monospace(
                                            context,
                                          ),
                                        ),
                                      ),
                                      IconButton(
                                        key: const Key(
                                          'reveal_password_button',
                                        ),
                                        tooltip: _revealPassword
                                            ? 'Hide password'
                                            : 'Reveal password',
                                        onPressed: () {
                                          setState(() {
                                            _revealPassword = !_revealPassword;
                                          });
                                        },
                                        icon: Icon(
                                          _revealPassword
                                              ? Icons.visibility_off_outlined
                                              : Icons.visibility_outlined,
                                        ),
                                      ),
                                      IconButton(
                                        tooltip: 'Copy password',
                                        onPressed: () => ref
                                            .read(bridgeProvider)
                                            .copySensitive(
                                              loginData.password!,
                                            ),
                                        icon: const Icon(Icons.copy_outlined),
                                      ),
                                    ],
                                  ),
                                ],
                              ],
                            ],
                          ),
                        ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
