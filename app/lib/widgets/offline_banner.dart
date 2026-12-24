import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../state/providers.dart';

/// Displays a prominent read-only warning banner whenever the agent is offline.
class OfflineBanner extends ConsumerWidget {
  const OfflineBanner({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final session = ref.watch(sessionProvider);
    if (session.online) {
      return const SizedBox.shrink();
    }

    final scheme = Theme.of(context).colorScheme;
    final bgColor = scheme.tertiaryContainer;
    final fgColor = scheme.onTertiaryContainer;

    return Material(
      color: bgColor,
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
        decoration: BoxDecoration(
          border: Border(
            bottom: BorderSide(
              color: scheme.outlineVariant.withValues(alpha: 0.6),
            ),
          ),
        ),
        child: Row(
          children: [
            Icon(Icons.cloud_off_outlined, color: fgColor, size: 20),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    'Offline Read-Only Mode',
                    style: Theme.of(context).textTheme.titleSmall?.copyWith(
                          color: fgColor,
                          fontWeight: FontWeight.w600,
                        ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    'Browse, search, copy secrets, and TOTP codes remain available; writes disabled while offline.',
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: fgColor,
                        ),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 12),
            OutlinedButton.icon(
              onPressed: session.isBusy
                  ? null
                  : () => ref.read(sessionProvider.notifier).sync(),
              icon: const Icon(Icons.sync, size: 16),
              label: const Text('Retry Sync'),
            ),
          ],
        ),
      ),
    );
  }
}
