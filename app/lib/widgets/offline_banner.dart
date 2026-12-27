import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../bridge/models.dart';
import '../l10n/app_localizations.dart';
import '../state/providers.dart';

/// Displays a prominent read-only warning banner whenever the agent is offline.
class OfflineBanner extends ConsumerWidget {
  const OfflineBanner({super.key});

  Future<void> _handleRetrySync(WidgetRef ref) async {
    try {
      await ref.read(sessionProvider.notifier).sync();
    } on FreshWardenException {
      // Error is recorded in sessionProvider.error by SessionNotifier.sync().
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final isUnlocked = ref.watch(sessionProvider.select((s) => s.isUnlocked));
    final online = ref.watch(sessionProvider.select((s) => s.online));
    if (!isUnlocked || online) {
      return const SizedBox.shrink();
    }
    final isBusy = ref.watch(sessionProvider.select((s) => s.isBusy));
    final l10n = AppLocalizations.of(context);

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
                    l10n.offlineBannerTitle,
                    style: Theme.of(context).textTheme.titleSmall?.copyWith(
                          color: fgColor,
                          fontWeight: FontWeight.w600,
                        ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    l10n.offlineBannerBody,
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: fgColor,
                        ),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 12),
            OutlinedButton.icon(
              key: const Key('offline_retry_sync_button'),
              onPressed: isBusy ? null : () => _handleRetrySync(ref),
              icon: const Icon(Icons.sync, size: 16),
              label: Text(l10n.retrySync),
            ),
          ],
        ),
      ),
    );
  }
}
