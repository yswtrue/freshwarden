import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../bridge/models.dart';
import '../../../l10n/app_localizations.dart';
import '../../../state/providers.dart';
import '../../common/copy_toast.dart';
import 'settings_common.dart';

/// Card 4: Built-in SSH Agent status and `SSH_AUTH_SOCK` copy control.
class SshAgentSection extends ConsumerWidget {
  const SshAgentSection({
    super.key,
    required this.onFeedback,
  });

  final SettingsFeedbackCallback onFeedback;

  Future<void> _copySshSocketPath(
    BuildContext context,
    String socketPath,
  ) async {
    await Clipboard.setData(ClipboardData(text: socketPath));
    if (!context.mounted) return;
    final l10n = AppLocalizations.of(context);
    onFeedback(status: l10n.sshSocketCopied);
    showCopyToast(context, l10n.sshSocketCopied);
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final sshStatusAsync = ref.watch(sshAgentStatusProvider);

    return Card(
      key: const Key('settings_ssh_agent_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    l10n.sshAgentTitle,
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                ),
                IconButton(
                  key: const Key('settings_ssh_refresh_button'),
                  tooltip: l10n.refreshSshAgentStatus,
                  onPressed: () => ref.invalidate(sshAgentStatusProvider),
                  icon: const Icon(Icons.refresh, size: 18),
                ),
              ],
            ),
            const SizedBox(height: 8),
            sshStatusAsync.when(
              loading: () => const Padding(
                padding: EdgeInsets.symmetric(vertical: 8),
                child: LinearProgressIndicator(),
              ),
              error: (err, _) => Text(
                l10n.sshAgentQueryError(
                  err is FreshWardenException
                      ? err.message
                      : err.runtimeType.toString(),
                ),
                style: TextStyle(color: scheme.error),
              ),
              data: (ssh) => Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    children: [
                      Icon(
                        ssh.running
                            ? Icons.terminal_outlined
                            : Icons.cancel_outlined,
                        size: 18,
                        color: ssh.running
                            ? scheme.primary
                            : scheme.onSurfaceVariant,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          l10n.sshAgentStatusLabel(ssh.running),
                          style: Theme.of(context)
                              .textTheme
                              .bodyMedium
                              ?.copyWith(fontWeight: FontWeight.w600),
                        ),
                      ),
                      Text(
                        l10n.sshAgentKeysCount(ssh.keyCount),
                        key: const Key('settings_ssh_key_count'),
                        style: Theme.of(context).textTheme.labelMedium,
                      ),
                    ],
                  ),
                  if (ssh.socketPath != null && ssh.socketPath!.isNotEmpty) ...[
                    const SizedBox(height: 10),
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: scheme.surfaceContainerHighest,
                        borderRadius: BorderRadius.circular(8),
                      ),
                      child: Row(
                        children: [
                          Expanded(
                            child: SelectableText(
                              'SSH_AUTH_SOCK=${ssh.socketPath!}',
                              key: const Key('settings_ssh_socket_path'),
                              style: Theme.of(context)
                                  .textTheme
                                  .bodySmall
                                  ?.copyWith(fontFamily: 'monospace'),
                            ),
                          ),
                          const SizedBox(width: 8),
                          OutlinedButton.icon(
                            key: const Key('settings_ssh_copy_socket_button'),
                            onPressed: () => unawaited(
                              _copySshSocketPath(context, ssh.socketPath!),
                            ),
                            icon: const Icon(Icons.copy, size: 16),
                            label: Text(l10n.copySshAuthSock),
                          ),
                        ],
                      ),
                    ),
                  ],
                  if (ssh.usingFallback) ...[
                    const SizedBox(height: 10),
                    Container(
                      key: const Key('settings_ssh_fallback_notice'),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: scheme.tertiaryContainer,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: scheme.tertiary),
                      ),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Icon(
                            Icons.warning_amber_rounded,
                            size: 18,
                            color: scheme.onTertiaryContainer,
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              ssh.notice ?? l10n.sshFallbackNotice,
                              style: Theme.of(context)
                                  .textTheme
                                  .bodySmall
                                  ?.copyWith(color: scheme.onTertiaryContainer),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ] else if (ssh.notice != null && ssh.notice!.isNotEmpty) ...[
                    const SizedBox(height: 8),
                    Text(
                      ssh.notice!,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
