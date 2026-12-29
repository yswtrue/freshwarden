import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../l10n/app_localizations.dart';
import '../../../state/providers.dart';
import 'account_action_dialogs.dart';
import 'settings_common.dart';

/// Card 5: Vault export, master password rotation, and account deletion actions.
class AccountActionsSection extends ConsumerWidget {
  const AccountActionsSection({
    super.key,
    required this.onFeedback,
  });

  final SettingsFeedbackCallback onFeedback;

  Future<void> _showExportVaultDialog(
    BuildContext context,
    WidgetRef ref,
  ) async {
    final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
    String? completedViaCallback;
    final result = await showDialog<String>(
      context: context,
      builder: (_) => ExportVaultDialog(
        clipboardClearDuration: clearAfter,
        onCompleted: (msg) => completedViaCallback = msg,
      ),
    );
    final effectiveResult = result ?? completedViaCallback;
    if (!context.mounted || effectiveResult == null) return;
    onFeedback(status: effectiveResult);
  }

  Future<void> _showChangePasswordDialog(
    BuildContext context,
    WidgetRef ref,
  ) async {
    final changed = await showDialog<bool>(
      context: context,
      builder: (_) => const ChangePasswordDialog(),
    );
    if (!context.mounted || changed != true) return;
    final l10n = AppLocalizations.of(context);
    onFeedback(status: l10n.changePasswordSuccess);
  }

  Future<void> _showDeleteAccountDialog(
    BuildContext context,
    WidgetRef ref,
  ) async {
    final deleted = await showDialog<bool>(
      context: context,
      builder: (_) => const DeleteAccountDialog(),
    );
    if (!context.mounted || deleted != true) return;
    final l10n = AppLocalizations.of(context);
    onFeedback(status: l10n.deleteAccountSuccess);
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final isUnlocked = ref.watch(sessionProvider.select((s) => s.isUnlocked));
    if (!isUnlocked) {
      return const SizedBox.shrink();
    }
    final online = ref.watch(sessionProvider.select((s) => s.online));
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;

    return Padding(
      padding: const EdgeInsets.only(top: 16),
      child: Card(
        key: const Key('settings_account_actions_card'),
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                l10n.accountActionsTitle,
                style: Theme.of(context).textTheme.titleMedium,
              ),
              if (!online) ...[
                const SizedBox(height: 8),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: scheme.tertiaryContainer,
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Text(
                    l10n.accountActionsOfflineNotice,
                    style: Theme.of(context)
                        .textTheme
                        .bodySmall
                        ?.copyWith(color: scheme.onTertiaryContainer),
                  ),
                ),
              ],
              const SizedBox(height: 12),
              Wrap(
                spacing: 12,
                runSpacing: 8,
                children: [
                  OutlinedButton.icon(
                    key: const Key('settings_export_vault_button'),
                    onPressed: () => _showExportVaultDialog(context, ref),
                    icon: const Icon(Icons.download_outlined),
                    label: Text(l10n.exportVaultButton),
                  ),
                  OutlinedButton.icon(
                    key: const Key('settings_change_password_button'),
                    onPressed: online
                        ? () => _showChangePasswordDialog(context, ref)
                        : null,
                    icon: const Icon(Icons.password_outlined),
                    label: Text(l10n.changePasswordButton),
                  ),
                  FilledButton.icon(
                    key: const Key('settings_delete_account_button'),
                    style: FilledButton.styleFrom(
                      backgroundColor: scheme.error,
                      foregroundColor: scheme.onError,
                    ),
                    onPressed: online
                        ? () => _showDeleteAccountDialog(context, ref)
                        : null,
                    icon: const Icon(Icons.delete_forever_outlined),
                    label: Text(l10n.deleteAccountButton),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}
