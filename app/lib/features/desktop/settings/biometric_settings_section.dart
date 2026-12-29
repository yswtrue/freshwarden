import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../bridge/models.dart';
import '../../../l10n/app_localizations.dart';
import '../../../l10n/platform_copy.dart';
import '../../../state/providers.dart';
import 'settings_common.dart';

/// Card 2: Opt-in biometric unlock and auto-prompt preferences.
class BiometricSettingsSection extends ConsumerWidget {
  const BiometricSettingsSection({
    super.key,
    required this.onFeedback,
  });

  final SettingsFeedbackCallback onFeedback;

  Future<void> _toggleBiometrics(
    BuildContext context,
    WidgetRef ref,
    bool enabled,
  ) async {
    onFeedback();
    try {
      await ref
          .read(settingsProvider.notifier)
          .setBiometricUnlockEnabled(enabled);
      if (!context.mounted) return;
      final l10n = AppLocalizations.of(context);
      onFeedback(
        status: enabled
            ? l10n.biometricEnabledStatus
            : l10n.biometricDisabledStatus,
      );
    } on FreshWardenException catch (e) {
      if (!context.mounted) return;
      onFeedback(error: e.message);
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final platform = Theme.of(context).platform;
    final scheme = Theme.of(context).colorScheme;
    final bio = ref.watch(
      sessionProvider.select((s) => s.biometricCapability),
    );
    final biometricUnlockEnabled = ref.watch(
      settingsProvider.select((s) => s.biometricUnlockEnabled),
    );
    final autoPromptSystemAuthOnLock = ref.watch(
      settingsProvider.select((s) => s.autoPromptSystemAuthOnLock),
    );

    final isBioAvailable = bio?.available ?? false;
    final isBioEnabled = bio?.enabledByUser ?? biometricUnlockEnabled;
    final isSoftwareGated =
        bio?.assurance == BiometricAssurance.softwareGated;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              l10n.biometricSectionTitle,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              key: const Key('settings_biometric_toggle'),
              contentPadding: EdgeInsets.zero,
              title: Text(l10n.enableBiometricTitle),
              subtitle: Text(
                (!isBioAvailable && (bio?.notice?.trim().isNotEmpty ?? false))
                    ? bio!.notice!
                    : PlatformCopy.biometricEnableSubtitle(
                        platform,
                        l10n,
                        available: isBioAvailable,
                      ),
              ),
              value: isBioEnabled,
              onChanged: isBioAvailable
                  ? (enabled) => _toggleBiometrics(context, ref, enabled)
                  : null,
            ),
            SwitchListTile(
              key: const Key('settings_biometric_auto_prompt_toggle'),
              contentPadding: EdgeInsets.zero,
              title: Text(l10n.autoPromptSystemAuthTitle),
              subtitle: Text(l10n.autoPromptSystemAuthSubtitle),
              value: isBioEnabled && autoPromptSystemAuthOnLock,
              onChanged: (isBioAvailable && isBioEnabled)
                  ? (enabled) => ref
                      .read(settingsProvider.notifier)
                      .setAutoPromptSystemAuthOnLock(enabled)
                  : null,
            ),
            if (isSoftwareGated) ...[
              const SizedBox(height: 8),
              Container(
                key: const Key('settings_biometric_software_warning'),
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
                        bio?.notice ??
                            PlatformCopy.softwareGatedBiometricNotice(
                              platform,
                              l10n,
                            ),
                        style: Theme.of(context)
                            .textTheme
                            .bodySmall
                            ?.copyWith(color: scheme.onTertiaryContainer),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
