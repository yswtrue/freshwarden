import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../l10n/app_localizations.dart';
import '../../../state/providers.dart';
import '../../../state/settings_notifier.dart';

/// Card 8: Theme mode and UI language controls.
class AppearanceSection extends ConsumerWidget {
  const AppearanceSection({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final themeMode = ref.watch(settingsProvider.select((s) => s.themeMode));
    final language = ref.watch(settingsProvider.select((s) => s.language));

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              l10n.appearanceTitle,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 10),
            SegmentedButton<AppThemeMode>(
              segments: [
                ButtonSegment(
                  value: AppThemeMode.system,
                  label: Text(l10n.themeSystem),
                ),
                ButtonSegment(
                  value: AppThemeMode.light,
                  label: Text(l10n.themeLight),
                ),
                ButtonSegment(
                  value: AppThemeMode.dark,
                  label: Text(l10n.themeDark),
                ),
              ],
              selected: {themeMode},
              onSelectionChanged: (selection) {
                ref
                    .read(settingsProvider.notifier)
                    .setThemeMode(selection.first);
              },
            ),
            const SizedBox(height: 16),
            Text(
              l10n.languageTitle,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 10),
            KeyedSubtree(
              key: ValueKey<AppLanguage>(language),
              child: DropdownButtonFormField<AppLanguage>(
                key: const Key('settings_language_dropdown'),
                initialValue: language,
                isExpanded: true,
                decoration: const InputDecoration(
                  prefixIcon: Icon(Icons.language),
                ),
                items: [
                  DropdownMenuItem(
                    value: AppLanguage.system,
                    child: Text(l10n.languageSystem),
                  ),
                  DropdownMenuItem(
                    value: AppLanguage.en,
                    child: Text(l10n.languageEnglish),
                  ),
                  DropdownMenuItem(
                    value: AppLanguage.zh,
                    child: Text(l10n.languageChinese),
                  ),
                ],
                onChanged: (value) {
                  if (value != null) {
                    ref.read(settingsProvider.notifier).setLanguage(value);
                  }
                },
              ),
            ),
          ],
        ),
      ),
    );
  }
}
