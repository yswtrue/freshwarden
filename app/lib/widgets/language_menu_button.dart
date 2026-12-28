import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n/app_localizations.dart';
import '../state/providers.dart';

/// Compact popup menu button for switching UI language (`System` / `English` / `简体中文`).
class LanguageMenuButton extends ConsumerWidget {
  const LanguageMenuButton({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final currentLanguage =
        ref.watch(settingsProvider.select((s) => s.language));

    PopupMenuItem<AppLanguage> item(AppLanguage value, String label) {
      final selected = currentLanguage == value;
      return PopupMenuItem<AppLanguage>(
        value: value,
        child: Row(
          children: [
            SizedBox(
              width: 20,
              child: selected ? const Icon(Icons.check, size: 16) : null,
            ),
            const SizedBox(width: 8),
            Text(label),
          ],
        ),
      );
    }

    return PopupMenuButton<AppLanguage>(
      icon: const Icon(Icons.language),
      tooltip: l10n.languageTitle,
      initialValue: currentLanguage,
      onSelected: (lang) =>
          ref.read(settingsProvider.notifier).setLanguage(lang),
      itemBuilder: (_) => [
        item(AppLanguage.system, l10n.languageSystem),
        item(AppLanguage.en, l10n.languageEnglish),
        item(AppLanguage.zh, l10n.languageChinese),
      ],
    );
  }
}
