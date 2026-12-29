import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../l10n/app_localizations.dart';
import '../../../l10n/platform_copy.dart';
import '../../../state/providers.dart';
import '../../../state/settings_notifier.dart';
import 'settings_common.dart';

/// Card 1: Auto-lock timeout, clipboard auto-clear, mobile background lock, and
/// restart-requires-master-password policy.
class SecurityTimeoutsSection extends ConsumerStatefulWidget {
  const SecurityTimeoutsSection({
    super.key,
    required this.showMobileLayout,
    required this.onFeedback,
  });

  final bool showMobileLayout;
  final SettingsFeedbackCallback onFeedback;

  @override
  ConsumerState<SecurityTimeoutsSection> createState() =>
      _SecurityTimeoutsSectionState();
}

class _SecurityTimeoutsSectionState
    extends ConsumerState<SecurityTimeoutsSection> {
  late final TextEditingController _autoLockController;
  late final TextEditingController _clipboardClearController;
  bool _dirtyAutoLock = false;
  bool _dirtyClipboard = false;

  @override
  void initState() {
    super.initState();
    final settings = ref.read(settingsProvider);
    _autoLockController = TextEditingController(
      text: settings.autoLockTimeoutSeconds.toString(),
    );
    _clipboardClearController = TextEditingController(
      text: settings.clipboardClearSeconds.toString(),
    );
  }

  @override
  void dispose() {
    _autoLockController.dispose();
    _clipboardClearController.dispose();
    super.dispose();
  }

  void _saveTimeouts() {
    final l10n = AppLocalizations.of(context);
    final autoLockOnExitOnly = ref.read(settingsProvider).autoLockOnExitOnly;
    final autoLock = int.tryParse(_autoLockController.text.trim());
    final clipClear = int.tryParse(_clipboardClearController.text.trim());
    if (!autoLockOnExitOnly &&
        (autoLock == null || autoLock < 30 || autoLock > 86400)) {
      widget.onFeedback(error: l10n.timeoutAutoLockError);
      return;
    }
    if (clipClear == null || clipClear < 5 || clipClear > 300) {
      widget.onFeedback(error: l10n.timeoutClipboardError);
      return;
    }
    final notifier = ref.read(settingsProvider.notifier);
    if (!autoLockOnExitOnly && autoLock != null) {
      notifier.setAutoLockTimeoutSeconds(autoLock);
    }
    notifier.setClipboardClearSeconds(clipClear);
    _dirtyAutoLock = false;
    _dirtyClipboard = false;
    widget.onFeedback(status: l10n.timeoutSaved);
  }

  @override
  Widget build(BuildContext context) {
    ref.listen<AppSettings>(settingsProvider, (prev, next) {
      if (!_dirtyAutoLock &&
          prev?.autoLockTimeoutSeconds != next.autoLockTimeoutSeconds) {
        final nextText = next.autoLockTimeoutSeconds.toString();
        if (_autoLockController.text != nextText) {
          _autoLockController.text = nextText;
        }
      }
      if (!_dirtyClipboard &&
          prev?.clipboardClearSeconds != next.clipboardClearSeconds) {
        final nextText = next.clipboardClearSeconds.toString();
        if (_clipboardClearController.text != nextText) {
          _clipboardClearController.text = nextText;
        }
      }
    });
    final l10n = AppLocalizations.of(context);
    final platform = Theme.of(context).platform;
    final scheme = Theme.of(context).colorScheme;
    final autoLockOnExitOnly = ref.watch(
      settingsProvider.select((s) => s.autoLockOnExitOnly),
    );
    final lockOnBackground = widget.showMobileLayout
        ? ref.watch(mobileLockOnBackgroundProvider)
        : false;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              l10n.securityAndTimeouts,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              key: const Key('settings_auto_lock_on_exit_only_toggle'),
              contentPadding: EdgeInsets.zero,
              title: Text(l10n.autoLockOnExitOnlyTitle),
              subtitle: Text(l10n.autoLockOnExitOnlySubtitle),
              value: autoLockOnExitOnly,
              onChanged: (value) {
                ref
                    .read(settingsProvider.notifier)
                    .setAutoLockOnExitOnly(value);
                widget.onFeedback(status: l10n.timeoutSaved);
              },
            ),
            const SizedBox(height: 12),
            if (widget.showMobileLayout)
              Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  TextField(
                    key: const Key('settings_auto_lock_field'),
                    controller: _autoLockController,
                    enabled: !autoLockOnExitOnly,
                    keyboardType: TextInputType.number,
                    onChanged: (_) => _dirtyAutoLock = true,
                    decoration: InputDecoration(
                      labelText: l10n.autoLockTimeoutLabel,
                      helperText: l10n.autoLockTimeoutHelper,
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    key: const Key('settings_clipboard_clear_field'),
                    controller: _clipboardClearController,
                    keyboardType: TextInputType.number,
                    onChanged: (_) => _dirtyClipboard = true,
                    decoration: InputDecoration(
                      labelText: l10n.clipboardClearLabel,
                      helperText: l10n.clipboardClearHelper,
                    ),
                  ),
                  const SizedBox(height: 8),
                  SwitchListTile(
                    key: const Key('settings_mobile_lock_background_toggle'),
                    contentPadding: EdgeInsets.zero,
                    title: Text(l10n.lockInBackgroundTitle),
                    subtitle: Text(l10n.lockInBackgroundSubtitle),
                    value: lockOnBackground,
                    onChanged: autoLockOnExitOnly
                        ? null
                        : (value) => ref
                            .read(mobileLockOnBackgroundProvider.notifier)
                            .setEnabled(value),
                  ),
                ],
              )
            else
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      key: const Key('settings_auto_lock_field'),
                      controller: _autoLockController,
                      enabled: !autoLockOnExitOnly,
                      keyboardType: TextInputType.number,
                      onChanged: (_) => _dirtyAutoLock = true,
                      decoration: InputDecoration(
                        labelText: l10n.autoLockTimeoutLabel,
                        helperText: l10n.autoLockTimeoutHelper,
                      ),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: TextField(
                      key: const Key('settings_clipboard_clear_field'),
                      controller: _clipboardClearController,
                      keyboardType: TextInputType.number,
                      onChanged: (_) => _dirtyClipboard = true,
                      decoration: InputDecoration(
                        labelText: l10n.clipboardClearLabel,
                        helperText: l10n.clipboardClearHelper,
                      ),
                    ),
                  ),
                ],
              ),
            const SizedBox(height: 12),
            Align(
              alignment: Alignment.centerRight,
              child: FilledButton(
                key: const Key('settings_save_timeouts_button'),
                onPressed: _saveTimeouts,
                child: Text(l10n.saveTimeouts),
              ),
            ),
            const SizedBox(height: 12),
            Container(
              key: const Key('settings_restart_master_password_notice'),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: scheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(Icons.shield_outlined, size: 18, color: scheme.primary),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      PlatformCopy.restartPolicyNotice(
                        platform,
                        l10n,
                        isMobile: widget.showMobileLayout,
                      ),
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
