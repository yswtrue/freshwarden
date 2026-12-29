import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../l10n/app_localizations.dart';
import '../../../l10n/platform_copy.dart';
import '../../../state/providers.dart';
import '../window_lifecycle.dart';
import 'settings_common.dart';

/// Card 3: Desktop tray behavior, global Quick Access hotkey, and Auto-Type status.
class DesktopSettingsSection extends ConsumerStatefulWidget {
  const DesktopSettingsSection({
    super.key,
    required this.onFeedback,
    this.onHotkeyChanged,
  });

  final SettingsFeedbackCallback onFeedback;
  final ValueChanged<String>? onHotkeyChanged;

  @override
  ConsumerState<DesktopSettingsSection> createState() =>
      _DesktopSettingsSectionState();
}

class _DesktopSettingsSectionState
    extends ConsumerState<DesktopSettingsSection> with WidgetsBindingObserver {
  late final TextEditingController _hotkeyController;
  bool _dirtyHotkey = false;
  bool? _accessibilityTrusted;
  bool _checkingAccessibility = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _hotkeyController = TextEditingController(
      text: ref.read(settingsProvider).globalHotkey,
    );
    unawaited(_refreshAccessibilityStatus());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _hotkeyController.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      unawaited(_refreshAccessibilityStatus());
    }
  }

  Future<void> _refreshAccessibilityStatus() async {
    if (_checkingAccessibility) return;
    _checkingAccessibility = true;
    try {
      final trusted =
          await ref.read(desktopPermissionHostProvider).getAccessibilityTrusted();
      if (!mounted) return;
      setState(() {
        _accessibilityTrusted = trusted;
      });
    } finally {
      _checkingAccessibility = false;
    }
  }

  Future<void> _openAccessibilitySettings() async {
    await ref
        .read(desktopPermissionHostProvider)
        .openAccessibilitySettings(prompt: true);
  }

  void _applyHotkey() {
    final l10n = AppLocalizations.of(context);
    final platform = Theme.of(context).platform;
    final example = PlatformCopy.hotkeyExample(platform);
    final hotkey = _hotkeyController.text.trim();
    if (hotkey.isEmpty) {
      widget.onFeedback(error: l10n.hotkeyEmptyError);
      return;
    }
    if (parseHotkeyAccelerator(hotkey) == null) {
      widget.onFeedback(error: l10n.hotkeyInvalidError(hotkey, example));
      return;
    }
    ref.read(settingsProvider.notifier).setGlobalHotkey(hotkey);
    _dirtyHotkey = false;
    widget.onHotkeyChanged?.call(hotkey);
    widget.onFeedback(status: l10n.hotkeyUpdatedStatus(hotkey));
  }

  @override
  Widget build(BuildContext context) {
    ref.listen<String>(
      settingsProvider.select((s) => s.globalHotkey),
      (prev, next) {
        if (!_dirtyHotkey && prev != next && _hotkeyController.text != next) {
          _hotkeyController.text = next;
        }
      },
    );
    final l10n = AppLocalizations.of(context);
    final platform = Theme.of(context).platform;
    final scheme = Theme.of(context).colorScheme;
    final hotkeyExample = PlatformCopy.hotkeyExample(platform);
    final closeToTray = ref.watch(
      settingsProvider.select((s) => s.closeToTray),
    );
    final autoTypeStatus = ref.watch(autoTypeStatusProvider);

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              l10n.desktopSectionTitle,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              key: const Key('settings_close_to_tray_toggle'),
              contentPadding: EdgeInsets.zero,
              title: Text(PlatformCopy.closeToTrayTitle(platform, l10n)),
              subtitle: Text(l10n.closeToTraySubtitle),
              value: closeToTray,
              onChanged: (value) =>
                  ref.read(settingsProvider.notifier).setCloseToTray(value),
            ),
            const SizedBox(height: 8),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('settings_hotkey_field'),
                    controller: _hotkeyController,
                    onChanged: (_) => _dirtyHotkey = true,
                    decoration: InputDecoration(
                      labelText: l10n.globalHotkeyLabel,
                      helperText: l10n.hotkeyHelper(hotkeyExample),
                    ),
                  ),
                ),
                const SizedBox(width: 12),
                FilledButton.tonal(
                  key: const Key('settings_hotkey_apply_button'),
                  onPressed: _applyHotkey,
                  child: Text(l10n.apply),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Builder(
              builder: (context) {
                final trusted = _accessibilityTrusted;
                final isReady =
                    autoTypeStatus.available && (trusted ?? true);
                return Container(
                  key: const Key('settings_autotype_status_card'),
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: isReady
                        ? scheme.surfaceContainerHighest
                        : scheme.tertiaryContainer,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(
                      color: isReady
                          ? scheme.outlineVariant
                          : scheme.tertiary,
                    ),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        isReady
                            ? Icons.keyboard_outlined
                            : Icons.warning_amber_rounded,
                        size: 18,
                        color: isReady
                            ? scheme.primary
                            : scheme.onTertiaryContainer,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              l10n.autoTypeStatusTitle(
                                autoTypeStatus.session,
                                autoTypeStatus.available,
                              ),
                              style: Theme.of(context)
                                  .textTheme
                                  .labelLarge
                                  ?.copyWith(fontWeight: FontWeight.w600),
                            ),
                            if (autoTypeStatus.notice != null) ...[
                              const SizedBox(height: 4),
                              Text(
                                autoTypeStatus.notice!,
                                style: Theme.of(context).textTheme.bodySmall,
                              ),
                            ],
                            if (trusted != null) ...[
                              const SizedBox(height: 8),
                              Row(
                                key: const Key(
                                  'settings_accessibility_status_badge',
                                ),
                                children: [
                                  Icon(
                                    trusted
                                        ? Icons.verified_user_outlined
                                        : Icons.gpp_maybe_outlined,
                                    size: 16,
                                    color: trusted
                                        ? scheme.primary
                                        : scheme.onTertiaryContainer,
                                  ),
                                  const SizedBox(width: 6),
                                  Expanded(
                                    child: Text(
                                      trusted
                                          ? l10n.macOsAccessibilityGranted
                                          : l10n.macOsAccessibilityNotGranted,
                                      style: Theme.of(context)
                                          .textTheme
                                          .bodySmall
                                          ?.copyWith(
                                            fontWeight: FontWeight.w600,
                                            color: trusted
                                                ? scheme.onSurface
                                                : scheme.onTertiaryContainer,
                                          ),
                                    ),
                                  ),
                                ],
                              ),
                              if (!trusted) ...[
                                const SizedBox(height: 4),
                                Text(
                                  l10n.macOsAccessibilityGuide,
                                  style: Theme.of(context).textTheme.bodySmall,
                                ),
                              ],
                              const SizedBox(height: 8),
                              Wrap(
                                spacing: 8,
                                runSpacing: 6,
                                children: [
                                  FilledButton.tonalIcon(
                                    key: const Key(
                                      'settings_open_accessibility_button',
                                    ),
                                    onPressed: _openAccessibilitySettings,
                                    icon: const Icon(
                                      Icons.open_in_new_outlined,
                                      size: 16,
                                    ),
                                    label: Text(
                                      l10n.openAccessibilitySettingsButton,
                                    ),
                                  ),
                                  TextButton.icon(
                                    key: const Key(
                                      'settings_refresh_accessibility_button',
                                    ),
                                    onPressed: _refreshAccessibilityStatus,
                                    icon: const Icon(
                                      Icons.refresh_outlined,
                                      size: 16,
                                    ),
                                    label: Text(
                                      l10n.refreshPermissionStatusButton,
                                    ),
                                  ),
                                ],
                              ),
                            ],
                          ],
                        ),
                      ),
                    ],
                  ),
                );
              },
            ),
          ],
        ),
      ),
    );
  }
}
