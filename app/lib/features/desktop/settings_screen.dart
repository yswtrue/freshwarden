import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../l10n/platform_copy.dart';
import '../../state/providers.dart';
import '../../state/settings_notifier.dart';
import '../mobile/mobile_platform_channel.dart';
import 'window_lifecycle.dart';

/// Settings screen for lock/clipboard timeouts, restart-requires-password
/// policy, opt-in biometrics, and (on desktop) tray lifecycle, global hotkey,
/// Auto-Type status, and SSH Agent.
class SettingsScreen extends ConsumerStatefulWidget {
  const SettingsScreen({
    super.key,
    this.onHotkeyChanged,
    this.isMobile,
  });

  final ValueChanged<String>? onHotkeyChanged;
  final bool? isMobile;

  @override
  ConsumerState<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends ConsumerState<SettingsScreen> {
  late final TextEditingController _autoLockController;
  late final TextEditingController _clipboardClearController;
  late final TextEditingController _hotkeyController;
  String? _statusMessage;
  String? _errorMessage;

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
    _hotkeyController = TextEditingController(text: settings.globalHotkey);
  }

  @override
  void dispose() {
    _autoLockController.dispose();
    _clipboardClearController.dispose();
    _hotkeyController.dispose();
    super.dispose();
  }

  void _saveTimeouts() {
    final l10n = AppLocalizations.of(context);
    final autoLock = int.tryParse(_autoLockController.text.trim());
    final clipClear = int.tryParse(_clipboardClearController.text.trim());
    if (autoLock == null || autoLock < 30 || autoLock > 86400) {
      setState(() {
        _errorMessage = l10n.timeoutAutoLockError;
        _statusMessage = null;
      });
      return;
    }
    if (clipClear == null || clipClear < 5 || clipClear > 300) {
      setState(() {
        _errorMessage = l10n.timeoutClipboardError;
        _statusMessage = null;
      });
      return;
    }
    final notifier = ref.read(settingsProvider.notifier);
    notifier.setAutoLockTimeoutSeconds(autoLock);
    notifier.setClipboardClearSeconds(clipClear);
    setState(() {
      _errorMessage = null;
      _statusMessage = l10n.timeoutSaved;
    });
  }

  void _applyHotkey() {
    final l10n = AppLocalizations.of(context);
    final platform = Theme.of(context).platform;
    final example = PlatformCopy.hotkeyExample(platform);
    final hotkey = _hotkeyController.text.trim();
    if (hotkey.isEmpty) {
      setState(() {
        _errorMessage = l10n.hotkeyEmptyError;
        _statusMessage = null;
      });
      return;
    }
    if (parseHotkeyAccelerator(hotkey) == null) {
      setState(() {
        _errorMessage = l10n.hotkeyInvalidError(hotkey, example);
        _statusMessage = null;
      });
      return;
    }
    ref.read(settingsProvider.notifier).setGlobalHotkey(hotkey);
    widget.onHotkeyChanged?.call(hotkey);
    setState(() {
      _errorMessage = null;
      _statusMessage = l10n.hotkeyUpdatedStatus(hotkey);
    });
  }

  Future<void> _copySshSocketPath(String socketPath) async {
    await Clipboard.setData(ClipboardData(text: socketPath));
    if (!mounted) return;
    final l10n = AppLocalizations.of(context);
    setState(() {
      _errorMessage = null;
      _statusMessage = l10n.sshSocketCopied;
    });
  }

  Future<void> _toggleBiometrics(bool enabled) async {
    setState(() {
      _errorMessage = null;
      _statusMessage = null;
    });
    try {
      await ref
          .read(settingsProvider.notifier)
          .setBiometricUnlockEnabled(enabled);
      if (!mounted) return;
      final l10n = AppLocalizations.of(context);
      setState(() {
        _statusMessage = enabled
            ? l10n.biometricEnabledStatus
            : l10n.biometricDisabledStatus;
      });
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = e.message;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final platform = Theme.of(context).platform;
    final hotkeyExample = PlatformCopy.hotkeyExample(platform);
    final settings = ref.watch(settingsProvider);
    final session = ref.watch(sessionProvider);
    final showMobileLayout = widget.isMobile ?? isMobileViewport(context);
    final lockOnBackground = showMobileLayout
        ? ref.watch(mobileLockOnBackgroundProvider)
        : false;
    final autoTypeStatus =
        showMobileLayout ? null : ref.watch(autoTypeStatusProvider);
    final sshStatusAsync =
        showMobileLayout ? null : ref.watch(sshAgentStatusProvider);
    final bio = session.biometricCapability;
    final scheme = Theme.of(context).colorScheme;
    final isBioAvailable = bio?.available ?? false;
    final isBioEnabled = bio?.enabledByUser ?? settings.biometricUnlockEnabled;
    final isSoftwareGated =
        bio?.assurance == BiometricAssurance.softwareGated;

    return Scaffold(
      appBar: AppBar(
        title: Text(l10n.settingsTitle),
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 720),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (_errorMessage != null)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 12),
                    child: Text(
                      _errorMessage!,
                      style: TextStyle(color: scheme.error),
                    ),
                  ),
                if (_statusMessage != null)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 12),
                    child: Text(
                      _statusMessage!,
                      style: TextStyle(color: scheme.primary),
                    ),
                  ),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Text(
                          l10n.securityAndTimeouts,
                          style: Theme.of(context).textTheme.titleMedium,
                        ),
                        const SizedBox(height: 12),
                        if (showMobileLayout)
                          Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              TextField(
                                key: const Key('settings_auto_lock_field'),
                                controller: _autoLockController,
                                keyboardType: TextInputType.number,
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
                                decoration: InputDecoration(
                                  labelText: l10n.clipboardClearLabel,
                                  helperText: l10n.clipboardClearHelper,
                                ),
                              ),
                              const SizedBox(height: 8),
                              SwitchListTile(
                                key: const Key(
                                  'settings_mobile_lock_background_toggle',
                                ),
                                contentPadding: EdgeInsets.zero,
                                title: Text(l10n.lockInBackgroundTitle),
                                subtitle: Text(l10n.lockInBackgroundSubtitle),
                                value: lockOnBackground,
                                onChanged: (value) => ref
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
                                  keyboardType: TextInputType.number,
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
                              Icon(Icons.shield_outlined,
                                  size: 18, color: scheme.primary),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  PlatformCopy.restartPolicyNotice(
                                    platform,
                                    l10n,
                                    isMobile: showMobileLayout,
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
                ),
                const SizedBox(height: 16),
                Card(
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
                            PlatformCopy.biometricEnableSubtitle(
                              platform,
                              l10n,
                              available: isBioAvailable,
                            ),
                          ),
                          value: isBioEnabled,
                          onChanged: isBioAvailable ? _toggleBiometrics : null,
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
                                        PlatformCopy
                                            .softwareGatedBiometricNotice(
                                          platform,
                                          l10n,
                                        ),
                                    style: Theme.of(context)
                                        .textTheme
                                        .bodySmall
                                        ?.copyWith(
                                          color: scheme.onTertiaryContainer,
                                        ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
                if (!showMobileLayout) ...[
                  const SizedBox(height: 16),
                  Card(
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
                            title: Text(
                              PlatformCopy.closeToTrayTitle(platform, l10n),
                            ),
                            subtitle: Text(l10n.closeToTraySubtitle),
                            value: settings.closeToTray,
                            onChanged: (value) => ref
                                .read(settingsProvider.notifier)
                                .setCloseToTray(value),
                          ),
                          const SizedBox(height: 8),
                          Row(
                            children: [
                              Expanded(
                                child: TextField(
                                  key: const Key('settings_hotkey_field'),
                                  controller: _hotkeyController,
                                  decoration: InputDecoration(
                                    labelText: l10n.globalHotkeyLabel,
                                    helperText:
                                        l10n.hotkeyHelper(hotkeyExample),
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
                          Container(
                            key: const Key('settings_autotype_status_card'),
                            padding: const EdgeInsets.all(12),
                            decoration: BoxDecoration(
                              color: autoTypeStatus!.available
                                  ? scheme.surfaceContainerHighest
                                  : scheme.tertiaryContainer,
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(
                                color: autoTypeStatus.available
                                    ? scheme.outlineVariant
                                    : scheme.tertiary,
                              ),
                            ),
                            child: Row(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Icon(
                                  autoTypeStatus.available
                                      ? Icons.keyboard_outlined
                                      : Icons.warning_amber_rounded,
                                  size: 18,
                                  color: autoTypeStatus.available
                                      ? scheme.primary
                                      : scheme.onTertiaryContainer,
                                ),
                                const SizedBox(width: 8),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        'Auto-Type (${autoTypeStatus.session}) — ${autoTypeStatus.available ? 'Available' : 'Restricted'}',
                                        style: Theme.of(context)
                                            .textTheme
                                            .labelLarge
                                            ?.copyWith(
                                              fontWeight: FontWeight.w600,
                                            ),
                                      ),
                                      if (autoTypeStatus.notice != null) ...[
                                        const SizedBox(height: 4),
                                        Text(
                                          autoTypeStatus.notice!,
                                          style: Theme.of(context)
                                              .textTheme
                                              .bodySmall,
                                        ),
                                      ],
                                    ],
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  Card(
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
                                  'SSH Agent',
                                  style: Theme.of(context).textTheme.titleMedium,
                                ),
                              ),
                              IconButton(
                                key: const Key('settings_ssh_refresh_button'),
                                tooltip: 'Refresh SSH Agent status',
                                onPressed: () =>
                                    ref.invalidate(sshAgentStatusProvider),
                                icon: const Icon(Icons.refresh, size: 18),
                              ),
                            ],
                          ),
                          const SizedBox(height: 8),
                          sshStatusAsync!.when(
                            loading: () => const Padding(
                              padding: EdgeInsets.symmetric(vertical: 8),
                              child: LinearProgressIndicator(),
                            ),
                            error: (err, _) => Text(
                              'Unable to query SSH Agent status: $err',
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
                                        ssh.running
                                            ? 'Status: Running'
                                            : 'Status: Stopped',
                                        style: Theme.of(context)
                                            .textTheme
                                            .bodyMedium
                                            ?.copyWith(
                                              fontWeight: FontWeight.w600,
                                            ),
                                      ),
                                    ),
                                    Text(
                                      'Keys: ${ssh.keyCount}',
                                      key: const Key('settings_ssh_key_count'),
                                      style: Theme.of(context)
                                          .textTheme
                                          .labelMedium,
                                    ),
                                  ],
                                ),
                                if (ssh.socketPath != null &&
                                    ssh.socketPath!.isNotEmpty) ...[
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
                                            key: const Key(
                                              'settings_ssh_socket_path',
                                            ),
                                            style: Theme.of(context)
                                                .textTheme
                                                .bodySmall
                                                ?.copyWith(
                                                  fontFamily: 'monospace',
                                                ),
                                          ),
                                        ),
                                        const SizedBox(width: 8),
                                        OutlinedButton.icon(
                                          key: const Key(
                                            'settings_ssh_copy_socket_button',
                                          ),
                                          onPressed: () => unawaited(
                                            _copySshSocketPath(ssh.socketPath!),
                                          ),
                                          icon: const Icon(Icons.copy, size: 16),
                                          label:
                                              const Text('Copy SSH_AUTH_SOCK'),
                                        ),
                                      ],
                                    ),
                                  ),
                                ],
                                if (ssh.usingFallback) ...[
                                  const SizedBox(height: 10),
                                  Container(
                                    key:
                                        const Key('settings_ssh_fallback_notice'),
                                    padding: const EdgeInsets.all(12),
                                    decoration: BoxDecoration(
                                      color: scheme.tertiaryContainer,
                                      borderRadius: BorderRadius.circular(8),
                                      border: Border.all(color: scheme.tertiary),
                                    ),
                                    child: Row(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.start,
                                      children: [
                                        Icon(
                                          Icons.warning_amber_rounded,
                                          size: 18,
                                          color: scheme.onTertiaryContainer,
                                        ),
                                        const SizedBox(width: 8),
                                        Expanded(
                                          child: Text(
                                            ssh.notice ??
                                                'Default SSH agent socket or pipe is already in use; FreshWarden is using a fallback endpoint.',
                                            style: Theme.of(context)
                                                .textTheme
                                                .bodySmall
                                                ?.copyWith(
                                                  color: scheme
                                                      .onTertiaryContainer,
                                                ),
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                ] else if (ssh.notice != null &&
                                    ssh.notice!.isNotEmpty) ...[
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
                  ),
                ],
                const SizedBox(height: 16),
                Card(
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
                          selected: {settings.themeMode},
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
                        SegmentedButton<AppLanguage>(
                          key: const Key('settings_language_segmented'),
                          segments: [
                            ButtonSegment(
                              value: AppLanguage.system,
                              label: Text(l10n.languageSystem),
                            ),
                            ButtonSegment(
                              value: AppLanguage.en,
                              label: Text(l10n.languageEnglish),
                            ),
                            ButtonSegment(
                              value: AppLanguage.zh,
                              label: Text(l10n.languageChinese),
                            ),
                          ],
                          selected: {settings.language},
                          onSelectionChanged: (selection) {
                            ref
                                .read(settingsProvider.notifier)
                                .setLanguage(selection.first);
                          },
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
