import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../bridge/models.dart';
import '../../../l10n/app_localizations.dart';
import '../../../l10n/platform_copy.dart';
import '../../../state/debug_log.dart';
import '../../../state/providers.dart';
import '../../../state/settings_notifier.dart';
import '../../common/copy_toast.dart';
import '../window_lifecycle.dart';
import 'account_action_dialogs.dart';

typedef SettingsFeedbackCallback = void Function({
  String? status,
  String? error,
});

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
    widget.onFeedback(status: l10n.timeoutSaved);
  }

  @override
  Widget build(BuildContext context) {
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
    widget.onHotkeyChanged?.call(hotkey);
    widget.onFeedback(status: l10n.hotkeyUpdatedStatus(hotkey));
  }

  @override
  Widget build(BuildContext context) {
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
                l10n.sshAgentQueryError('$err'),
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

/// Card 6: Browser extension Native Messaging host registration.
class NativeMessagingSection extends ConsumerStatefulWidget {
  const NativeMessagingSection({
    super.key,
    required this.onFeedback,
  });

  final SettingsFeedbackCallback onFeedback;

  @override
  ConsumerState<NativeMessagingSection> createState() =>
      _NativeMessagingSectionState();
}

/// Official fixed browser store Extension IDs for FreshWarden.
const String officialChromeExtensionId = 'mklhjhmjolnhbfimjnnicbgejncfgjjk';
const String officialEdgeExtensionId = 'hcjnikmmbnbbaocapgdkcclhmboccelp';
const String officialFirefoxExtensionId = 'freshwarden@yswtrue.github.io';

/// Returns the official store Extension ID matching [browser].
String officialExtensionIdForBrowser(String browser) => switch (browser) {
      'edge' => officialEdgeExtensionId,
      'firefox' => officialFirefoxExtensionId,
      _ => officialChromeExtensionId,
    };

bool _isOfficialExtensionId(String id) =>
    id == officialChromeExtensionId ||
    id == officialEdgeExtensionId ||
    id == officialFirefoxExtensionId;

class _NativeMessagingSectionState
    extends ConsumerState<NativeMessagingSection> {
  final TextEditingController _nmExtensionIdController =
      TextEditingController(text: officialChromeExtensionId);
  String _nmBrowser = 'chromium';
  NativeMessagingStatus? _nmStatus;
  bool _nmBusy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_refreshNmStatus());
  }

  @override
  void dispose() {
    _nmExtensionIdController.dispose();
    super.dispose();
  }

  Future<void> _refreshNmStatus() async {
    try {
      final status = await ref.read(bridgeProvider).getNativeMessagingStatus();
      if (!mounted) return;
      setState(() {
        _nmStatus = status;
      });
    } on FreshWardenException {
      // Surface gracefully when unavailable.
    }
  }

  Future<void> _installAllNmManifests() async {
    final l10n = AppLocalizations.of(context);
    setState(() => _nmBusy = true);
    widget.onFeedback();
    try {
      final updated =
          await ref.read(bridgeProvider).installNativeMessagingManifest(
                browser: 'all',
                extensionId: '',
              );
      if (!mounted) return;
      setState(() {
        _nmBusy = false;
        _nmStatus = updated;
      });
      widget.onFeedback(status: l10n.nmInstalledAllSuccess);
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _nmBusy = false);
      widget.onFeedback(error: e.message);
    }
  }

  Future<void> _installNmManifest() async {
    final l10n = AppLocalizations.of(context);
    final rawExtId = _nmExtensionIdController.text.trim();
    final officialId = officialExtensionIdForBrowser(_nmBrowser);
    // Pass empty string when matching the official ID so Rust applies all official IDs
    // (including dual Edge Add-ons + Chrome Web Store origins for Edge).
    final extIdToSend =
        (rawExtId.isEmpty || rawExtId == officialId) ? '' : rawExtId;
    setState(() => _nmBusy = true);
    widget.onFeedback();
    try {
      final updated =
          await ref.read(bridgeProvider).installNativeMessagingManifest(
                browser: _nmBrowser,
                extensionId: extIdToSend,
              );
      if (!mounted) return;
      setState(() {
        _nmBusy = false;
        _nmStatus = updated;
      });
      widget.onFeedback(status: l10n.nmInstalledSuccess(_nmBrowser));
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _nmBusy = false);
      widget.onFeedback(error: e.message);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);

    return Card(
      key: const Key('settings_nm_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              l10n.browserExtensionTitle,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 6),
            Text(
              l10n.browserExtensionSubtitle,
              style: Theme.of(context).textTheme.bodySmall,
            ),
            if (_nmStatus != null) ...[
              const SizedBox(height: 8),
              Text(
                l10n.nmFwPathLabel(_nmStatus!.fwBinaryPath),
                style: Theme.of(context)
                    .textTheme
                    .bodySmall
                    ?.copyWith(fontFamily: 'monospace'),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                runSpacing: 6,
                children: _nmStatus!.browsers.map((b) {
                  final hasBrokenHost = b.installed && !b.hostExecutableExists;
                  final tipLines = <String>[
                    if (b.manifestPath.isNotEmpty) b.manifestPath,
                    if (b.allowedIds.isNotEmpty)
                      'ID: ${b.allowedIds.join(', ')}',
                  ];
                  final chip = Chip(
                    key: Key('nm_status_chip_${b.browser}'),
                    avatar: Icon(
                      hasBrokenHost
                          ? Icons.warning_amber_rounded
                          : (b.installed
                              ? Icons.check_circle_outline
                              : Icons.cancel_outlined),
                      size: 16,
                    ),
                    label: Text(
                      '${b.browser}: ${b.installed ? l10n.nmInstalledLabel : l10n.nmNotInstalledLabel}',
                    ),
                  );
                  if (tipLines.isEmpty) return chip;
                  return Tooltip(
                    message: tipLines.join('\n'),
                    child: chip,
                  );
                }).toList(growable: false),
              ),
            ],
            const SizedBox(height: 12),
            Align(
              alignment: Alignment.centerLeft,
              child: FilledButton.icon(
                key: const Key('nm_install_all_button'),
                onPressed: _nmBusy ? null : _installAllNmManifests,
                icon: const Icon(Icons.done_all_outlined),
                label: Text(l10n.nmInstallAllButton),
              ),
            ),
            const SizedBox(height: 12),
            DropdownButtonFormField<String>(
              key: const Key('nm_browser_dropdown'),
              initialValue: _nmBrowser,
              isExpanded: true,
              decoration: InputDecoration(labelText: l10n.nmBrowserLabel),
              items: const [
                DropdownMenuItem(value: 'chromium', child: Text('Chromium')),
                DropdownMenuItem(value: 'chrome', child: Text('Google Chrome')),
                DropdownMenuItem(value: 'brave', child: Text('Brave')),
                DropdownMenuItem(value: 'edge', child: Text('Microsoft Edge')),
                DropdownMenuItem(value: 'firefox', child: Text('Firefox')),
              ],
              onChanged: _nmBusy
                  ? null
                  : (value) {
                      if (value != null) {
                        final current = _nmExtensionIdController.text.trim();
                        if (current.isEmpty || _isOfficialExtensionId(current)) {
                          _nmExtensionIdController.text =
                              officialExtensionIdForBrowser(value);
                        }
                        setState(() => _nmBrowser = value);
                      }
                    },
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('nm_extension_id_field'),
              controller: _nmExtensionIdController,
              enabled: !_nmBusy,
              autocorrect: false,
              enableSuggestions: false,
              decoration: InputDecoration(
                labelText: l10n.nmExtensionIdLabel,
                helperText: l10n.nmExtensionIdHelper,
              ),
            ),
            const SizedBox(height: 12),
            Align(
              alignment: Alignment.centerRight,
              child: FilledButton.tonalIcon(
                key: const Key('nm_install_button'),
                onPressed: _nmBusy ? null : _installNmManifest,
                icon: const Icon(Icons.extension_outlined),
                label: Text(l10n.nmInstallButton),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Card 7: Diagnostics & redacted debug log controls.
class DiagnosticsSection extends ConsumerStatefulWidget {
  const DiagnosticsSection({
    super.key,
    required this.onFeedback,
  });

  final SettingsFeedbackCallback onFeedback;

  @override
  ConsumerState<DiagnosticsSection> createState() => _DiagnosticsSectionState();
}

class _DiagnosticsSectionState extends ConsumerState<DiagnosticsSection> {
  DebugLogsInfo? _debugLogs;
  bool _logsBusy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_refreshDebugLogs());
  }

  Future<void> _refreshDebugLogs() async {
    if (!mounted) return;
    setState(() => _logsBusy = true);
    try {
      final logs = await ref.read(bridgeProvider).getDebugLogs(limit: 200);
      if (!mounted) return;
      setState(() {
        _debugLogs = logs;
        _logsBusy = false;
      });
    } on FreshWardenException {
      if (!mounted) return;
      setState(() => _logsBusy = false);
    }
  }

  Future<void> _toggleDebugMode(bool enabled) async {
    widget.onFeedback();
    await ref.read(settingsProvider.notifier).setDebugMode(enabled);
    if (!mounted) return;
    await _refreshDebugLogs();
  }

  Future<void> _copyDebugLogs() async {
    final combined = [
      ...(_debugLogs?.entries ?? const <String>[]),
      ...AppDebugLog.entries(),
    ].join('\n');
    final res = await copySensitiveWithFeedback(
      context: context,
      ref: ref,
      value: combined,
      successMessage: (l10n, _) => l10n.logsCopiedStatus,
    );
    if (!mounted) return;
    if (res.copied) {
      widget.onFeedback(status: res.message);
    } else {
      widget.onFeedback(error: res.message);
    }
  }

  Future<void> _clearDebugLogs() async {
    final l10n = AppLocalizations.of(context);
    AppDebugLog.clear();
    try {
      final cleared = await ref.read(bridgeProvider).clearDebugLogs();
      if (!mounted) return;
      setState(() => _debugLogs = cleared);
      widget.onFeedback(status: l10n.logsClearedStatus);
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      widget.onFeedback(error: e.message);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final debugMode = ref.watch(settingsProvider.select((s) => s.debugMode));

    return Card(
      key: const Key('settings_diagnostics_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              l10n.diagnosticsTitle,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              key: const Key('settings_debug_mode_toggle'),
              contentPadding: EdgeInsets.zero,
              title: Text(l10n.debugModeTitle),
              subtitle: Text(l10n.debugModeSubtitle),
              value: debugMode,
              onChanged: _toggleDebugMode,
            ),
            if (_debugLogs?.logFilePath != null) ...[
              const SizedBox(height: 4),
              SelectableText(
                l10n.logFileLabel(_debugLogs!.logFilePath!),
                style: Theme.of(context)
                    .textTheme
                    .bodySmall
                    ?.copyWith(fontFamily: 'monospace'),
              ),
            ],
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                OutlinedButton.icon(
                  key: const Key('settings_logs_refresh_button'),
                  onPressed: _logsBusy ? null : _refreshDebugLogs,
                  icon: const Icon(Icons.refresh, size: 16),
                  label: Text(l10n.refreshLogsButton),
                ),
                OutlinedButton.icon(
                  key: const Key('settings_logs_copy_button'),
                  onPressed: _copyDebugLogs,
                  icon: const Icon(Icons.copy, size: 16),
                  label: Text(l10n.copyLogsButton),
                ),
                OutlinedButton.icon(
                  key: const Key('settings_logs_clear_button'),
                  onPressed: _clearDebugLogs,
                  icon: const Icon(Icons.delete_outline, size: 16),
                  label: Text(l10n.clearLogsButton),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Container(
              key: const Key('settings_logs_viewer'),
              constraints: const BoxConstraints(minHeight: 80, maxHeight: 220),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: scheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(8),
              ),
              child: SingleChildScrollView(
                child: SelectableText(
                  (() {
                    final lines = [
                      ...(_debugLogs?.entries ?? const <String>[]),
                      ...AppDebugLog.entries(),
                    ];
                    return lines.isEmpty ? l10n.noLogsYet : lines.join('\n');
                  })(),
                  style: Theme.of(context)
                      .textTheme
                      .bodySmall
                      ?.copyWith(fontFamily: 'monospace'),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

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
