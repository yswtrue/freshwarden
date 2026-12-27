import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/bridge.dart';
import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../l10n/platform_copy.dart';
import '../../state/debug_log.dart';
import '../../state/providers.dart';
import '../../state/settings_notifier.dart';
import '../common/copy_toast.dart';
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
  final TextEditingController _nmExtensionIdController = TextEditingController();
  String _nmBrowser = 'chromium';
  NativeMessagingStatus? _nmStatus;
  DebugLogsInfo? _debugLogs;
  bool _nmBusy = false;
  bool _logsBusy = false;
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
    unawaited(_refreshNmStatus());
    unawaited(_refreshDebugLogs());
  }

  @override
  void dispose() {
    _autoLockController.dispose();
    _clipboardClearController.dispose();
    _hotkeyController.dispose();
    _nmExtensionIdController.dispose();
    super.dispose();
  }

  Future<void> _refreshNmStatus() async {
    if (widget.isMobile == true) return;
    try {
      final status = await ref.read(bridgeProvider).getNativeMessagingStatus();
      if (!mounted) return;
      setState(() {
        _nmStatus = status;
      });
    } on FreshWardenException {
      // Surface gracefully when running on mobile or unavailable host.
    }
  }

  Future<void> _installNmManifest() async {
    final l10n = AppLocalizations.of(context);
    final extId = _nmExtensionIdController.text.trim();
    if (extId.isEmpty) {
      setState(() {
        _errorMessage = l10n.nmExtensionIdHelper;
        _statusMessage = null;
      });
      return;
    }
    setState(() {
      _nmBusy = true;
      _errorMessage = null;
      _statusMessage = null;
    });
    try {
      final updated = await ref
          .read(bridgeProvider)
          .installNativeMessagingManifest(
            browser: _nmBrowser,
            extensionId: extId,
          );
      if (!mounted) return;
      setState(() {
        _nmBusy = false;
        _nmStatus = updated;
        _statusMessage = l10n.nmInstalledSuccess(_nmBrowser);
      });
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() {
        _nmBusy = false;
        _errorMessage = e.message;
      });
    }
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
    setState(() {
      _errorMessage = null;
      _statusMessage = null;
    });
    await ref.read(settingsProvider.notifier).setDebugMode(enabled);
    if (!mounted) return;
    await _refreshDebugLogs();
  }

  Future<void> _copyDebugLogs() async {
    final l10n = AppLocalizations.of(context);
    final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
    final combined = [
      ...(_debugLogs?.entries ?? const <String>[]),
      ...AppDebugLog.entries(),
    ].join('\n');
    try {
      await ref.read(bridgeProvider).copySensitive(
            combined,
            autoClearAfter: clearAfter,
          );
      if (!mounted) return;
      setState(() {
        _errorMessage = null;
        _statusMessage = l10n.logsCopiedStatus;
      });
      showCopyToast(context, l10n.logsCopiedStatus);
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = e.message);
      showCopyToast(context, e.message, isError: true);
    }
  }

  Future<void> _clearDebugLogs() async {
    final l10n = AppLocalizations.of(context);
    AppDebugLog.clear();
    try {
      final cleared = await ref.read(bridgeProvider).clearDebugLogs();
      if (!mounted) return;
      setState(() {
        _debugLogs = cleared;
        _errorMessage = null;
        _statusMessage = l10n.logsClearedStatus;
      });
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _errorMessage = e.message);
    }
  }

  void _saveTimeouts() {
    final l10n = AppLocalizations.of(context);
    final autoLockOnExitOnly = ref.read(settingsProvider).autoLockOnExitOnly;
    final autoLock = int.tryParse(_autoLockController.text.trim());
    final clipClear = int.tryParse(_clipboardClearController.text.trim());
    if (!autoLockOnExitOnly &&
        (autoLock == null || autoLock < 30 || autoLock > 86400)) {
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
    if (!autoLockOnExitOnly && autoLock != null) {
      notifier.setAutoLockTimeoutSeconds(autoLock);
    }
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
    showCopyToast(context, l10n.sshSocketCopied);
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

  Future<void> _showExportVaultDialog() async {
    final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
    final result = await showDialog<String>(
      context: context,
      builder: (_) => _ExportVaultDialog(
        bridge: ref.read(bridgeProvider),
        clipboardClearDuration: clearAfter,
      ),
    );
    if (!mounted || result == null) return;
    setState(() {
      _errorMessage = null;
      _statusMessage = result;
    });
  }

  Future<void> _showChangePasswordDialog() async {
    final changed = await showDialog<bool>(
      context: context,
      builder: (_) => _ChangePasswordDialog(bridge: ref.read(bridgeProvider)),
    );
    if (!mounted || changed != true) return;
    await ref.read(sessionProvider.notifier).refreshStatus();
    if (!mounted) return;
    final l10n = AppLocalizations.of(context);
    setState(() {
      _errorMessage = null;
      _statusMessage = l10n.changePasswordSuccess;
    });
  }

  Future<void> _showDeleteAccountDialog() async {
    final deleted = await showDialog<bool>(
      context: context,
      builder: (_) => _DeleteAccountDialog(bridge: ref.read(bridgeProvider)),
    );
    if (!mounted || deleted != true) return;
    await ref.read(sessionProvider.notifier).refreshStatus();
    if (!mounted) return;
    final l10n = AppLocalizations.of(context);
    setState(() {
      _errorMessage = null;
      _statusMessage = l10n.deleteAccountSuccess;
    });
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
                        const SizedBox(height: 8),
                        SwitchListTile(
                          key: const Key('settings_auto_lock_on_exit_only_toggle'),
                          contentPadding: EdgeInsets.zero,
                          title: Text(l10n.autoLockOnExitOnlyTitle),
                          subtitle: Text(l10n.autoLockOnExitOnlySubtitle),
                          value: settings.autoLockOnExitOnly,
                          onChanged: (value) => ref
                              .read(settingsProvider.notifier)
                              .setAutoLockOnExitOnly(value),
                        ),
                        const SizedBox(height: 12),
                        if (showMobileLayout)
                          Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              TextField(
                                key: const Key('settings_auto_lock_field'),
                                controller: _autoLockController,
                                enabled: !settings.autoLockOnExitOnly,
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
                                onChanged: settings.autoLockOnExitOnly
                                    ? null
                                    : (value) => ref
                                        .read(mobileLockOnBackgroundProvider
                                            .notifier)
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
                                  enabled: !settings.autoLockOnExitOnly,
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
                        SwitchListTile(
                          key: const Key('settings_biometric_auto_prompt_toggle'),
                          contentPadding: EdgeInsets.zero,
                          title: Text(l10n.autoPromptSystemAuthTitle),
                          subtitle: Text(l10n.autoPromptSystemAuthSubtitle),
                          value: isBioEnabled &&
                              settings.autoPromptSystemAuthOnLock,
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
                                        l10n.autoTypeStatusTitle(
                                          autoTypeStatus.session,
                                          autoTypeStatus.available,
                                        ),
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
                                  l10n.sshAgentTitle,
                                  style: Theme.of(context).textTheme.titleMedium,
                                ),
                              ),
                              IconButton(
                                key: const Key('settings_ssh_refresh_button'),
                                tooltip: l10n.refreshSshAgentStatus,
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
                                            ?.copyWith(
                                              fontWeight: FontWeight.w600,
                                            ),
                                      ),
                                    ),
                                    Text(
                                      l10n.sshAgentKeysCount(ssh.keyCount),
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
                                          label: Text(l10n.copySshAuthSock),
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
                                                l10n.sshFallbackNotice,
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
                if (session.isUnlocked) ...[
                  const SizedBox(height: 16),
                  Card(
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
                          if (!session.online) ...[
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
                                    ?.copyWith(
                                      color: scheme.onTertiaryContainer,
                                    ),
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
                                onPressed: _showExportVaultDialog,
                                icon: const Icon(Icons.download_outlined),
                                label: Text(l10n.exportVaultButton),
                              ),
                              OutlinedButton.icon(
                                key: const Key(
                                  'settings_change_password_button',
                                ),
                                onPressed: session.online
                                    ? _showChangePasswordDialog
                                    : null,
                                icon: const Icon(Icons.password_outlined),
                                label: Text(l10n.changePasswordButton),
                              ),
                              FilledButton.icon(
                                key: const Key(
                                  'settings_delete_account_button',
                                ),
                                style: FilledButton.styleFrom(
                                  backgroundColor: scheme.error,
                                  foregroundColor: scheme.onError,
                                ),
                                onPressed: session.online
                                    ? _showDeleteAccountDialog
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
                ],
                if (!showMobileLayout) ...[
                  const SizedBox(height: 16),
                  Card(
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
                              children: _nmStatus!.browsers
                                  .map(
                                    (b) => Chip(
                                      key: Key('nm_status_chip_${b.browser}'),
                                      avatar: Icon(
                                        b.installed
                                            ? Icons.check_circle_outline
                                            : Icons.cancel_outlined,
                                        size: 16,
                                      ),
                                      label: Text(
                                        '${b.browser}: ${b.installed ? l10n.nmInstalledLabel : l10n.nmNotInstalledLabel}',
                                      ),
                                    ),
                                  )
                                  .toList(growable: false),
                            ),
                          ],
                          const SizedBox(height: 12),
                          DropdownButtonFormField<String>(
                            key: const Key('nm_browser_dropdown'),
                            initialValue: _nmBrowser,
                            isExpanded: true,
                            decoration: InputDecoration(
                              labelText: l10n.nmBrowserLabel,
                            ),
                            items: const [
                              DropdownMenuItem(
                                value: 'chromium',
                                child: Text('Chromium'),
                              ),
                              DropdownMenuItem(
                                value: 'chrome',
                                child: Text('Google Chrome'),
                              ),
                              DropdownMenuItem(
                                value: 'brave',
                                child: Text('Brave'),
                              ),
                              DropdownMenuItem(
                                value: 'edge',
                                child: Text('Microsoft Edge'),
                              ),
                              DropdownMenuItem(
                                value: 'firefox',
                                child: Text('Firefox'),
                              ),
                            ],
                            onChanged: _nmBusy
                                ? null
                                : (value) {
                                    if (value != null) {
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
                  ),
                ],
                const SizedBox(height: 16),
                Card(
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
                          value: settings.debugMode,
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
                          constraints: const BoxConstraints(
                            minHeight: 80,
                            maxHeight: 220,
                          ),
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
                                return lines.isEmpty
                                    ? l10n.noLogsYet
                                    : lines.join('\n');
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
                ),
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

class _ExportVaultDialog extends StatefulWidget {
  const _ExportVaultDialog({
    required this.bridge,
    required this.clipboardClearDuration,
  });

  final FreshWardenBridge bridge;
  final Duration clipboardClearDuration;

  @override
  State<_ExportVaultDialog> createState() => _ExportVaultDialogState();
}

class _ExportVaultDialogState extends State<_ExportVaultDialog> {
  final _masterCtrl = TextEditingController();
  final _exportPwCtrl = TextEditingController();
  final _confirmExportPwCtrl = TextEditingController();
  final _outputPathCtrl = TextEditingController();
  ExportFormat _format = ExportFormat.json;
  String? _dialogError;
  bool _submitting = false;

  @override
  void dispose() {
    _masterCtrl.dispose();
    _exportPwCtrl.dispose();
    _confirmExportPwCtrl.dispose();
    _outputPathCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final l10n = AppLocalizations.of(context);
    final masterPw = _masterCtrl.text;
    if (masterPw.isEmpty) {
      setState(() => _dialogError = l10n.masterPasswordRequired);
      return;
    }
    String? exportPw;
    if (_format == ExportFormat.encryptedJson) {
      exportPw = _exportPwCtrl.text;
      if (exportPw.isEmpty) {
        setState(() => _dialogError = l10n.exportPasswordRequired);
        return;
      }
      if (exportPw != _confirmExportPwCtrl.text) {
        setState(() => _dialogError = l10n.exportPasswordMismatch);
        return;
      }
    }
    setState(() {
      _submitting = true;
      _dialogError = null;
    });
    try {
      final outPath = _outputPathCtrl.text.trim();
      String msg;
      if (outPath.isNotEmpty) {
        final savedFormat = await widget.bridge.exportVaultToFile(
          masterPassword: masterPw,
          format: _format,
          exportPassword: exportPw,
          destinationPath: outPath,
        );
        msg = l10n.exportSavedStatus(savedFormat, outPath);
      } else {
        final exported = await widget.bridge.exportVault(
          masterPassword: masterPw,
          format: _format,
          exportPassword: exportPw,
        );
        await widget.bridge.copySensitive(
          exported.data,
          autoClearAfter: widget.clipboardClearDuration,
        );
        msg = l10n.exportCopiedStatus(exported.format);
      }
      if (mounted) {
        Navigator.of(context).pop(msg);
      }
    } on FreshWardenException catch (e) {
      if (mounted) {
        setState(() {
          _submitting = false;
          _dialogError = e.message;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _submitting = false;
          _dialogError = e.toString();
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return AlertDialog(
      key: const Key('export_vault_dialog'),
      title: Text(l10n.exportVaultDialogTitle),
      content: SingleChildScrollView(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              DropdownButtonFormField<ExportFormat>(
                key: const Key('export_format_dropdown'),
                initialValue: _format,
                isExpanded: true,
                decoration: InputDecoration(labelText: l10n.exportFormatLabel),
                items: [
                  DropdownMenuItem(
                    value: ExportFormat.json,
                    child: Text(l10n.exportFormatJson),
                  ),
                  DropdownMenuItem(
                    value: ExportFormat.csv,
                    child: Text(l10n.exportFormatCsv),
                  ),
                  DropdownMenuItem(
                    value: ExportFormat.encryptedJson,
                    child: Text(l10n.exportFormatEncryptedJson),
                  ),
                ],
                onChanged: _submitting
                    ? null
                    : (value) {
                        if (value != null) {
                          setState(() {
                            _format = value;
                            _dialogError = null;
                          });
                        }
                      },
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('export_master_password_field'),
                controller: _masterCtrl,
                obscureText: true,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.masterPasswordLabel,
                ),
              ),
              if (_format == ExportFormat.encryptedJson) ...[
                const SizedBox(height: 12),
                TextField(
                  key: const Key('export_password_field'),
                  controller: _exportPwCtrl,
                  obscureText: true,
                  enabled: !_submitting,
                  decoration: InputDecoration(
                    labelText: l10n.exportPasswordLabel,
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  key: const Key('export_confirm_password_field'),
                  controller: _confirmExportPwCtrl,
                  obscureText: true,
                  enabled: !_submitting,
                  decoration: InputDecoration(
                    labelText: l10n.confirmExportPasswordLabel,
                  ),
                ),
              ],
              const SizedBox(height: 12),
              TextField(
                key: const Key('export_output_path_field'),
                controller: _outputPathCtrl,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.exportOutputPathLabel,
                  helperText: l10n.exportOutputPathHelper,
                ),
              ),
              if (_dialogError != null) ...[
                const SizedBox(height: 12),
                Text(
                  _dialogError!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _submitting ? null : () => Navigator.of(context).pop(),
          child: Text(l10n.cancelAction),
        ),
        FilledButton(
          key: const Key('export_confirm_button'),
          onPressed: _submitting ? null : _submit,
          child: Text(l10n.exportConfirmAction),
        ),
      ],
    );
  }
}

class _ChangePasswordDialog extends StatefulWidget {
  const _ChangePasswordDialog({required this.bridge});

  final FreshWardenBridge bridge;

  @override
  State<_ChangePasswordDialog> createState() => _ChangePasswordDialogState();
}

class _ChangePasswordDialogState extends State<_ChangePasswordDialog> {
  final _currentCtrl = TextEditingController();
  final _newCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
  final _hintCtrl = TextEditingController();
  String? _dialogError;
  bool _submitting = false;

  @override
  void dispose() {
    _currentCtrl.dispose();
    _newCtrl.dispose();
    _confirmCtrl.dispose();
    _hintCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final l10n = AppLocalizations.of(context);
    final cur = _currentCtrl.text;
    final next = _newCtrl.text;
    if (cur.isEmpty || next.isEmpty) {
      setState(() => _dialogError = l10n.passwordsRequired);
      return;
    }
    if (next != _confirmCtrl.text) {
      setState(() => _dialogError = l10n.newPasswordMismatch);
      return;
    }
    setState(() {
      _submitting = true;
      _dialogError = null;
    });
    try {
      final hint = _hintCtrl.text.trim();
      await widget.bridge.changeMasterPassword(
        currentPassword: cur,
        newPassword: next,
        newHint: hint.isEmpty ? null : hint,
      );
      if (mounted) {
        Navigator.of(context).pop(true);
      }
    } on FreshWardenException catch (e) {
      if (mounted) {
        setState(() {
          _submitting = false;
          _dialogError = e.message;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return AlertDialog(
      key: const Key('change_password_dialog'),
      title: Text(l10n.changePasswordDialogTitle),
      content: SingleChildScrollView(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                key: const Key('change_password_current_field'),
                controller: _currentCtrl,
                obscureText: true,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.currentPasswordLabel,
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('change_password_new_field'),
                controller: _newCtrl,
                obscureText: true,
                enabled: !_submitting,
                decoration: InputDecoration(labelText: l10n.newPasswordLabel),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('change_password_confirm_field'),
                controller: _confirmCtrl,
                obscureText: true,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.confirmNewPasswordLabel,
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('change_password_hint_field'),
                controller: _hintCtrl,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.newPasswordHintLabel,
                ),
              ),
              if (_dialogError != null) ...[
                const SizedBox(height: 12),
                Text(
                  _dialogError!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _submitting ? null : () => Navigator.of(context).pop(),
          child: Text(l10n.cancelAction),
        ),
        FilledButton(
          key: const Key('change_password_confirm_button'),
          onPressed: _submitting ? null : _submit,
          child: Text(l10n.saveAction),
        ),
      ],
    );
  }
}

class _DeleteAccountDialog extends StatefulWidget {
  const _DeleteAccountDialog({required this.bridge});

  final FreshWardenBridge bridge;

  @override
  State<_DeleteAccountDialog> createState() => _DeleteAccountDialogState();
}

class _DeleteAccountDialogState extends State<_DeleteAccountDialog> {
  final _passwordCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
  String? _dialogError;
  bool _submitting = false;

  @override
  void dispose() {
    _passwordCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final l10n = AppLocalizations.of(context);
    if (_passwordCtrl.text.isEmpty) {
      setState(() => _dialogError = l10n.masterPasswordRequired);
      return;
    }
    if (_confirmCtrl.text.trim() != 'DELETE') {
      setState(() => _dialogError = l10n.deleteAccountConfirmError);
      return;
    }
    setState(() {
      _submitting = true;
      _dialogError = null;
    });
    try {
      await widget.bridge.deleteAccount(masterPassword: _passwordCtrl.text);
      if (mounted) {
        Navigator.of(context).pop(true);
      }
    } on FreshWardenException catch (e) {
      if (mounted) {
        setState(() {
          _submitting = false;
          _dialogError = e.message;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return AlertDialog(
      key: const Key('delete_account_dialog'),
      title: Text(l10n.deleteAccountDialogTitle),
      content: SingleChildScrollView(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                l10n.deleteAccountWarning,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('delete_account_password_field'),
                controller: _passwordCtrl,
                obscureText: true,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.masterPasswordLabel,
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('delete_account_confirm_field'),
                controller: _confirmCtrl,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.deleteAccountTypeConfirmLabel,
                ),
              ),
              if (_dialogError != null) ...[
                const SizedBox(height: 12),
                Text(
                  _dialogError!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _submitting ? null : () => Navigator.of(context).pop(),
          child: Text(l10n.cancelAction),
        ),
        FilledButton(
          key: const Key('delete_account_confirm_button'),
          style: FilledButton.styleFrom(
            backgroundColor: Theme.of(context).colorScheme.error,
            foregroundColor: Theme.of(context).colorScheme.onError,
          ),
          onPressed: _submitting ? null : _submit,
          child: Text(l10n.deleteAccountButton),
        ),
      ],
    );
  }
}
