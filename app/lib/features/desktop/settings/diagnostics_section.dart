import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../bridge/models.dart';
import '../../../l10n/app_localizations.dart';
import '../../../state/debug_log.dart';
import '../../../state/providers.dart';
import '../../common/copy_toast.dart';
import 'settings_common.dart';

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
  String? _logsError;
  DebugLogsInfo? _cachedLogsSource;
  int _cachedAppLogCount = -1;
  String? _cachedAppLogTail;
  String _combinedLogsText = '';
  bool _logsBusy = false;

  String _syncCombinedLogs(DebugLogsInfo? logs) {
    final appEntries = AppDebugLog.entries();
    final appCount = appEntries.length;
    final appTail = appCount > 0 ? appEntries.last : null;
    if (identical(_cachedLogsSource, logs) &&
        _cachedAppLogCount == appCount &&
        _cachedAppLogTail == appTail) {
      return _combinedLogsText;
    }
    _cachedLogsSource = logs;
    _cachedAppLogCount = appCount;
    _cachedAppLogTail = appTail;
    final lines = <String>[
      ...(logs?.entries ?? const <String>[]),
      ...appEntries,
    ];
    return _combinedLogsText = lines.join('\n');
  }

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
        _logsError = null;
        _logsBusy = false;
        _syncCombinedLogs(logs);
      });
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() {
        _logsError = e.message;
        _logsBusy = false;
        _syncCombinedLogs(_debugLogs);
      });
    }
  }

  Future<void> _toggleDebugMode(bool enabled) async {
    widget.onFeedback();
    try {
      await ref.read(settingsProvider.notifier).setDebugMode(enabled);
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context);
      widget.onFeedback(error: l10n.debugModeSyncError(e.message));
      await _refreshDebugLogs();
      return;
    } catch (_) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context);
      widget.onFeedback(error: l10n.debugModeSyncError('IPC error'));
      await _refreshDebugLogs();
      return;
    }
    if (!mounted) return;
    await _refreshDebugLogs();
  }

  Future<void> _copyDebugLogs() async {
    final res = await copySensitiveWithFeedback(
      context: context,
      ref: ref,
      value: _syncCombinedLogs(_debugLogs),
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
      setState(() {
        _debugLogs = cleared;
        _logsError = null;
        _syncCombinedLogs(cleared);
      });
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
    final combinedLogsText = _syncCombinedLogs(_debugLogs);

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
            if (_logsError != null) ...[
              const SizedBox(height: 6),
              Text(
                l10n.debugLogsLoadError(_logsError!),
                key: const Key('settings_logs_error_text'),
                style: Theme.of(context)
                    .textTheme
                    .bodySmall
                    ?.copyWith(color: scheme.error),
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
                  combinedLogsText.isEmpty
                      ? l10n.noLogsYet
                      : combinedLogsText,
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
