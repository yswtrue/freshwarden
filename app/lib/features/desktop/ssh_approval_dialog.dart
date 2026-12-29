import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import 'approval_dialog_scaffold.dart';

/// Displays a non-dismissible approval prompt for a pending SSH signature request.
Future<void> showSshApprovalDialog(
  BuildContext context, {
  required SshApprovalRequestedEvent event,
  Duration timeout = const Duration(seconds: 60),
}) {
  return showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => SshApprovalDialog(
      event: event,
      timeout: timeout,
    ),
  );
}

/// Prompts the user to approve (once or 5 min grace) or deny an SSH signing request.
class SshApprovalDialog extends ConsumerStatefulWidget {
  const SshApprovalDialog({
    super.key,
    required this.event,
    this.timeout = const Duration(seconds: 60),
  });

  final SshApprovalRequestedEvent event;
  final Duration timeout;

  @override
  ConsumerState<SshApprovalDialog> createState() => _SshApprovalDialogState();
}

class _SshApprovalDialogState extends ConsumerState<SshApprovalDialog> {
  static const int _graceFiveMinutesSeconds = 300;

  bool _busy = false;
  bool _responded = false;
  bool _requestExpiredOrGone = false;
  String? _errorMessage;
  Timer? _timeoutTimer;

  @override
  void initState() {
    super.initState();
    if (widget.timeout > Duration.zero) {
      _timeoutTimer = Timer(widget.timeout, _handleTimeout);
    }
  }

  @override
  void dispose() {
    _timeoutTimer?.cancel();
    super.dispose();
  }

  Future<void> _handleTimeout() async {
    if (!mounted || _responded) return;
    _requestExpiredOrGone = true;
    // Wait for any in-flight user response RPC to finish rather than closing out from under it.
    if (_busy) return;
    try {
      await ref.read(bridgeProvider).respondSshApproval(
            requestId: widget.event.requestId,
            approved: false,
            graceSeconds: 0,
            untilLock: false,
          );
    } catch (_) {
      // Fail-closed: proceed to dismiss locally if timeout rejection fails.
    }
    _dismissSelf();
  }

  bool get _hasUnverifiedHost =>
      widget.event.host == 'unknown' || widget.event.host.startsWith('user:');

  String _hostWarningMessage(AppLocalizations l10n) {
    if (widget.event.host.startsWith('user:')) {
      final user = widget.event.host.substring('user:'.length);
      return l10n.sshUnverifiedUserHostWarning(user);
    }
    return l10n.sshUnverifiedHostWarning;
  }

  void _dismissSelf() {
    _timeoutTimer?.cancel();
    if (!mounted) return;
    safeDismissRoute(context);
  }

  Future<void> _handleClose() async {
    if (_busy) return;
    if (_requestExpiredOrGone) {
      _dismissSelf();
      return;
    }
    await _respond(approved: false, graceSeconds: 0);
  }

  Future<void> _respond({
    required bool approved,
    required int graceSeconds,
    bool untilLock = false,
  }) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _errorMessage = null;
    });
    try {
      await ref.read(bridgeProvider).respondSshApproval(
            requestId: widget.event.requestId,
            approved: approved,
            graceSeconds: approved && !untilLock ? graceSeconds : 0,
            untilLock: approved && untilLock,
          );
      _responded = true;
      _dismissSelf();
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      if (_requestExpiredOrGone && !_responded) {
        _dismissSelf();
        return;
      }
      if (isApprovalExpiredOrNotFound(e)) {
        _requestExpiredOrGone = true;
      }
      setState(() {
        _busy = false;
        _errorMessage = e.message;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final textTheme = Theme.of(context).textTheme;

    return ApprovalDialogScaffold(
      icon: Icons.terminal_outlined,
      title: l10n.sshApprovalTitle,
      body: l10n.sshApprovalBody,
      actionsOverflowButtonSpacing: 8,
      details: [
        (label: l10n.sshKeyLabel, value: widget.event.keyName),
        (label: l10n.sshHostContextLabel, value: widget.event.host),
      ],
      errorMessage: _errorMessage,
      extraContent: [
        if (_hasUnverifiedHost) ...[
          const SizedBox(height: 12),
          Container(
            key: const Key('ssh_approval_host_warning'),
            padding: const EdgeInsets.all(10),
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
                    _hostWarningMessage(l10n),
                    style: textTheme.bodySmall?.copyWith(
                      color: scheme.onTertiaryContainer,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ],
      actions: [
        if (_errorMessage != null)
          TextButton(
            key: const Key('ssh_approval_close_button'),
            onPressed: _busy ? null : _handleClose,
            child: Text(l10n.close),
          ),
        TextButton(
          key: const Key('ssh_approval_deny_button'),
          onPressed:
              _busy ? null : () => _respond(approved: false, graceSeconds: 0),
          child: Text(l10n.deny),
        ),
        OutlinedButton(
          key: const Key('ssh_approval_allow_grace_button'),
          onPressed: _busy
              ? null
              : () => _respond(
                    approved: true,
                    graceSeconds: _graceFiveMinutesSeconds,
                  ),
          child: Text(l10n.allowFiveMinutes),
        ),
        OutlinedButton(
          key: const Key('ssh_approval_allow_until_lock_button'),
          onPressed: _busy
              ? null
              : () => _respond(
                    approved: true,
                    graceSeconds: 0,
                    untilLock: true,
                  ),
          child: Text(l10n.allowUntilLock),
        ),
        FilledButton(
          key: const Key('ssh_approval_allow_once_button'),
          onPressed:
              _busy ? null : () => _respond(approved: true, graceSeconds: 0),
          child: Text(l10n.allowOnce),
        ),
      ],
    );
  }
}
