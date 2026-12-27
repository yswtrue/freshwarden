import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';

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
    if (!_busy) {
      try {
        await ref.read(bridgeProvider).respondSshApproval(
              requestId: widget.event.requestId,
              approved: false,
              graceSeconds: 0,
              untilLock: false,
            );
      } catch (_) {}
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
    final route = ModalRoute.of(context);
    if (route == null || !route.isActive) return;
    final navigator = Navigator.of(context);
    if (route.isCurrent) {
      navigator.pop();
    } else {
      navigator.removeRoute(route);
    }
  }

  static bool _isExpiredOrNotFound(FreshWardenException e) {
    if (e.code == FreshWardenErrorCode.notFound ||
        e.code == FreshWardenErrorCode.locked) {
      return true;
    }
    final upper = e.message.toUpperCase();
    return upper.contains('NOT_FOUND') || upper.contains('EXPIRED');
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
      if (_isExpiredOrNotFound(e)) {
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

    return PopScope(
      canPop: false,
      child: AlertDialog(
        actionsOverflowButtonSpacing: 8,
      title: Row(
        children: [
          const Icon(Icons.terminal_outlined),
          const SizedBox(width: 8),
          Expanded(child: Text(l10n.sshApprovalTitle)),
        ],
      ),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              l10n.sshApprovalBody,
              style: textTheme.bodyMedium,
            ),
            const SizedBox(height: 12),
            _DetailRow(label: l10n.sshKeyLabel, value: widget.event.keyName),
            const SizedBox(height: 6),
            _DetailRow(label: l10n.sshHostContextLabel, value: widget.event.host),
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
            if (_errorMessage != null) ...[
              const SizedBox(height: 12),
              Text(
                _errorMessage!,
                style: textTheme.bodySmall?.copyWith(color: scheme.error),
              ),
            ],
          ],
        ),
      ),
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
      ),
    );
  }
}

class _DetailRow extends StatelessWidget {
  const _DetailRow({
    required this.label,
    required this.value,
  });

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SizedBox(
          width: 108,
          child: Text(
            label,
            style: textTheme.labelMedium?.copyWith(
              color: Theme.of(context).colorScheme.onSurfaceVariant,
            ),
          ),
        ),
        Expanded(
          child: SelectableText(
            value,
            style: textTheme.bodyMedium?.copyWith(fontWeight: FontWeight.w600),
          ),
        ),
      ],
    );
  }
}
