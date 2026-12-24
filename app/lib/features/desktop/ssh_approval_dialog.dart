import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../state/providers.dart';

/// Displays a non-dismissible approval prompt for a pending SSH signature request.
Future<void> showSshApprovalDialog(
  BuildContext context, {
  required SshApprovalRequestedEvent event,
}) {
  return showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => SshApprovalDialog(event: event),
  );
}

/// Prompts the user to approve (once or 5 min grace) or deny an SSH signing request.
class SshApprovalDialog extends ConsumerStatefulWidget {
  const SshApprovalDialog({
    super.key,
    required this.event,
  });

  final SshApprovalRequestedEvent event;

  @override
  ConsumerState<SshApprovalDialog> createState() => _SshApprovalDialogState();
}

class _SshApprovalDialogState extends ConsumerState<SshApprovalDialog> {
  static const int _graceFiveMinutesSeconds = 300;

  bool _busy = false;
  String? _errorMessage;

  bool get _hasUnverifiedHost =>
      widget.event.host == 'unknown' || widget.event.host.startsWith('user:');

  String get _hostWarningMessage {
    if (widget.event.host.startsWith('user:')) {
      final user = widget.event.host.substring('user:'.length);
      return 'Unverified destination host: SSH only provided the username "$user". The target server cannot be verified from this signing request.';
    }
    return 'Unverified host: the SSH client did not provide a recognizable host or context. Only approve if you just initiated this SSH operation.';
  }

  void _dismissSelf() {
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

  Future<void> _respond({
    required bool approved,
    required int graceSeconds,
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
            graceSeconds: approved ? graceSeconds : 0,
          );
      _dismissSelf();
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _errorMessage = e.message;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final textTheme = Theme.of(context).textTheme;

    return AlertDialog(
      title: const Row(
        children: [
          Icon(Icons.terminal_outlined),
          SizedBox(width: 8),
          Expanded(child: Text('SSH Signature Request')),
        ],
      ),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              'An SSH client is requesting a signature using the following key:',
              style: textTheme.bodyMedium,
            ),
            const SizedBox(height: 12),
            _DetailRow(label: 'Key', value: widget.event.keyName),
            const SizedBox(height: 6),
            _DetailRow(label: 'Host / Context', value: widget.event.host),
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
                        _hostWarningMessage,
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
            onPressed: _busy ? null : _dismissSelf,
            child: const Text('Close'),
          ),
        TextButton(
          key: const Key('ssh_approval_deny_button'),
          onPressed:
              _busy ? null : () => _respond(approved: false, graceSeconds: 0),
          child: const Text('Deny'),
        ),
        OutlinedButton(
          key: const Key('ssh_approval_allow_grace_button'),
          onPressed: _busy
              ? null
              : () => _respond(
                    approved: true,
                    graceSeconds: _graceFiveMinutesSeconds,
                  ),
          child: const Text('Allow 5 min'),
        ),
        FilledButton(
          key: const Key('ssh_approval_allow_once_button'),
          onPressed:
              _busy ? null : () => _respond(approved: true, graceSeconds: 0),
          child: const Text('Allow once'),
        ),
      ],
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
