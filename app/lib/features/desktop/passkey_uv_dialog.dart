import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../state/providers.dart';

/// Displays a non-dismissible WebAuthn Passkey user-verification prompt.
Future<void> showPasskeyUvDialog(
  BuildContext context, {
  required PasskeyUvRequestedEvent event,
}) {
  return showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => PasskeyUvDialog(event: event),
  );
}

/// Prompts explicit user verification using OS biometrics when available and
/// enabled. Otherwise fails closed with an honest notice and never forges
/// `uvVerified: true` before responding to `PasskeyUvRequested`.
class PasskeyUvDialog extends ConsumerStatefulWidget {
  const PasskeyUvDialog({
    super.key,
    required this.event,
  });

  final PasskeyUvRequestedEvent event;

  @override
  ConsumerState<PasskeyUvDialog> createState() => _PasskeyUvDialogState();
}

class _PasskeyUvDialogState extends ConsumerState<PasskeyUvDialog> {
  BiometricCapabilityDto? _bioCapability;
  bool _loadingCapability = true;
  bool _busy = false;
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    _loadCapability();
  }

  Future<void> _loadCapability() async {
    try {
      final cap = await ref.read(bridgeProvider).getBiometricCapability();
      if (!mounted) return;
      setState(() {
        _bioCapability = cap;
        _loadingCapability = false;
      });
    } on FreshWardenException {
      if (!mounted) return;
      setState(() {
        _bioCapability = const BiometricCapabilityDto(
          available: false,
          enabledByUser: false,
          assurance: BiometricAssurance.unavailable,
        );
        _loadingCapability = false;
      });
    }
  }

  bool get _useBiometrics =>
      (_bioCapability?.available ?? false) &&
      (_bioCapability?.enabledByUser ?? false);

  Future<void> _verifyWithBiometrics() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _errorMessage = null;
    });
    final bridge = ref.read(bridgeProvider);
    bool verified;
    try {
      verified = await bridge.authenticateBiometrics(
        reason:
            'Verify passkey ${widget.event.action} for ${widget.event.rpId}',
      );
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _errorMessage =
            'Biometric verification failed: ${e.message}. Passkey request was not approved.';
      });
      return;
    }

    if (!mounted) return;
    if (!verified) {
      setState(() {
        _busy = false;
        _errorMessage =
            'Biometric verification failed. Passkey request was not approved.';
      });
      return;
    }

    await _sendResponse(approved: true, uvVerified: true);
  }

  Future<void> _continueWithoutUv() async {
    if (_busy) return;
    await _sendResponse(approved: true, uvVerified: false);
  }

  Future<void> _deny() async {
    if (_busy) return;
    await _sendResponse(approved: false, uvVerified: false);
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

  Future<void> _sendResponse({
    required bool approved,
    required bool uvVerified,
  }) async {
    setState(() {
      _busy = true;
      _errorMessage = null;
    });
    try {
      await ref.read(bridgeProvider).respondPasskeyUv(
            requestId: widget.event.requestId,
            approved: approved,
            uvVerified: approved && uvVerified,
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
    final isSoftwareGated =
        _bioCapability?.assurance == BiometricAssurance.softwareGated;

    return AlertDialog(
      title: const Row(
        children: [
          Icon(Icons.fingerprint),
          SizedBox(width: 8),
          Expanded(child: Text('Passkey Verification Request')),
        ],
      ),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              'A site requires user verification to complete this passkey operation:',
              style: textTheme.bodyMedium,
            ),
            const SizedBox(height: 12),
            _UvDetailRow(label: 'Relying Party', value: widget.event.rpId),
            const SizedBox(height: 6),
            _UvDetailRow(label: 'Origin', value: widget.event.origin),
            const SizedBox(height: 6),
            _UvDetailRow(label: 'Action', value: widget.event.action),
            const SizedBox(height: 12),
            if (_loadingCapability)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 12),
                child: Center(child: CircularProgressIndicator()),
              )
            else if (_useBiometrics) ...[
              if (isSoftwareGated)
                Container(
                  key: const Key('passkey_uv_software_gated_notice'),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: scheme.tertiaryContainer,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: scheme.tertiary),
                  ),
                  child: Text(
                    _bioCapability?.notice ??
                        'OS biometric verification on this platform is software-gated.',
                    style: textTheme.bodySmall?.copyWith(
                      color: scheme.onTertiaryContainer,
                    ),
                  ),
                ),
            ] else ...[
              Container(
                key: const Key('passkey_uv_unavailable_notice'),
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: scheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Text(
                  'Genuine user verification requires OS biometric unlock, which is currently unavailable or disabled in Settings. Master-password verification (VerifyPassword IPC) is not yet implemented. Continuing without UV will not verify this request and the agent will reject UV-required operations.',
                  style: textTheme.bodySmall,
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
            key: const Key('passkey_uv_close_button'),
            onPressed: _busy ? null : _dismissSelf,
            child: const Text('Close'),
          ),
        TextButton(
          key: const Key('passkey_uv_deny_button'),
          onPressed: _busy ? null : _deny,
          child: const Text('Deny'),
        ),
        if (!_loadingCapability && _useBiometrics)
          FilledButton.icon(
            key: const Key('passkey_uv_biometric_button'),
            onPressed: _busy ? null : _verifyWithBiometrics,
            icon: const Icon(Icons.fingerprint, size: 18),
            label: const Text('Verify with Biometrics'),
          )
        else if (!_loadingCapability)
          OutlinedButton(
            key: const Key('passkey_uv_continue_without_uv_button'),
            onPressed: _busy ? null : _continueWithoutUv,
            child: const Text('Continue without UV'),
          ),
      ],
    );
  }
}

class _UvDetailRow extends StatelessWidget {
  const _UvDetailRow({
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
