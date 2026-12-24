import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';

/// Prompts the user to complete two-factor authentication for a pending login.
Future<TwoFactorSubmission?> showTwoFactorDialog(
  BuildContext context, {
  required List<TwoFactorProvider> providers,
  String? initialError,
}) {
  return showDialog<TwoFactorSubmission>(
    context: context,
    barrierDismissible: false,
    builder: (context) => TwoFactorDialog(
      providers: providers,
      initialError: initialError,
    ),
  );
}

/// Modal dialog for selecting a 2FA provider and submitting a verification code.
class TwoFactorDialog extends StatefulWidget {
  const TwoFactorDialog({
    super.key,
    required this.providers,
    this.initialError,
  });

  final List<TwoFactorProvider> providers;
  final String? initialError;

  @override
  State<TwoFactorDialog> createState() => _TwoFactorDialogState();
}

class _TwoFactorDialogState extends State<TwoFactorDialog> {
  final _codeController = TextEditingController();
  late List<TwoFactorProvider> _availableProviders;
  late TwoFactorProvider _selectedProvider;
  bool _rememberDevice = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _availableProviders = widget.providers.isEmpty
        ? const [TwoFactorProvider.authenticator]
        : widget.providers;
    _selectedProvider = _availableProviders.contains(TwoFactorProvider.authenticator)
        ? TwoFactorProvider.authenticator
        : _availableProviders.first;
    _error = widget.initialError;
  }

  @override
  void dispose() {
    _codeController.dispose();
    super.dispose();
  }

  String _providerLabel(TwoFactorProvider provider) {
    return switch (provider) {
      TwoFactorProvider.authenticator => 'Authenticator App (TOTP)',
      TwoFactorProvider.email => 'Email Verification',
      TwoFactorProvider.duo => 'Duo Security',
      TwoFactorProvider.yubiKey => 'YubiKey OTP',
      TwoFactorProvider.u2f => 'FIDO U2F Security Key',
      TwoFactorProvider.remember => 'Remembered Device Token',
      TwoFactorProvider.organizationDuo => 'Organization Duo',
      TwoFactorProvider.webAuthn => 'FIDO2 / WebAuthn',
    };
  }

  void _submit() {
    final token = _codeController.text.trim();
    _codeController.clear();
    if (token.isEmpty) {
      setState(() {
        _error = 'Please enter a verification code.';
      });
      return;
    }
    Navigator.of(context).pop(
      TwoFactorSubmission(
        provider: _selectedProvider,
        token: token,
        remember: _rememberDevice,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return AlertDialog(
      title: const Text('Two-Factor Authentication'),
      content: SizedBox(
        width: 380,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              'Enter the verification code from your second factor to finish signing in.',
            ),
            const SizedBox(height: 16),
            if (_availableProviders.length > 1) ...[
              DropdownButtonFormField<TwoFactorProvider>(
                key: const Key('two_factor_provider_dropdown'),
                initialValue: _selectedProvider,
                decoration: const InputDecoration(
                  labelText: 'Verification Method',
                ),
                items: _availableProviders
                    .map(
                      (p) => DropdownMenuItem(
                        value: p,
                        child: Text(_providerLabel(p)),
                      ),
                    )
                    .toList(growable: false),
                onChanged: (value) {
                  if (value != null) {
                    setState(() {
                      _selectedProvider = value;
                    });
                  }
                },
              ),
              const SizedBox(height: 12),
            ] else ...[
              Text(
                'Method: ${_providerLabel(_selectedProvider)}',
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 12),
            ],
            TextField(
              key: const Key('two_factor_code_field'),
              controller: _codeController,
              autofocus: true,
              enableSuggestions: false,
              autocorrect: false,
              decoration: const InputDecoration(
                labelText: 'Verification Code',
                hintText: '123456',
              ),
              onSubmitted: (_) => _submit(),
            ),
            const SizedBox(height: 8),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              value: _rememberDevice,
              onChanged: (value) {
                setState(() {
                  _rememberDevice = value ?? false;
                });
              },
              title: const Text('Remember this device'),
            ),
            if (_error != null) ...[
              const SizedBox(height: 8),
              Text(
                _error!,
                style: TextStyle(color: scheme.error),
              ),
            ],
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () {
            _codeController.clear();
            Navigator.of(context).pop(null);
          },
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('two_factor_verify_button'),
          onPressed: _submit,
          child: const Text('Verify'),
        ),
      ],
    );
  }
}
