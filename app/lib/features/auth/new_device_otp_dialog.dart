import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';

/// Prompts the user for the email OTP required when logging in from an unrecognized device.
Future<String?> showNewDeviceOtpDialog(
  BuildContext context, {
  String? email,
  String? initialError,
}) {
  return showDialog<String>(
    context: context,
    barrierDismissible: false,
    builder: (context) => NewDeviceOtpDialog(
      email: email,
      initialError: initialError,
    ),
  );
}

/// Modal dialog collecting the one-time email code for new-device verification.
class NewDeviceOtpDialog extends StatefulWidget {
  const NewDeviceOtpDialog({
    super.key,
    this.email,
    this.initialError,
  });

  final String? email;
  final String? initialError;

  @override
  State<NewDeviceOtpDialog> createState() => _NewDeviceOtpDialogState();
}

class _NewDeviceOtpDialogState extends State<NewDeviceOtpDialog> {
  final _otpController = TextEditingController();
  String? _error;

  @override
  void initState() {
    super.initState();
    _error = widget.initialError;
  }

  @override
  void dispose() {
    _otpController.dispose();
    super.dispose();
  }

  void _submit() {
    final otp = _otpController.text.trim();
    _otpController.clear();
    if (otp.isEmpty) {
      setState(() {
        _error = AppLocalizations.of(context).enterEmailOtpError;
      });
      return;
    }
    Navigator.of(context).pop(otp);
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final emailSuffix =
        (widget.email != null && widget.email!.trim().isNotEmpty)
            ? ' (${widget.email!.trim()})'
            : '';

    return AlertDialog(
      title: Text(l10n.newDeviceOtpTitle),
      content: SizedBox(
        width: 380,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(l10n.newDeviceOtpBody(emailSuffix)),
            const SizedBox(height: 16),
            TextField(
              key: const Key('new_device_otp_field'),
              controller: _otpController,
              autofocus: true,
              enableSuggestions: false,
              autocorrect: false,
              enableIMEPersonalizedLearning: false,
              decoration: InputDecoration(
                labelText: l10n.newDeviceEmailCodeLabel,
                hintText: '654321',
              ),
              onSubmitted: (_) => _submit(),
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
            _otpController.clear();
            Navigator.of(context).pop(null);
          },
          child: Text(l10n.cancel),
        ),
        FilledButton(
          key: const Key('new_device_otp_verify_button'),
          onPressed: _submit,
          child: Text(l10n.verify),
        ),
      ],
    );
  }
}
