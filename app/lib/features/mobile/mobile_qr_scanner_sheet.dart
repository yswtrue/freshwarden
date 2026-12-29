import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';

final RegExp _base32Regex = RegExp(r'^[A-Z2-7]+=*$');
final RegExp _invalidPercentEscapeRegex = RegExp(r'%(?![0-9A-Fa-f]{2})');

/// Typed validation error codes for [parseOtpAuthUri].
enum OtpUriErrorCode {
  empty,
  invalidPercentEncoding,
  expectedScheme,
  unsupportedType,
  invalidParamEncoding,
  missingSecret,
  invalidSecret,
  unsupportedAlgorithm,
  invalidDigits,
  invalidPeriod,
  invalidCounter,
  invalidLabelEncoding,
}

/// [FormatException] subclass carrying a typed [OtpUriErrorCode] for localization.
class OtpUriParseException extends FormatException {
  const OtpUriParseException(
    this.code,
    String message, {
    this.detail,
  }) : super(message);

  final OtpUriErrorCode code;
  final String? detail;

  String localizedMessage(AppLocalizations l10n) => switch (code) {
        OtpUriErrorCode.empty => l10n.otpUriEmptyError,
        OtpUriErrorCode.invalidPercentEncoding =>
          l10n.otpUriInvalidPercentError,
        OtpUriErrorCode.expectedScheme => l10n.otpUriExpectedSchemeError,
        OtpUriErrorCode.unsupportedType => l10n.otpUriUnsupportedTypeError,
        OtpUriErrorCode.invalidParamEncoding =>
          l10n.otpUriInvalidParamEncodingError,
        OtpUriErrorCode.missingSecret => l10n.otpUriMissingSecretError,
        OtpUriErrorCode.invalidSecret => l10n.otpUriInvalidSecretError,
        OtpUriErrorCode.unsupportedAlgorithm =>
          l10n.otpUriUnsupportedAlgorithmError(detail ?? ''),
        OtpUriErrorCode.invalidDigits => l10n.otpUriInvalidDigitsError,
        OtpUriErrorCode.invalidPeriod => l10n.otpUriInvalidPeriodError,
        OtpUriErrorCode.invalidCounter => l10n.otpUriInvalidCounterError,
        OtpUriErrorCode.invalidLabelEncoding =>
          l10n.otpUriInvalidLabelEncodingError,
      };
}

/// Parses and validates an `otpauth://` provisioning URI into an [OtpAuthSpecDto].
///
/// Throws an [OtpUriParseException] (a [FormatException]) describing the problem
/// when the payload is invalid.
OtpAuthSpecDto parseOtpAuthUri(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty) {
    throw const OtpUriParseException(
      OtpUriErrorCode.empty,
      'OTP URI cannot be empty.',
    );
  }
  if (_invalidPercentEscapeRegex.hasMatch(trimmed)) {
    throw const OtpUriParseException(
      OtpUriErrorCode.invalidPercentEncoding,
      'Invalid percent-encoding in OTP URI.',
    );
  }
  final uri = Uri.tryParse(trimmed);
  if (uri == null || uri.scheme.toLowerCase() != 'otpauth') {
    throw const OtpUriParseException(
      OtpUriErrorCode.expectedScheme,
      'Expected an otpauth:// URI.',
    );
  }

  final type = uri.host.toLowerCase();
  if (type != 'totp' && type != 'hotp') {
    throw const OtpUriParseException(
      OtpUriErrorCode.unsupportedType,
      'Unsupported OTP type. Expected otpauth://totp/... or otpauth://hotp/...',
    );
  }
  final isHotp = type == 'hotp';

  final Map<String, String> params;
  try {
    params = uri.queryParameters;
  } on ArgumentError {
    throw const OtpUriParseException(
      OtpUriErrorCode.invalidParamEncoding,
      'Invalid percent-encoding in OTP URI parameters.',
    );
  }

  final secretRaw = params['secret'];
  if (secretRaw == null || secretRaw.trim().isEmpty) {
    throw const OtpUriParseException(
      OtpUriErrorCode.missingSecret,
      'Missing required "secret" parameter.',
    );
  }
  final normalizedSecret = secretRaw
      .toUpperCase()
      .replaceAll(' ', '')
      .replaceAll('-', '');
  if (normalizedSecret.isEmpty || !_base32Regex.hasMatch(normalizedSecret)) {
    throw const OtpUriParseException(
      OtpUriErrorCode.invalidSecret,
      'OTP secret must be valid Base32 text.',
    );
  }

  final algorithmRaw = params['algorithm']?.toUpperCase();
  final algorithm = switch (algorithmRaw) {
    null || '' || 'SHA1' => OtpAlgorithm.sha1,
    'SHA256' => OtpAlgorithm.sha256,
    'SHA512' => OtpAlgorithm.sha512,
    _ => throw OtpUriParseException(
        OtpUriErrorCode.unsupportedAlgorithm,
        'Unsupported OTP algorithm "$algorithmRaw".',
        detail: algorithmRaw,
      ),
  };

  var digits = 6;
  final digitsRaw = params['digits'];
  if (digitsRaw != null && digitsRaw.isNotEmpty) {
    final parsedDigits = int.tryParse(digitsRaw);
    if (parsedDigits == null || (parsedDigits != 6 && parsedDigits != 7 && parsedDigits != 8)) {
      throw const OtpUriParseException(
        OtpUriErrorCode.invalidDigits,
        'OTP digits must be 6, 7, or 8.',
      );
    }
    digits = parsedDigits;
  }

  var period = 30;
  final periodRaw = params['period'];
  if (periodRaw != null && periodRaw.isNotEmpty) {
    final parsedPeriod = int.tryParse(periodRaw);
    if (parsedPeriod == null || parsedPeriod <= 0) {
      throw const OtpUriParseException(
        OtpUriErrorCode.invalidPeriod,
        'OTP period must be a positive integer.',
      );
    }
    period = parsedPeriod;
  }

  int? counter;
  if (isHotp) {
    final counterRaw = params['counter'];
    if (counterRaw == null || counterRaw.isEmpty) {
      counter = 0;
    } else {
      final parsedCounter = int.tryParse(counterRaw);
      if (parsedCounter == null || parsedCounter < 0) {
        throw const OtpUriParseException(
          OtpUriErrorCode.invalidCounter,
          'HOTP counter must be a non-negative integer.',
        );
      }
      counter = parsedCounter;
    }
  }

  final String rawLabel;
  try {
    rawLabel = Uri.decodeComponent(
      uri.path.startsWith('/') ? uri.path.substring(1) : uri.path,
    ).trim();
  } on ArgumentError {
    throw const OtpUriParseException(
      OtpUriErrorCode.invalidLabelEncoding,
      'Invalid percent-encoding in OTP label.',
    );
  }
  String? labelIssuer;
  String? accountName;
  if (rawLabel.isNotEmpty) {
    final colonIdx = rawLabel.indexOf(':');
    if (colonIdx >= 0) {
      final prefix = rawLabel.substring(0, colonIdx).trim();
      final account = rawLabel.substring(colonIdx + 1).trim();
      if (prefix.isNotEmpty) labelIssuer = prefix;
      if (account.isNotEmpty) accountName = account;
    } else {
      accountName = rawLabel;
    }
  }

  final queryIssuer = params['issuer']?.trim();
  final issuer = (queryIssuer != null && queryIssuer.isNotEmpty)
      ? queryIssuer
      : labelIssuer;

  return OtpAuthSpecDto(
    rawUri: trimmed,
    issuer: issuer,
    accountName: accountName,
    algorithm: algorithm,
    digits: digits,
    period: period,
    isHotp: isHotp,
    counter: counter,
  );
}

/// Presents [MobileQrScannerSheet] as a modal bottom sheet and returns the
/// validated [OtpAuthSpecDto], or `null` if dismissed.
Future<OtpAuthSpecDto?> showMobileQrScannerSheet(BuildContext context) {
  return showModalBottomSheet<OtpAuthSpecDto>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    builder: (sheetContext) => const MobileQrScannerSheet(),
  );
}

/// Mobile-safe bottom sheet for scanning an `otpauth://` QR code via the native
/// camera channel or pasting an `otpauth://` URI manually.
class MobileQrScannerSheet extends ConsumerStatefulWidget {
  const MobileQrScannerSheet({super.key});

  @override
  ConsumerState<MobileQrScannerSheet> createState() =>
      _MobileQrScannerSheetState();
}

class _MobileQrScannerSheetState extends ConsumerState<MobileQrScannerSheet> {
  final _manualController = TextEditingController();
  bool _isScanning = false;
  String? _errorText;

  @override
  void dispose() {
    _manualController.dispose();
    super.dispose();
  }

  void _validateAndReturn(String raw) {
    try {
      final spec = parseOtpAuthUri(raw);
      _manualController.clear();
      if (!mounted) return;
      Navigator.of(context).pop(spec);
    } on OtpUriParseException catch (e) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context);
      setState(() => _errorText = e.localizedMessage(l10n));
    } on FormatException catch (e) {
      if (!mounted) return;
      setState(() => _errorText = e.message);
    }
  }

  Future<void> _scanWithCamera() async {
    if (_isScanning) return;
    setState(() {
      _isScanning = true;
      _errorText = null;
    });
    final releaseAutoLockSuppression = ref
        .read(backgroundAutoLockSuppressionProvider.notifier)
        .acquire();
    try {
      final scanned = await ref.read(mobilePlatformHostProvider).scanQrCode();
      if (!mounted) return;
      if (scanned == null) {
        return;
      }
      _validateAndReturn(scanned);
    } on MissingPluginException {
      if (!mounted) return;
      setState(() {
        _errorText = AppLocalizations.of(context).qrScannerUnavailable;
      });
    } on PlatformException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorText = e.message ??
            AppLocalizations.of(context).qrScannerLaunchFailed;
      });
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _errorText = e.message);
    } finally {
      releaseAutoLockSuppression();
      if (mounted) {
        setState(() => _isScanning = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final bottomInset = MediaQuery.viewInsetsOf(context).bottom;

    return Padding(
      padding: EdgeInsets.fromLTRB(20, 20, 20, 20 + bottomInset),
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    l10n.addTotpTitle,
                    style: Theme.of(context).textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                  ),
                ),
                IconButton(
                  tooltip: l10n.close,
                  onPressed: () {
                    _manualController.clear();
                    Navigator.of(context).pop();
                  },
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              l10n.addTotpSubtitle,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
            ),
            const SizedBox(height: 16),
            FilledButton.icon(
              key: const Key('mobile_qr_scan_button'),
              onPressed: _isScanning ? null : _scanWithCamera,
              icon: _isScanning
                  ? const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.qr_code_scanner_outlined),
              label: Text(_isScanning ? l10n.scanning : l10n.scanWithCamera),
            ),
            const SizedBox(height: 16),
            const Divider(),
            const SizedBox(height: 12),
            TextField(
              key: const Key('mobile_qr_manual_input'),
              controller: _manualController,
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              decoration: InputDecoration(
                labelText: l10n.pasteOtpUriLabel,
                hintText: 'otpauth://totp/Issuer:account?secret=...',
                border: const OutlineInputBorder(),
              ),
              onSubmitted: _validateAndReturn,
            ),
            if (_errorText != null) ...[
              const SizedBox(height: 10),
              Text(
                _errorText!,
                key: const Key('mobile_qr_error_text'),
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: scheme.error,
                    ),
              ),
            ],
            const SizedBox(height: 12),
            Row(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                TextButton(
                  onPressed: () {
                    _manualController.clear();
                    Navigator.of(context).pop();
                  },
                  child: Text(l10n.cancel),
                ),
                const SizedBox(width: 8),
                FilledButton.tonal(
                  key: const Key('mobile_qr_apply_button'),
                  onPressed: () => _validateAndReturn(_manualController.text),
                  child: Text(l10n.useUri),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
