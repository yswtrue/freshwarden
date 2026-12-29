import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import 'approval_dialog_scaffold.dart';

/// Displays a non-dismissible WebAuthn Passkey user-verification prompt.
Future<void> showPasskeyUvDialog(
  BuildContext context, {
  required PasskeyUvRequestedEvent event,
  Duration timeout = const Duration(seconds: 60),
}) {
  return showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => PasskeyUvDialog(
      event: event,
      timeout: timeout,
    ),
  );
}

/// Prompts explicit user verification using OS biometrics when available and
/// enabled, or falls back to active-session master password verification for
/// UV-required requests. For non-UV persistent writes, allows direct confirm & save
/// (sending `uvVerified: false` honestly).
class PasskeyUvDialog extends ConsumerStatefulWidget {
  const PasskeyUvDialog({
    super.key,
    required this.event,
    this.timeout = const Duration(seconds: 60),
  });

  final PasskeyUvRequestedEvent event;
  final Duration timeout;

  @override
  ConsumerState<PasskeyUvDialog> createState() => _PasskeyUvDialogState();
}

class _PasskeyUvDialogState extends ConsumerState<PasskeyUvDialog> {
  BiometricCapabilityDto? _bioCapability;
  bool _loadingCapability = true;
  bool _busy = false;
  bool _responded = false;
  bool _requestExpiredOrGone = false;
  bool _showMasterPasswordFallback = false;
  String? _errorMessage;
  Timer? _timeoutTimer;
  StreamSubscription<VaultUiEvent>? _cancelSub;
  final TextEditingController _passwordController = TextEditingController();

  @override
  void initState() {
    super.initState();
    _loadCapability();
    if (widget.timeout > Duration.zero) {
      _timeoutTimer = Timer(widget.timeout, _handleTimeout);
    }
    _cancelSub = ref.read(bridgeProvider).events.listen((event) {
      if (event is PasskeyUvCancelledEvent &&
          event.requestId == widget.event.requestId) {
        _handleRemoteCancelled();
      }
    });
  }

  @override
  void dispose() {
    _timeoutTimer?.cancel();
    unawaited(_cancelSub?.cancel());
    _cancelSub = null;
    _passwordController.dispose();
    super.dispose();
  }

  void _handleRemoteCancelled() {
    if (!mounted || _responded) return;
    _timeoutTimer?.cancel();
    _requestExpiredOrGone = true;
    _passwordController.clear();
    _dismissSelf();
  }

  Future<void> _handleTimeout() async {
    if (!mounted || _responded) return;
    _requestExpiredOrGone = true;
    // Wait for any in-flight user response RPC to finish rather than closing out from under it.
    if (_busy) return;
    try {
      await ref.read(bridgeProvider).respondPasskeyUv(
            requestId: widget.event.requestId,
            approved: false,
            uvVerified: false,
          );
    } catch (_) {
      // Fail-closed: proceed to dismiss locally if timeout rejection fails.
    }
    _dismissSelf();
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
    final l10n = AppLocalizations.of(context);
    final bridge = ref.read(bridgeProvider);
    bool verified;
    try {
      verified = await bridge.authenticateBiometrics(
        reason: l10n.passkeyVerifyReason(
          widget.event.action,
          widget.event.rpId,
        ),
      );
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      if (_requestExpiredOrGone && !_responded) {
        _dismissSelf();
        return;
      }
      setState(() {
        _busy = false;
        _errorMessage = l10n.passkeyBioFailedWithError(e.message);
      });
      return;
    }

    if (!mounted) return;
    if (_requestExpiredOrGone && !_responded) {
      _dismissSelf();
      return;
    }
    if (!verified) {
      setState(() {
        _busy = false;
        _errorMessage = l10n.passkeyBioFailed;
      });
      return;
    }

    await _sendResponse(approved: true, uvVerified: true);
  }

  Future<void> _confirmSaveWithoutUv() async {
    if (_busy) return;
    await _sendResponse(approved: true, uvVerified: false);
  }

  Future<void> _verifyWithMasterPassword() async {
    if (_busy) return;
    final l10n = AppLocalizations.of(context);
    final pw = _passwordController.text;
    if (pw.isEmpty) {
      setState(() {
        _errorMessage = l10n.passkeyMasterPasswordEmpty;
      });
      return;
    }
    await _sendResponse(
      approved: true,
      uvVerified: true,
      masterPassword: pw,
    );
  }

  Future<void> _deny() async {
    if (_busy) return;
    await _sendResponse(approved: false, uvVerified: false);
  }

  Future<void> _handleClose() async {
    if (_busy) return;
    if (_requestExpiredOrGone) {
      _dismissSelf();
      return;
    }
    await _deny();
  }

  void _dismissSelf() {
    _timeoutTimer?.cancel();
    if (!mounted) return;
    safeDismissRoute(context);
  }

  Future<void> _sendResponse({
    required bool approved,
    required bool uvVerified,
    String? masterPassword,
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
            masterPassword: approved ? masterPassword : null,
          );
      _responded = true;
      _dismissSelf();
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context);
      final isInvalidPw =
          masterPassword != null && e.code == FreshWardenErrorCode.unauthorized;
      if (isInvalidPw) {
        _passwordController.clear();
      }
      if (_requestExpiredOrGone && !_responded) {
        _dismissSelf();
        return;
      }
      if (isApprovalExpiredOrNotFound(e)) {
        _requestExpiredOrGone = true;
      }
      setState(() {
        _busy = false;
        _errorMessage =
            isInvalidPw ? l10n.passkeyMasterPasswordInvalid : e.message;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final textTheme = Theme.of(context).textTheme;
    final isSoftwareGated =
        _bioCapability?.assurance == BiometricAssurance.softwareGated;
    final uvRequired = widget.event.uvRequired;
    final persistMode = widget.event.persistMode;
    final isPersistentCreate =
        persistMode == 'create_new' || persistMode == 'attach_existing';
    final targetName =
        (widget.event.targetItemName?.trim().isNotEmpty ?? false)
            ? widget.event.targetItemName!.trim()
            : widget.event.rpId;
    final saveTargetText = persistMode == 'create_new'
        ? l10n.passkeyPersistCreateNew(targetName)
        : persistMode == 'attach_existing'
            ? l10n.passkeyPersistAttachExisting(targetName)
            : null;
    final needsPasswordField = uvRequired &&
        !_loadingCapability &&
        (!_useBiometrics || _showMasterPasswordFallback);

    final details = <({String label, String value})>[
      (label: l10n.relyingPartyLabel, value: widget.event.rpId),
      (label: l10n.originLabel, value: widget.event.origin),
      (label: l10n.actionLabel, value: widget.event.action),
      if (widget.event.userName != null &&
          widget.event.userName!.trim().isNotEmpty)
        (label: l10n.passkeyAccountLabel, value: widget.event.userName!.trim()),
      if (saveTargetText != null)
        (label: l10n.passkeySaveTargetLabel, value: saveTargetText),
    ];

    return ApprovalDialogScaffold(
      icon: Icons.fingerprint,
      title: l10n.passkeyUvTitleFull,
      body: l10n.passkeyUvBody,
      details: details,
      errorMessage: _errorMessage,
      errorTextKey: const Key('passkey_uv_error_text'),
      extraContent: [
        const SizedBox(height: 12),
        if (_loadingCapability)
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 12),
            child: Center(child: CircularProgressIndicator()),
          )
        else ...[
          if (!uvRequired && isPersistentCreate) ...[
            Container(
              key: const Key('passkey_uv_save_confirm_notice'),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: scheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                l10n.passkeySaveConfirmNotice,
                style: textTheme.bodySmall,
              ),
            ),
            const SizedBox(height: 8),
          ],
          if (_useBiometrics && isSoftwareGated) ...[
            Container(
              key: const Key('passkey_uv_software_gated_notice'),
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: scheme.tertiaryContainer,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: scheme.tertiary),
              ),
              child: Text(
                _bioCapability?.notice ?? l10n.passkeySoftwareGatedFallback,
                style: textTheme.bodySmall?.copyWith(
                  color: scheme.onTertiaryContainer,
                ),
              ),
            ),
            const SizedBox(height: 8),
          ],
          if (needsPasswordField) ...[
            if (!_useBiometrics)
              Container(
                key: const Key('passkey_uv_unavailable_notice'),
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: scheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Text(
                  l10n.passkeyMasterPasswordRequiredNotice,
                  style: textTheme.bodySmall,
                ),
              ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('passkey_uv_master_password_field'),
              controller: _passwordController,
              obscureText: true,
              autocorrect: false,
              enableSuggestions: false,
              enableIMEPersonalizedLearning: false,
              enabled: !_busy,
              autofocus: true,
              decoration: InputDecoration(
                labelText: l10n.passkeyMasterPasswordLabel,
                border: const OutlineInputBorder(),
                isDense: true,
              ),
              onSubmitted: (_) => _verifyWithMasterPassword(),
            ),
          ],
        ],
      ],
      actions: [
        if (_errorMessage != null)
          TextButton(
            key: const Key('passkey_uv_close_button'),
            onPressed: _busy ? null : _handleClose,
            child: Text(l10n.close),
          ),
        TextButton(
          key: const Key('passkey_uv_deny_button'),
          onPressed: _busy ? null : _deny,
          child: Text(l10n.deny),
        ),
        if (!_loadingCapability && uvRequired) ...[
          if (_useBiometrics && !_showMasterPasswordFallback) ...[
            TextButton(
              key: const Key('passkey_uv_use_password_toggle'),
              onPressed: _busy
                  ? null
                  : () => setState(() {
                        _showMasterPasswordFallback = true;
                        _errorMessage = null;
                      }),
              child: Text(l10n.passkeyUseMasterPasswordOption),
            ),
            FilledButton.icon(
              key: const Key('passkey_uv_biometric_button'),
              onPressed: _busy ? null : _verifyWithBiometrics,
              icon: const Icon(Icons.fingerprint, size: 18),
              label: Text(l10n.verifyWithBiometrics),
            ),
          ] else
            FilledButton(
              key: const Key('passkey_uv_master_password_button'),
              onPressed: _busy ? null : _verifyWithMasterPassword,
              child: Text(l10n.passkeyVerifyWithMasterPassword),
            ),
        ] else if (!_loadingCapability && !uvRequired) ...[
          if (_useBiometrics) ...[
            OutlinedButton(
              key: const Key('passkey_uv_confirm_save_button'),
              onPressed: _busy ? null : _confirmSaveWithoutUv,
              child: Text(l10n.passkeyConfirmAndSave),
            ),
            FilledButton.icon(
              key: const Key('passkey_uv_biometric_button'),
              onPressed: _busy ? null : _verifyWithBiometrics,
              icon: const Icon(Icons.fingerprint, size: 18),
              label: Text(l10n.verifyWithBiometrics),
            ),
          ] else
            FilledButton(
              key: const Key('passkey_uv_confirm_save_button'),
              onPressed: _busy ? null : _confirmSaveWithoutUv,
              child: Text(l10n.passkeyConfirmAndSave),
            ),
        ],
      ],
    );
  }
}
