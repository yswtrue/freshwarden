import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../theme/desktop_theme.dart';

/// Mutable form state for a single login URI row.
class LoginUriDraft {
  LoginUriDraft({
    String uri = '',
    this.matchType,
  }) : controller = TextEditingController(text: uri);

  final TextEditingController controller;
  UriMatchType? matchType;

  void dispose() => controller.dispose();
}

/// Login-specific editor fields: username, password + generator, TOTP + QR scan,
/// multi-URI list with [UriMatchType] selectors, and preserved passkey indicator.
class LoginFields extends StatefulWidget {
  const LoginFields({
    super.key,
    required this.usernameController,
    required this.passwordController,
    required this.totpController,
    required this.uris,
    required this.enabled,
    this.hidePasswords = false,
    required this.onAddUri,
    required this.onRemoveUri,
    required this.onUriMatchTypeChanged,
    required this.onGeneratePassword,
    required this.onScanQr,
    this.isGeneratingPassword = false,
    this.isScanningQr = false,
    this.passkeyCount = 0,
  });

  final TextEditingController usernameController;
  final TextEditingController passwordController;
  final TextEditingController totpController;
  final List<LoginUriDraft> uris;
  final bool enabled;
  final bool hidePasswords;
  final VoidCallback onAddUri;
  final ValueChanged<int> onRemoveUri;
  final void Function(int index, UriMatchType? matchType) onUriMatchTypeChanged;
  final VoidCallback onGeneratePassword;
  final VoidCallback onScanQr;
  final bool isGeneratingPassword;
  final bool isScanningQr;
  final int passkeyCount;

  @override
  State<LoginFields> createState() => _LoginFieldsState();
}

class _LoginFieldsState extends State<LoginFields> {
  bool _revealPassword = false;
  bool _revealTotp = false;

  @override
  void didUpdateWidget(covariant LoginFields oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.hidePasswords && !oldWidget.hidePasswords) {
      _revealPassword = false;
      _revealTotp = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final revealPassword = !widget.hidePasswords && _revealPassword;
    final revealTotp = !widget.hidePasswords && _revealTotp;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TextField(
          key: const Key('editor_login_username_field'),
          controller: widget.usernameController,
          enabled: widget.enabled,
          decoration: InputDecoration(
            labelText: l10n.username,
            prefixIcon: const Icon(Icons.person_outline, size: 18),
          ),
        ),
        const SizedBox(height: 12),
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_login_password_field'),
                controller: widget.passwordController,
                enabled: widget.enabled,
                obscureText: widget.hidePasswords || !_revealPassword,
                enableSuggestions: false,
                autocorrect: false,
                enableIMEPersonalizedLearning: false,
                style: FreshWardenTheme.monospace(context),
                decoration: InputDecoration(
                  labelText: l10n.password,
                  prefixIcon: const Icon(Icons.password_outlined, size: 18),
                  suffixIcon: IconButton(
                    key: const Key('editor_toggle_password_visibility'),
                    tooltip: revealPassword
                        ? l10n.hidePassword
                        : l10n.showPassword,
                    onPressed: widget.hidePasswords
                        ? null
                        : () {
                            setState(() => _revealPassword = !_revealPassword);
                          },
                    icon: Icon(
                      revealPassword
                          ? Icons.visibility_off_outlined
                          : Icons.visibility_outlined,
                      size: 18,
                    ),
                  ),
                ),
              ),
            ),
            const SizedBox(width: 8),
            Tooltip(
              message: l10n.generateStrongPassword,
              child: OutlinedButton.icon(
                key: const Key('editor_generate_password_button'),
                onPressed: widget.enabled && !widget.isGeneratingPassword
                    ? widget.onGeneratePassword
                    : null,
                icon: const Icon(Icons.auto_fix_high_outlined, size: 16),
                label: Text(l10n.generate),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_login_totp_field'),
                controller: widget.totpController,
                enabled: widget.enabled,
                obscureText: widget.hidePasswords || !_revealTotp,
                enableSuggestions: false,
                autocorrect: false,
                enableIMEPersonalizedLearning: false,
                style: FreshWardenTheme.monospace(context),
                decoration: InputDecoration(
                  labelText: l10n.totpKeyField,
                  prefixIcon: const Icon(Icons.schedule_outlined, size: 18),
                  suffixIcon: IconButton(
                    key: const Key('editor_toggle_totp_visibility'),
                    tooltip: revealTotp
                        ? l10n.hideTotpSecret
                        : l10n.showTotpSecret,
                    onPressed: widget.hidePasswords
                        ? null
                        : () {
                            setState(() => _revealTotp = !_revealTotp);
                          },
                    icon: Icon(
                      revealTotp
                          ? Icons.visibility_off_outlined
                          : Icons.visibility_outlined,
                      size: 18,
                    ),
                  ),
                ),
              ),
            ),
            const SizedBox(width: 8),
            Tooltip(
              message: l10n.scanQrFromScreen,
              child: OutlinedButton.icon(
                key: const Key('editor_scan_qr_button'),
                onPressed: widget.enabled && !widget.isScanningQr
                    ? widget.onScanQr
                    : null,
                icon: const Icon(Icons.qr_code_scanner_outlined, size: 16),
                label: Text(l10n.scanQr),
              ),
            ),
          ],
        ),
        const SizedBox(height: 16),
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(
              l10n.uris,
              style: Theme.of(context).textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
            ),
            TextButton.icon(
              key: const Key('editor_add_uri_button'),
              onPressed: widget.enabled ? widget.onAddUri : null,
              icon: const Icon(Icons.add, size: 16),
              label: Text(l10n.addUri),
            ),
          ],
        ),
        if (widget.uris.isEmpty)
          Padding(
            padding: const EdgeInsets.only(bottom: 4),
            child: Text(
              l10n.noUrisConfigured,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
            ),
          )
        else
          for (var i = 0; i < widget.uris.length; i++) ...[
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  Expanded(
                    flex: 3,
                    child: TextField(
                      key: Key('editor_uri_field_$i'),
                      controller: widget.uris[i].controller,
                      enabled: widget.enabled,
                      decoration: InputDecoration(
                        labelText: l10n.uriIndexedLabel(i + 1),
                        hintText: 'https://example.com/login',
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    flex: 2,
                    child: InputDecorator(
                      decoration: InputDecoration(
                        labelText: l10n.matchDetectionLabel,
                        contentPadding: const EdgeInsets.symmetric(
                            horizontal: 10, vertical: 2),
                      ),
                      child: DropdownButtonHideUnderline(
                        child: DropdownButton<UriMatchType?>(
                          key: Key('editor_uri_match_$i'),
                          isExpanded: true,
                          isDense: true,
                          value: widget.uris[i].matchType,
                          onChanged: widget.enabled
                              ? (value) =>
                                  widget.onUriMatchTypeChanged(i, value)
                              : null,
                          items: [
                            DropdownMenuItem<UriMatchType?>(
                              key: const Key('uri_match_option_default'),
                              value: null,
                              child: Text(l10n.uriMatchName(null)),
                            ),
                            for (final mode in UriMatchType.values)
                              DropdownMenuItem<UriMatchType?>(
                                key: Key('uri_match_option_${mode.name}'),
                                value: mode,
                                child: Text(l10n.uriMatchName(mode.name)),
                              ),
                          ],
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(width: 4),
                  IconButton(
                    key: Key('editor_uri_remove_$i'),
                    tooltip: l10n.removeUri,
                    onPressed: widget.enabled
                        ? () => widget.onRemoveUri(i)
                        : null,
                    icon: const Icon(Icons.delete_outline, size: 18),
                  ),
                ],
              ),
            ),
          ],
        if (widget.passkeyCount > 0) ...[
          const SizedBox(height: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            decoration: BoxDecoration(
              color: scheme.surfaceContainerHighest.withValues(alpha: 0.6),
              borderRadius: BorderRadius.circular(6),
            ),
            child: Row(
              children: [
                const Icon(Icons.fingerprint, size: 18),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    l10n.passkeysAttachedNotice(widget.passkeyCount),
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }
}
