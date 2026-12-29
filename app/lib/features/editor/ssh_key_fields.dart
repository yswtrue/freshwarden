import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../../theme/desktop_theme.dart';

/// SSH key editor fields for public key, fingerprint, and masked multiline private key.
class SshKeyFields extends StatefulWidget {
  const SshKeyFields({
    super.key,
    required this.publicKeyController,
    required this.privateKeyController,
    required this.fingerprintController,
    required this.enabled,
    this.hidePasswords = false,
  });

  final TextEditingController publicKeyController;
  final TextEditingController privateKeyController;
  final TextEditingController fingerprintController;
  final bool enabled;
  final bool hidePasswords;

  @override
  State<SshKeyFields> createState() => _SshKeyFieldsState();
}

class _SshKeyFieldsState extends State<SshKeyFields> {
  late bool _revealPrivateKey;

  @override
  void initState() {
    super.initState();
    // Start visible when empty (creating a new key) and masked when editing an existing secret.
    _revealPrivateKey =
        !widget.hidePasswords && widget.privateKeyController.text.isEmpty;
  }

  @override
  void didUpdateWidget(covariant SshKeyFields oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.hidePasswords && !oldWidget.hidePasswords) {
      _revealPrivateKey = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final showPrivateKey = !widget.hidePasswords && _revealPrivateKey;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TextField(
          key: const Key('editor_ssh_fingerprint_field'),
          controller: widget.fingerprintController,
          enabled: widget.enabled,
          style: FreshWardenTheme.monospace(context),
          decoration: InputDecoration(
            labelText: l10n.keyFingerprintLabel,
            hintText: 'SHA256:...',
          ),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_ssh_public_key_field'),
          controller: widget.publicKeyController,
          enabled: widget.enabled,
          minLines: 2,
          maxLines: 4,
          style: FreshWardenTheme.monospace(context),
          decoration: InputDecoration(
            labelText: l10n.publicKey,
            hintText: 'ssh-ed25519 AAAA...',
            alignLabelWithHint: true,
          ),
        ),
        const SizedBox(height: 12),
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(
              l10n.privateKey,
              style: Theme.of(context).textTheme.labelMedium?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
            ),
            TextButton.icon(
              key: const Key('editor_ssh_toggle_private_key'),
              onPressed: widget.hidePasswords
                  ? null
                  : () {
                      setState(() => _revealPrivateKey = !_revealPrivateKey);
                    },
              icon: Icon(
                showPrivateKey
                    ? Icons.visibility_off_outlined
                    : Icons.visibility_outlined,
                size: 16,
              ),
              label: Text(showPrivateKey ? l10n.hide : l10n.revealOrEdit),
            ),
          ],
        ),
        if (showPrivateKey)
          TextField(
            key: const Key('editor_ssh_private_key_field'),
            controller: widget.privateKeyController,
            enabled: widget.enabled,
            minLines: 4,
            maxLines: 8,
            enableSuggestions: false,
            autocorrect: false,
            enableIMEPersonalizedLearning: false,
            style: FreshWardenTheme.monospace(context),
            decoration: const InputDecoration(
              hintText: '-----BEGIN OPENSSH PRIVATE KEY-----',
              alignLabelWithHint: true,
            ),
          )
        else
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 14),
            decoration: BoxDecoration(
              color: scheme.surfaceContainerHighest.withValues(alpha: 0.55),
              borderRadius: BorderRadius.circular(6),
              border: Border.all(
                color: scheme.outlineVariant.withValues(alpha: 0.7),
              ),
            ),
            child: Text(
              '••••••••••••••••••••••••••••••••',
              style: FreshWardenTheme.monospace(context),
            ),
          ),
      ],
    );
  }
}
