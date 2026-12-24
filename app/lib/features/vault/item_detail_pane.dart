import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../state/providers.dart';
import '../../theme/desktop_theme.dart';
import '../editor/attachments_section.dart';
import '../editor/move_to_org_dialog.dart';
import 'sidebar_nav.dart';
import 'totp_tile.dart';

/// Right-hand detail pane displaying decrypted item fields, encryption & signature
/// safety indicators, masked secret toggles, guarded clipboard copies, and live TOTP.
class ItemDetailPane extends ConsumerStatefulWidget {
  const ItemDetailPane({
    super.key,
    this.onEditItem,
    this.pickAttachmentFile,
    this.saveAttachmentFile,
  });

  final void Function(VaultItem item)? onEditItem;
  final PickAttachmentFile? pickAttachmentFile;
  final SaveAttachmentFile? saveAttachmentFile;

  @override
  ConsumerState<ItemDetailPane> createState() => _ItemDetailPaneState();
}

class _ItemDetailPaneState extends ConsumerState<ItemDetailPane> {
  String? _lastItemId;
  bool _revealPassword = false;
  bool _revealCardNumber = false;
  bool _revealCardCode = false;
  bool _revealSsn = false;
  bool _revealPassport = false;
  bool _revealLicense = false;
  bool _revealSshPrivateKey = false;
  final Set<int> _revealedFieldIndices = <int>{};

  void _resetRevealFlags() {
    _revealPassword = false;
    _revealCardNumber = false;
    _revealCardCode = false;
    _revealSsn = false;
    _revealPassport = false;
    _revealLicense = false;
    _revealSshPrivateKey = false;
    _revealedFieldIndices.clear();
  }

  Future<void> _copySensitive(String value, String label) async {
    final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
    await ref.read(bridgeProvider).copySensitive(
          value,
          autoClearAfter: clearAfter,
        );
    if (!mounted) return;
    final messenger = ScaffoldMessenger.maybeOf(context);
    messenger?.hideCurrentSnackBar();
    messenger?.showSnackBar(
      SnackBar(
        content: Text(
          '$label copied to clipboard — auto-clears in ${clearAfter.inSeconds}s',
        ),
        duration: const Duration(seconds: 3),
      ),
    );
  }

  Future<void> _runMutation(Future<void> Function() action) async {
    try {
      await action();
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      final messenger = ScaffoldMessenger.maybeOf(context);
      messenger?.hideCurrentSnackBar();
      messenger?.showSnackBar(
        SnackBar(content: Text(e.message)),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final session = ref.watch(sessionProvider);
    final vault = ref.watch(vaultProvider);
    final item = vault.selectedItem;
    final scheme = Theme.of(context).colorScheme;

    if (_lastItemId != item?.id) {
      _lastItemId = item?.id;
      _resetRevealFlags();
    }

    if (item == null) {
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(
              Icons.shield_outlined,
              size: 48,
              color: scheme.onSurfaceVariant.withValues(alpha: 0.5),
            ),
            const SizedBox(height: 12),
            Text(
              'Select an item to inspect details.',
              style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
            ),
          ],
        ),
      );
    }

    final canMutate = session.online && item.canEdit;

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (item.signature == SignatureStatus.invalid) ...[
            Container(
              key: const Key('signature_invalid_banner'),
              padding: const EdgeInsets.all(12),
              margin: const EdgeInsets.only(bottom: 16),
              decoration: BoxDecoration(
                color: scheme.errorContainer,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: scheme.error),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(Icons.gpp_bad_outlined, color: scheme.error, size: 22),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'Signature Verification Failed (SignatureInvalid)',
                          style:
                              Theme.of(context).textTheme.titleSmall?.copyWith(
                                    color: scheme.onErrorContainer,
                                    fontWeight: FontWeight.w700,
                                  ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          'Cryptographic signature verification failed for this payload. Editing and deletion are blocked to prevent tampering.',
                          style:
                              Theme.of(context).textTheme.bodySmall?.copyWith(
                                    color: scheme.onErrorContainer,
                                  ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ],
          if (item.readOnly) ...[
            Container(
              key: const Key('readonly_collection_badge'),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              margin: const EdgeInsets.only(bottom: 16),
              decoration: BoxDecoration(
                color: scheme.secondaryContainer,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: scheme.outlineVariant),
              ),
              child: Row(
                children: [
                  Icon(
                    Icons.lock_outline,
                    size: 18,
                    color: scheme.onSecondaryContainer,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Read-Only Collection — Editing and deletion are disabled.',
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: scheme.onSecondaryContainer,
                            fontWeight: FontWeight.w600,
                          ),
                    ),
                  ),
                ],
              ),
            ),
          ],
          _buildHeader(context, item, canMutate, session.online),
          const SizedBox(height: 20),
          _buildTypePayload(context, item),
          if (item.notes != null && item.notes!.isNotEmpty) ...[
            const SizedBox(height: 16),
            _SectionCard(
              title: 'Notes',
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    child: SelectableText(item.notes!),
                  ),
                  IconButton(
                    tooltip: 'Copy notes',
                    onPressed: () => _copySensitive(item.notes!, 'Notes'),
                    icon: const Icon(Icons.copy_outlined, size: 18),
                  ),
                ],
              ),
            ),
          ],
          if (item.fields.isNotEmpty) ...[
            const SizedBox(height: 16),
            _SectionCard(
              title: 'Custom Fields',
              child: Column(
                children: [
                  for (var i = 0; i < item.fields.length; i++)
                    _buildCustomField(item.fields[i], i),
                ],
              ),
            ),
          ],
          const SizedBox(height: 16),
          AttachmentsSection(
            item: item,
            canUpload: canMutate && !item.isTrashed,
            pickAttachmentFile: widget.pickAttachmentFile,
            saveAttachmentFile: widget.saveAttachmentFile,
          ),
        ],
      ),
    );
  }

  Widget _buildHeader(
    BuildContext context,
    VaultItem item,
    bool canMutate,
    bool online,
  ) {
    final scheme = Theme.of(context).colorScheme;
    final sigLabel = switch (item.signature) {
      SignatureStatus.verified => 'Verified',
      SignatureStatus.missing => 'Unsigned',
      SignatureStatus.invalid => 'SignatureInvalid',
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: [
            Icon(cipherTypeIcon(item.cipherType), size: 26, color: scheme.primary),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                item.name,
                key: const Key('detail_item_title'),
                style: Theme.of(context).textTheme.headlineSmall,
              ),
            ),
            if (item.favorite)
              Padding(
                padding: const EdgeInsets.only(right: 8),
                child: Icon(Icons.star, size: 20, color: scheme.tertiary),
              ),
            EncryptionProfileBadge(
              key: const Key('detail_profile_badge'),
              profile: item.profile,
            ),
            const SizedBox(width: 8),
            Chip(
              label: Text(sigLabel),
              visualDensity: VisualDensity.compact,
              backgroundColor: item.signature == SignatureStatus.invalid
                  ? scheme.errorContainer
                  : null,
            ),
          ],
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            if (!item.isTrashed) ...[
              FilledButton.tonalIcon(
                key: const Key('detail_edit_button'),
                onPressed: canMutate
                    ? () => widget.onEditItem?.call(item)
                    : null,
                icon: const Icon(Icons.edit_outlined, size: 16),
                label: const Text('Edit'),
              ),
              if (item.organizationId == null)
                OutlinedButton.icon(
                  key: const Key('detail_move_to_org_button'),
                  onPressed: canMutate
                      ? () {
                          showDialog<VaultItem>(
                            context: context,
                            builder: (_) => MoveToOrgDialog(item: item),
                          );
                        }
                      : null,
                  icon: const Icon(Icons.drive_file_move_outlined, size: 16),
                  label: const Text('Move to Org'),
                ),
              OutlinedButton.icon(
                key: const Key('detail_trash_button'),
                onPressed: canMutate
                    ? () => _runMutation(
                          () => ref
                              .read(vaultProvider.notifier)
                              .trashItem(item.id),
                        )
                    : null,
                icon: const Icon(Icons.delete_outline, size: 16),
                label: const Text('Trash'),
              ),
            ] else ...[
              FilledButton.tonalIcon(
                key: const Key('detail_restore_button'),
                onPressed: canMutate
                    ? () => _runMutation(
                          () => ref
                              .read(vaultProvider.notifier)
                              .restoreItem(item.id),
                        )
                    : null,
                icon: const Icon(Icons.restore_from_trash_outlined, size: 16),
                label: const Text('Restore'),
              ),
              OutlinedButton.icon(
                key: const Key('detail_delete_button'),
                onPressed: canMutate
                    ? () => _runMutation(
                          () => ref
                              .read(vaultProvider.notifier)
                              .deleteItem(item.id),
                        )
                    : null,
                icon: const Icon(Icons.delete_forever_outlined, size: 16),
                label: const Text('Delete'),
              ),
            ],
            if (!online)
              Padding(
                padding: const EdgeInsets.only(left: 4, top: 6),
                child: Text(
                  'Offline mode',
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                ),
              ),
          ],
        ),
      ],
    );
  }

  Widget _buildTypePayload(BuildContext context, VaultItem item) {
    return switch (item.data) {
      LoginData data => _buildLoginDetails(context, item.id, data),
      CardData data => _buildCardDetails(context, data),
      IdentityData data => _buildIdentityDetails(context, data),
      SecureNoteData() => _SectionCard(
          title: 'Secure Note',
          child: Text(
            item.notes == null || item.notes!.isEmpty
                ? 'Empty secure note.'
                : 'Encrypted note content displayed below.',
            style: Theme.of(context).textTheme.bodySmall?.copyWith(
                  color: Theme.of(context).colorScheme.onSurfaceVariant,
                ),
          ),
        ),
      SshKeyData data => _buildSshKeyDetails(context, data),
    };
  }

  Widget _buildLoginDetails(
    BuildContext context,
    String itemId,
    LoginData data,
  ) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _SectionCard(
          title: 'Login Credentials',
          child: Column(
            children: [
              if (data.username != null && data.username!.isNotEmpty)
                _CopyableFieldRow(
                  label: 'Username',
                  value: data.username!,
                  onCopy: () => _copySensitive(data.username!, 'Username'),
                ),
              if (data.password != null && data.password!.isNotEmpty)
                _SecretFieldRow(
                  label: 'Password',
                  value: data.password!,
                  revealed: _revealPassword,
                  revealButtonKey: const Key('reveal_password_button'),
                  copyButtonKey: const Key('copy_password_button'),
                  onToggleReveal: () {
                    setState(() => _revealPassword = !_revealPassword);
                  },
                  onCopy: () => _copySensitive(data.password!, 'Password'),
                ),
              if ((data.username == null || data.username!.isEmpty) &&
                  (data.password == null || data.password!.isEmpty))
                const Align(
                  alignment: Alignment.centerLeft,
                  child: Text('No username or password saved.'),
                ),
            ],
          ),
        ),
        if (data.totp != null && data.totp!.isNotEmpty) ...[
          const SizedBox(height: 16),
          TotpTile(
            key: ValueKey(itemId),
            totpSecretOrUri: data.totp!,
          ),
        ],
        if (data.uris.isNotEmpty) ...[
          const SizedBox(height: 16),
          _SectionCard(
            title: 'URIs',
            child: Column(
              children: [
                for (final uri in data.uris)
                  _CopyableFieldRow(
                    label: uri.matchType?.name ?? 'URI',
                    value: uri.uri,
                    onCopy: () => _copySensitive(uri.uri, 'URI'),
                  ),
              ],
            ),
          ),
        ],
        if (data.fido2Credentials.isNotEmpty) ...[
          const SizedBox(height: 16),
          _SectionCard(
            title: 'Passkeys',
            child: Column(
              children: [
                for (final cred in data.fido2Credentials)
                  ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    leading: const Icon(Icons.fingerprint, size: 18),
                    title: Text(cred.rpName ?? cred.rpId),
                    subtitle: Text(cred.userName ?? cred.userHandle),
                  ),
              ],
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildCardDetails(BuildContext context, CardData data) {
    final exp = [data.expMonth, data.expYear]
        .where((v) => v != null && v.isNotEmpty)
        .join('/');

    return _SectionCard(
      title: 'Card Details',
      child: Column(
        children: [
          if (data.cardholderName != null && data.cardholderName!.isNotEmpty)
            _CopyableFieldRow(
              label: 'Cardholder',
              value: data.cardholderName!,
              onCopy: () =>
                  _copySensitive(data.cardholderName!, 'Cardholder'),
            ),
          if (data.brand != null && data.brand!.isNotEmpty)
            _CopyableFieldRow(
              label: 'Brand',
              value: data.brand!,
              onCopy: () => _copySensitive(data.brand!, 'Card brand'),
            ),
          if (data.number != null && data.number!.isNotEmpty)
            _SecretFieldRow(
              label: 'Card Number',
              value: data.number!,
              revealed: _revealCardNumber,
              onToggleReveal: () {
                setState(() => _revealCardNumber = !_revealCardNumber);
              },
              onCopy: () => _copySensitive(data.number!, 'Card number'),
            ),
          if (exp.isNotEmpty)
            _CopyableFieldRow(
              label: 'Expiration',
              value: exp,
              onCopy: () => _copySensitive(exp, 'Expiration'),
            ),
          if (data.code != null && data.code!.isNotEmpty)
            _SecretFieldRow(
              label: 'Security Code',
              value: data.code!,
              revealed: _revealCardCode,
              onToggleReveal: () {
                setState(() => _revealCardCode = !_revealCardCode);
              },
              onCopy: () => _copySensitive(data.code!, 'Security code'),
            ),
        ],
      ),
    );
  }

  Widget _buildIdentityDetails(BuildContext context, IdentityData data) {
    final fullName = [data.title, data.firstName, data.middleName, data.lastName]
        .where((v) => v != null && v.isNotEmpty)
        .join(' ');
    final address = [
      data.address1,
      data.address2,
      data.address3,
      data.city,
      data.state,
      data.postalCode,
      data.country,
    ].where((v) => v != null && v.isNotEmpty).join(', ');

    return _SectionCard(
      title: 'Identity Details',
      child: Column(
        children: [
          if (fullName.isNotEmpty)
            _CopyableFieldRow(
              label: 'Full Name',
              value: fullName,
              onCopy: () => _copySensitive(fullName, 'Full name'),
            ),
          if (data.email != null && data.email!.isNotEmpty)
            _CopyableFieldRow(
              label: 'Email',
              value: data.email!,
              onCopy: () => _copySensitive(data.email!, 'Email'),
            ),
          if (data.phone != null && data.phone!.isNotEmpty)
            _CopyableFieldRow(
              label: 'Phone',
              value: data.phone!,
              onCopy: () => _copySensitive(data.phone!, 'Phone'),
            ),
          if (data.company != null && data.company!.isNotEmpty)
            _CopyableFieldRow(
              label: 'Company',
              value: data.company!,
              onCopy: () => _copySensitive(data.company!, 'Company'),
            ),
          if (data.username != null && data.username!.isNotEmpty)
            _CopyableFieldRow(
              label: 'Username',
              value: data.username!,
              onCopy: () => _copySensitive(data.username!, 'Username'),
            ),
          if (address.isNotEmpty)
            _CopyableFieldRow(
              label: 'Address',
              value: address,
              onCopy: () => _copySensitive(address, 'Address'),
            ),
          if (data.ssn != null && data.ssn!.isNotEmpty)
            _SecretFieldRow(
              label: 'SSN',
              value: data.ssn!,
              revealed: _revealSsn,
              onToggleReveal: () => setState(() => _revealSsn = !_revealSsn),
              onCopy: () => _copySensitive(data.ssn!, 'SSN'),
            ),
          if (data.passportNumber != null && data.passportNumber!.isNotEmpty)
            _SecretFieldRow(
              label: 'Passport',
              value: data.passportNumber!,
              revealed: _revealPassport,
              onToggleReveal: () =>
                  setState(() => _revealPassport = !_revealPassport),
              onCopy: () => _copySensitive(data.passportNumber!, 'Passport'),
            ),
          if (data.licenseNumber != null && data.licenseNumber!.isNotEmpty)
            _SecretFieldRow(
              label: 'License',
              value: data.licenseNumber!,
              revealed: _revealLicense,
              onToggleReveal: () =>
                  setState(() => _revealLicense = !_revealLicense),
              onCopy: () => _copySensitive(data.licenseNumber!, 'License'),
            ),
        ],
      ),
    );
  }

  Widget _buildSshKeyDetails(BuildContext context, SshKeyData data) {
    return _SectionCard(
      title: 'SSH Key',
      child: Column(
        children: [
          if (data.keyFingerprint != null && data.keyFingerprint!.isNotEmpty)
            _CopyableFieldRow(
              label: 'Fingerprint',
              value: data.keyFingerprint!,
              monospace: true,
              onCopy: () =>
                  _copySensitive(data.keyFingerprint!, 'SSH fingerprint'),
            ),
          if (data.publicKey != null && data.publicKey!.isNotEmpty)
            _CopyableFieldRow(
              label: 'Public Key',
              value: data.publicKey!,
              monospace: true,
              onCopy: () => _copySensitive(data.publicKey!, 'Public key'),
            ),
          if (data.privateKey != null && data.privateKey!.isNotEmpty)
            _SecretFieldRow(
              label: 'Private Key',
              value: data.privateKey!,
              revealed: _revealSshPrivateKey,
              onToggleReveal: () =>
                  setState(() => _revealSshPrivateKey = !_revealSshPrivateKey),
              onCopy: () => _copySensitive(data.privateKey!, 'Private key'),
            ),
        ],
      ),
    );
  }

  Widget _buildCustomField(CustomField field, int index) {
    final label = field.name ?? 'Custom Field';
    final value = field.value ?? '';
    if (field.isHidden) {
      final revealed = _revealedFieldIndices.contains(index);
      return _SecretFieldRow(
        label: label,
        value: value,
        revealed: revealed,
        onToggleReveal: () {
          setState(() {
            if (revealed) {
              _revealedFieldIndices.remove(index);
            } else {
              _revealedFieldIndices.add(index);
            }
          });
        },
        onCopy: () => _copySensitive(value, label),
      );
    }
    return _CopyableFieldRow(
      label: label,
      value: value,
      onCopy: () => _copySensitive(value, label),
    );
  }
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({
    required this.title,
    required this.child,
  });

  final String title;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              title,
              style: Theme.of(context).textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
            ),
            const SizedBox(height: 10),
            child,
          ],
        ),
      ),
    );
  }
}

class _CopyableFieldRow extends StatelessWidget {
  const _CopyableFieldRow({
    required this.label,
    required this.value,
    required this.onCopy,
    this.monospace = false,
  });

  final String label;
  final String value;
  final VoidCallback onCopy;
  final bool monospace;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          SizedBox(
            width: 88,
            child: Text(
              label,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: Theme.of(context).textTheme.labelMedium?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
            ),
          ),
          const SizedBox(width: 6),
          Expanded(
            child: SelectableText(
              value,
              style: monospace ? FreshWardenTheme.monospace(context) : null,
            ),
          ),
          IconButton(
            tooltip: 'Copy $label',
            constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
            padding: const EdgeInsets.all(4),
            onPressed: onCopy,
            icon: const Icon(Icons.copy_outlined, size: 18),
          ),
        ],
      ),
    );
  }
}

class _SecretFieldRow extends StatelessWidget {
  const _SecretFieldRow({
    required this.label,
    required this.value,
    required this.revealed,
    required this.onToggleReveal,
    required this.onCopy,
    this.revealButtonKey,
    this.copyButtonKey,
  });

  final String label;
  final String value;
  final bool revealed;
  final VoidCallback onToggleReveal;
  final VoidCallback onCopy;
  final Key? revealButtonKey;
  final Key? copyButtonKey;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          SizedBox(
            width: 88,
            child: Text(
              label,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: Theme.of(context).textTheme.labelMedium?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
            ),
          ),
          const SizedBox(width: 6),
          Expanded(
            child: Text(
              revealed ? value : '••••••••••••',
              overflow: TextOverflow.ellipsis,
              maxLines: 3,
              style: FreshWardenTheme.monospace(context),
            ),
          ),
          IconButton(
            key: revealButtonKey,
            tooltip: revealed ? 'Hide $label' : 'Reveal $label',
            constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
            padding: const EdgeInsets.all(4),
            onPressed: onToggleReveal,
            icon: Icon(
              revealed
                  ? Icons.visibility_off_outlined
                  : Icons.visibility_outlined,
              size: 18,
            ),
          ),
          IconButton(
            key: copyButtonKey,
            tooltip: 'Copy $label',
            constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
            padding: const EdgeInsets.all(4),
            onPressed: onCopy,
            icon: const Icon(Icons.copy_outlined, size: 18),
          ),
        ],
      ),
    );
  }
}
