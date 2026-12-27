import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../../theme/desktop_theme.dart';
import '../common/copy_toast.dart';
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
  bool _revealAccountNumber = false;
  bool _revealRoutingNumber = false;
  bool _revealPin = false;
  bool _revealIban = false;
  bool _revealDriversLicenseNumber = false;
  bool _revealPassportNumber = false;
  bool _revealNationalId = false;
  final Set<int> _revealedFieldIndices = <int>{};

  void _resetRevealFlags() {
    _revealPassword = false;
    _revealCardNumber = false;
    _revealCardCode = false;
    _revealSsn = false;
    _revealPassport = false;
    _revealLicense = false;
    _revealSshPrivateKey = false;
    _revealAccountNumber = false;
    _revealRoutingNumber = false;
    _revealPin = false;
    _revealIban = false;
    _revealDriversLicenseNumber = false;
    _revealPassportNumber = false;
    _revealNationalId = false;
    _revealedFieldIndices.clear();
  }

  Future<void> _copySensitive(
    String value,
    String label, {
    String? itemId,
  }) async {
    final targetItemId = itemId ?? ref.read(vaultProvider).selectedItem?.id;
    final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
    try {
      await ref.read(bridgeProvider).copySensitive(
            value,
            autoClearAfter: clearAfter,
          );
      if (targetItemId != null) {
        unawaited(ref.read(vaultProvider.notifier).recordItemUse(targetItemId));
      }
      if (!mounted) return;
      final l10n = AppLocalizations.of(context);
      showCopyToast(
        context,
        l10n.copiedFieldAutoClear(label, clearAfter.inSeconds),
      );
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      showCopyToast(context, e.message, isError: true);
    }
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

  Future<void> _confirmAndDeleteItem(VaultItem item) async {
    final l10n = AppLocalizations.of(context);
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        key: const Key('delete_item_confirm_dialog'),
        title: Text(l10n.deleteItemConfirmTitle),
        content: Text(l10n.deleteItemConfirmBody(item.name)),
        actions: [
          TextButton(
            key: const Key('delete_item_cancel_button'),
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(l10n.cancel),
          ),
          FilledButton(
            key: const Key('delete_item_confirm_button'),
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(dialogContext).colorScheme.error,
              foregroundColor: Theme.of(dialogContext).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(l10n.delete),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    await _runMutation(
      () => ref.read(vaultProvider.notifier).deleteItem(item.id),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final session = ref.watch(sessionProvider);
    final vault = ref.watch(vaultProvider);
    final selectedId = vault.selectedItemId;
    final rawItem = vault.selectedItem;
    final item =
        (rawItem != null && selectedId != null && rawItem.id == selectedId)
            ? rawItem
            : null;
    final scheme = Theme.of(context).colorScheme;

    if (_lastItemId != item?.id) {
      _lastItemId = item?.id;
      _resetRevealFlags();
    }

    if (selectedId == null) {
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
              l10n.selectItemToInspect,
              style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
            ),
          ],
        ),
      );
    }

    if (item == null) {
      if (vault.error != null) {
        return Center(
          key: const Key('detail_item_error_state'),
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(Icons.error_outline, size: 42, color: scheme.error),
                const SizedBox(height: 12),
                Text(
                  l10n.itemLoadErrorTitle,
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 6),
                Text(
                  vault.error!,
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: scheme.error,
                      ),
                ),
                const SizedBox(height: 12),
                FilledButton.tonal(
                  key: const Key('detail_item_retry_button'),
                  onPressed: () =>
                      ref.read(vaultProvider.notifier).selectItem(selectedId),
                  child: Text(l10n.retryAction),
                ),
              ],
            ),
          ),
        );
      }
      return const Center(
        key: Key('detail_item_loading'),
        child: CircularProgressIndicator(),
      );
    }

    final effectiveReadOnly = item.readOnly ||
        isOrgItemReadOnly(
          organizationId: item.organizationId,
          collectionIds: item.collectionIds,
          collections: vault.collections,
        );
    final hidePasswords = isItemPasswordsHidden(
      organizationId: item.organizationId,
      collectionIds: item.collectionIds,
      collections: vault.collections,
    );
    final canMutate = session.online &&
        item.canEdit &&
        !effectiveReadOnly &&
        !hidePasswords;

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
                          l10n.signatureInvalidBannerTitle,
                          style:
                              Theme.of(context).textTheme.titleSmall?.copyWith(
                                    color: scheme.onErrorContainer,
                                    fontWeight: FontWeight.w700,
                                  ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          l10n.signatureInvalidBannerBody,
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
          if (effectiveReadOnly) ...[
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
                      l10n.readOnlyCollectionBanner,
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
          if (hidePasswords) ...[
            Container(
              key: const Key('passwords_hidden_banner'),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              margin: const EdgeInsets.only(bottom: 16),
              decoration: BoxDecoration(
                color: scheme.tertiaryContainer,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: scheme.outlineVariant),
              ),
              child: Row(
                children: [
                  Icon(
                    Icons.visibility_off_outlined,
                    size: 18,
                    color: scheme.onTertiaryContainer,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.passwordsHiddenBanner,
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: scheme.onTertiaryContainer,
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
          _buildTypePayload(context, item, hidePasswords: hidePasswords),
          if (item.data is! SecureNoteData &&
              item.notes != null &&
              item.notes!.isNotEmpty) ...[
            const SizedBox(height: 16),
            _SectionCard(
              title: l10n.notes,
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    child: SelectableText(item.notes!),
                  ),
                  IconButton(
                    tooltip: l10n.copyNotes,
                    onPressed: () => _copySensitive(item.notes!, l10n.notes),
                    icon: const Icon(Icons.copy_outlined, size: 18),
                  ),
                ],
              ),
            ),
          ],
          if (item.fields.isNotEmpty) ...[
            const SizedBox(height: 16),
            _SectionCard(
              title: l10n.customFields,
              child: Column(
                children: [
                  for (var i = 0; i < item.fields.length; i++)
                    _buildCustomField(
                      item.fields[i],
                      i,
                      hidePasswords: hidePasswords,
                    ),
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
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final sigLabel = switch (item.signature) {
      SignatureStatus.verified => l10n.verified,
      SignatureStatus.missing => l10n.unsigned,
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
                label: Text(l10n.edit),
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
                  label: Text(l10n.moveToOrg),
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
                label: Text(l10n.trash),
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
                label: Text(l10n.restore),
              ),
              OutlinedButton.icon(
                key: const Key('detail_delete_button'),
                onPressed: canMutate ? () => _confirmAndDeleteItem(item) : null,
                icon: const Icon(Icons.delete_forever_outlined, size: 16),
                label: Text(l10n.delete),
              ),
            ],
            if (!online)
              Padding(
                padding: const EdgeInsets.only(left: 4, top: 6),
                child: Text(
                  l10n.offlineModeLabel,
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

  Widget _buildTypePayload(
    BuildContext context,
    VaultItem item, {
    required bool hidePasswords,
  }) {
    final l10n = AppLocalizations.of(context);
    return switch (item.data) {
      LoginData data => _buildLoginDetails(
          context,
          item.id,
          data,
          hidePasswords: hidePasswords,
        ),
      CardData data => _buildCardDetails(
          context,
          data,
          hidePasswords: hidePasswords,
        ),
      IdentityData data => _buildIdentityDetails(context, data),
      SecureNoteData() => _SectionCard(
          title: l10n.typeSecureNote,
          child: item.notes == null || item.notes!.isEmpty
              ? Text(
                  l10n.emptySecureNote,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                )
              : Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(
                      child: SelectableText(item.notes!),
                    ),
                    IconButton(
                      tooltip: l10n.copyNotes,
                      onPressed: () => _copySensitive(item.notes!, l10n.notes),
                      icon: const Icon(Icons.copy_outlined, size: 18),
                    ),
                  ],
                ),
        ),
      SshKeyData data => _buildSshKeyDetails(
          context,
          data,
          hidePasswords: hidePasswords,
        ),
      BankAccountData data => _buildBankAccountDetails(
          context,
          data,
          hidePasswords: hidePasswords,
        ),
      DriversLicenseData data => _buildDriversLicenseDetails(context, data),
      PassportData data => _buildPassportDetails(context, data),
    };
  }

  Widget _buildLoginDetails(
    BuildContext context,
    String itemId,
    LoginData data, {
    required bool hidePasswords,
  }) {
    final l10n = AppLocalizations.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _SectionCard(
          title: l10n.loginCredentials,
          child: Column(
            children: [
              if (data.username != null && data.username!.isNotEmpty)
                _CopyableFieldRow(
                  label: l10n.username,
                  value: data.username!,
                  onCopy: () => _copySensitive(data.username!, l10n.username),
                ),
              if (data.password != null && data.password!.isNotEmpty)
                _SecretFieldRow(
                  label: l10n.password,
                  value: data.password!,
                  revealed: !hidePasswords && _revealPassword,
                  allowRevealAndCopy: !hidePasswords,
                  revealButtonKey: const Key('reveal_password_button'),
                  copyButtonKey: const Key('copy_password_button'),
                  onToggleReveal: () {
                    setState(() => _revealPassword = !_revealPassword);
                  },
                  onCopy: () => _copySensitive(data.password!, l10n.password),
                ),
              if ((data.username == null || data.username!.isEmpty) &&
                  (data.password == null || data.password!.isEmpty))
                Align(
                  alignment: Alignment.centerLeft,
                  child: Text(l10n.noUsernameOrPassword),
                ),
            ],
          ),
        ),
        if (data.totp != null && data.totp!.isNotEmpty && !hidePasswords) ...[
          const SizedBox(height: 16),
          TotpTile(
            key: ValueKey(itemId),
            totpSecretOrUri: data.totp!,
            onCopied: (_, clearAfter) {
              unawaited(ref.read(vaultProvider.notifier).recordItemUse(itemId));
              showCopyToast(
                context,
                l10n.totpCopiedAutoClear(clearAfter.inSeconds),
              );
            },
          ),
        ],
        if (data.uris.isNotEmpty) ...[
          const SizedBox(height: 16),
          _SectionCard(
            title: l10n.uris,
            child: Column(
              children: [
                for (final uri in data.uris)
                  _CopyableFieldRow(
                    label: uri.matchType?.name ?? l10n.uri,
                    value: uri.uri,
                    onCopy: () => _copySensitive(uri.uri, l10n.uri),
                  ),
              ],
            ),
          ),
        ],
        if (data.fido2Credentials.isNotEmpty) ...[
          const SizedBox(height: 16),
          _SectionCard(
            title: l10n.passkeys,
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

  Widget _buildCardDetails(
    BuildContext context,
    CardData data, {
    required bool hidePasswords,
  }) {
    final l10n = AppLocalizations.of(context);
    final exp = [data.expMonth, data.expYear]
        .where((v) => v != null && v.isNotEmpty)
        .join('/');

    return _SectionCard(
      title: l10n.cardDetails,
      child: Column(
        children: [
          if (data.cardholderName != null && data.cardholderName!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.cardholder,
              value: data.cardholderName!,
              onCopy: () =>
                  _copySensitive(data.cardholderName!, l10n.cardholder),
            ),
          if (data.brand != null && data.brand!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.cardBrand,
              value: data.brand!,
              onCopy: () => _copySensitive(data.brand!, l10n.cardBrand),
            ),
          if (data.number != null && data.number!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.cardNumber,
              value: data.number!,
              revealed: !hidePasswords && _revealCardNumber,
              allowRevealAndCopy: !hidePasswords,
              onToggleReveal: () {
                setState(() => _revealCardNumber = !_revealCardNumber);
              },
              onCopy: () => _copySensitive(data.number!, l10n.cardNumber),
            ),
          if (exp.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.expiration,
              value: exp,
              onCopy: () => _copySensitive(exp, l10n.expiration),
            ),
          if (data.code != null && data.code!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.securityCode,
              value: data.code!,
              revealed: !hidePasswords && _revealCardCode,
              allowRevealAndCopy: !hidePasswords,
              onToggleReveal: () {
                setState(() => _revealCardCode = !_revealCardCode);
              },
              onCopy: () => _copySensitive(data.code!, l10n.securityCode),
            ),
        ],
      ),
    );
  }

  Widget _buildIdentityDetails(BuildContext context, IdentityData data) {
    final l10n = AppLocalizations.of(context);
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
      title: l10n.identityDetails,
      child: Column(
        children: [
          if (fullName.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.fullName,
              value: fullName,
              onCopy: () => _copySensitive(fullName, l10n.fullName),
            ),
          if (data.email != null && data.email!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.email,
              value: data.email!,
              onCopy: () => _copySensitive(data.email!, l10n.email),
            ),
          if (data.phone != null && data.phone!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.phone,
              value: data.phone!,
              onCopy: () => _copySensitive(data.phone!, l10n.phone),
            ),
          if (data.company != null && data.company!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.company,
              value: data.company!,
              onCopy: () => _copySensitive(data.company!, l10n.company),
            ),
          if (data.username != null && data.username!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.username,
              value: data.username!,
              onCopy: () => _copySensitive(data.username!, l10n.username),
            ),
          if (address.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.address,
              value: address,
              onCopy: () => _copySensitive(address, l10n.address),
            ),
          if (data.ssn != null && data.ssn!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.ssn,
              value: data.ssn!,
              revealed: _revealSsn,
              onToggleReveal: () => setState(() => _revealSsn = !_revealSsn),
              onCopy: () => _copySensitive(data.ssn!, l10n.ssn),
            ),
          if (data.passportNumber != null && data.passportNumber!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.passport,
              value: data.passportNumber!,
              revealed: _revealPassport,
              onToggleReveal: () =>
                  setState(() => _revealPassport = !_revealPassport),
              onCopy: () => _copySensitive(data.passportNumber!, l10n.passport),
            ),
          if (data.licenseNumber != null && data.licenseNumber!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.license,
              value: data.licenseNumber!,
              revealed: _revealLicense,
              onToggleReveal: () =>
                  setState(() => _revealLicense = !_revealLicense),
              onCopy: () => _copySensitive(data.licenseNumber!, l10n.license),
            ),
        ],
      ),
    );
  }

  Widget _buildSshKeyDetails(
    BuildContext context,
    SshKeyData data, {
    required bool hidePasswords,
  }) {
    final l10n = AppLocalizations.of(context);
    return _SectionCard(
      title: l10n.sshKeyDetails,
      child: Column(
        children: [
          if (data.keyFingerprint != null && data.keyFingerprint!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.fingerprint,
              value: data.keyFingerprint!,
              monospace: true,
              onCopy: () =>
                  _copySensitive(data.keyFingerprint!, l10n.fingerprint),
            ),
          if (data.publicKey != null && data.publicKey!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.publicKey,
              value: data.publicKey!,
              monospace: true,
              onCopy: () => _copySensitive(data.publicKey!, l10n.publicKey),
            ),
          if (data.privateKey != null && data.privateKey!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.privateKey,
              value: data.privateKey!,
              revealed: !hidePasswords && _revealSshPrivateKey,
              allowRevealAndCopy: !hidePasswords,
              onToggleReveal: () =>
                  setState(() => _revealSshPrivateKey = !_revealSshPrivateKey),
              onCopy: () => _copySensitive(data.privateKey!, l10n.privateKey),
            ),
        ],
      ),
    );
  }

  Widget _buildBankAccountDetails(
    BuildContext context,
    BankAccountData data, {
    required bool hidePasswords,
  }) {
    final l10n = AppLocalizations.of(context);
    return _SectionCard(
      title: l10n.bankAccountDetails,
      child: Column(
        children: [
          if (data.bankName != null && data.bankName!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.bankName,
              value: data.bankName!,
              onCopy: () => _copySensitive(data.bankName!, l10n.bankName),
            ),
          if (data.nameOnAccount != null && data.nameOnAccount!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.nameOnAccount,
              value: data.nameOnAccount!,
              onCopy: () =>
                  _copySensitive(data.nameOnAccount!, l10n.nameOnAccount),
            ),
          if (data.accountType != null && data.accountType!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.accountType,
              value: data.accountType!,
              onCopy: () => _copySensitive(data.accountType!, l10n.accountType),
            ),
          if (data.accountNumber != null && data.accountNumber!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.accountNumber,
              value: data.accountNumber!,
              revealed: !hidePasswords && _revealAccountNumber,
              allowRevealAndCopy: !hidePasswords,
              onToggleReveal: () => setState(
                () => _revealAccountNumber = !_revealAccountNumber,
              ),
              onCopy: () =>
                  _copySensitive(data.accountNumber!, l10n.accountNumber),
            ),
          if (data.routingNumber != null && data.routingNumber!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.routingNumber,
              value: data.routingNumber!,
              revealed: !hidePasswords && _revealRoutingNumber,
              allowRevealAndCopy: !hidePasswords,
              onToggleReveal: () => setState(
                () => _revealRoutingNumber = !_revealRoutingNumber,
              ),
              onCopy: () =>
                  _copySensitive(data.routingNumber!, l10n.routingNumber),
            ),
          if (data.branchNumber != null && data.branchNumber!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.branchNumber,
              value: data.branchNumber!,
              onCopy: () =>
                  _copySensitive(data.branchNumber!, l10n.branchNumber),
            ),
          if (data.pin != null && data.pin!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.pinLabel,
              value: data.pin!,
              revealed: !hidePasswords && _revealPin,
              allowRevealAndCopy: !hidePasswords,
              onToggleReveal: () => setState(() => _revealPin = !_revealPin),
              onCopy: () => _copySensitive(data.pin!, l10n.pinLabel),
            ),
          if (data.swiftCode != null && data.swiftCode!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.swiftCode,
              value: data.swiftCode!,
              monospace: true,
              onCopy: () => _copySensitive(data.swiftCode!, l10n.swiftCode),
            ),
          if (data.iban != null && data.iban!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.ibanLabel,
              value: data.iban!,
              revealed: !hidePasswords && _revealIban,
              allowRevealAndCopy: !hidePasswords,
              onToggleReveal: () => setState(() => _revealIban = !_revealIban),
              onCopy: () => _copySensitive(data.iban!, l10n.ibanLabel),
            ),
          if (data.bankContactPhone != null &&
              data.bankContactPhone!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.bankContactPhone,
              value: data.bankContactPhone!,
              onCopy: () => _copySensitive(
                data.bankContactPhone!,
                l10n.bankContactPhone,
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildDriversLicenseDetails(
    BuildContext context,
    DriversLicenseData data,
  ) {
    final l10n = AppLocalizations.of(context);
    final fullName = [data.firstName, data.middleName, data.lastName]
        .where((v) => v != null && v.isNotEmpty)
        .join(' ');
    return _SectionCard(
      title: l10n.driversLicenseDetails,
      child: Column(
        children: [
          if (fullName.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.fullName,
              value: fullName,
              onCopy: () => _copySensitive(fullName, l10n.fullName),
            ),
          if (data.licenseNumber != null && data.licenseNumber!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.licenseNumber,
              value: data.licenseNumber!,
              revealed: _revealDriversLicenseNumber,
              onToggleReveal: () => setState(
                () =>
                    _revealDriversLicenseNumber = !_revealDriversLicenseNumber,
              ),
              onCopy: () =>
                  _copySensitive(data.licenseNumber!, l10n.licenseNumber),
            ),
          if (data.dateOfBirth != null && data.dateOfBirth!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.dateOfBirth,
              value: data.dateOfBirth!,
              onCopy: () => _copySensitive(data.dateOfBirth!, l10n.dateOfBirth),
            ),
          if (data.licenseClass != null && data.licenseClass!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.licenseClass,
              value: data.licenseClass!,
              onCopy: () =>
                  _copySensitive(data.licenseClass!, l10n.licenseClass),
            ),
          if (data.issuingCountry != null && data.issuingCountry!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.issuingCountry,
              value: data.issuingCountry!,
              onCopy: () =>
                  _copySensitive(data.issuingCountry!, l10n.issuingCountry),
            ),
          if (data.issuingState != null && data.issuingState!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.issuingState,
              value: data.issuingState!,
              onCopy: () =>
                  _copySensitive(data.issuingState!, l10n.issuingState),
            ),
          if (data.issueDate != null && data.issueDate!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.issueDate,
              value: data.issueDate!,
              onCopy: () => _copySensitive(data.issueDate!, l10n.issueDate),
            ),
          if (data.expirationDate != null && data.expirationDate!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.expirationDate,
              value: data.expirationDate!,
              onCopy: () =>
                  _copySensitive(data.expirationDate!, l10n.expirationDate),
            ),
          if (data.issuingAuthority != null &&
              data.issuingAuthority!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.issuingAuthority,
              value: data.issuingAuthority!,
              onCopy: () => _copySensitive(
                data.issuingAuthority!,
                l10n.issuingAuthority,
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildPassportDetails(BuildContext context, PassportData data) {
    final l10n = AppLocalizations.of(context);
    final fullName = [data.givenName, data.surname]
        .where((v) => v != null && v.isNotEmpty)
        .join(' ');
    return _SectionCard(
      title: l10n.passportDetails,
      child: Column(
        children: [
          if (fullName.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.fullName,
              value: fullName,
              onCopy: () => _copySensitive(fullName, l10n.fullName),
            ),
          if (data.passportNumber != null && data.passportNumber!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.passportNumber,
              value: data.passportNumber!,
              revealed: _revealPassportNumber,
              onToggleReveal: () => setState(
                () => _revealPassportNumber = !_revealPassportNumber,
              ),
              onCopy: () =>
                  _copySensitive(data.passportNumber!, l10n.passportNumber),
            ),
          if (data.nationalIdentificationNumber != null &&
              data.nationalIdentificationNumber!.isNotEmpty)
            _SecretFieldRow(
              label: l10n.nationalIdNumber,
              value: data.nationalIdentificationNumber!,
              revealed: _revealNationalId,
              onToggleReveal: () =>
                  setState(() => _revealNationalId = !_revealNationalId),
              onCopy: () => _copySensitive(
                data.nationalIdentificationNumber!,
                l10n.nationalIdNumber,
              ),
            ),
          if (data.dateOfBirth != null && data.dateOfBirth!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.dateOfBirth,
              value: data.dateOfBirth!,
              onCopy: () => _copySensitive(data.dateOfBirth!, l10n.dateOfBirth),
            ),
          if (data.sex != null && data.sex!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.sexLabel,
              value: data.sex!,
              onCopy: () => _copySensitive(data.sex!, l10n.sexLabel),
            ),
          if (data.birthPlace != null && data.birthPlace!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.birthPlace,
              value: data.birthPlace!,
              onCopy: () => _copySensitive(data.birthPlace!, l10n.birthPlace),
            ),
          if (data.nationality != null && data.nationality!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.nationality,
              value: data.nationality!,
              onCopy: () => _copySensitive(data.nationality!, l10n.nationality),
            ),
          if (data.issuingCountry != null && data.issuingCountry!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.issuingCountry,
              value: data.issuingCountry!,
              onCopy: () =>
                  _copySensitive(data.issuingCountry!, l10n.issuingCountry),
            ),
          if (data.passportType != null && data.passportType!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.passportType,
              value: data.passportType!,
              onCopy: () =>
                  _copySensitive(data.passportType!, l10n.passportType),
            ),
          if (data.issuingAuthority != null &&
              data.issuingAuthority!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.issuingAuthority,
              value: data.issuingAuthority!,
              onCopy: () => _copySensitive(
                data.issuingAuthority!,
                l10n.issuingAuthority,
              ),
            ),
          if (data.issueDate != null && data.issueDate!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.issueDate,
              value: data.issueDate!,
              onCopy: () => _copySensitive(data.issueDate!, l10n.issueDate),
            ),
          if (data.expirationDate != null && data.expirationDate!.isNotEmpty)
            _CopyableFieldRow(
              label: l10n.expirationDate,
              value: data.expirationDate!,
              onCopy: () =>
                  _copySensitive(data.expirationDate!, l10n.expirationDate),
            ),
        ],
      ),
    );
  }

  Widget _buildCustomField(
    CustomField field,
    int index, {
    required bool hidePasswords,
  }) {
    final l10n = AppLocalizations.of(context);
    final rawName = field.name?.trim();
    final label =
        (rawName == null || rawName.isEmpty) ? l10n.unnamedField : rawName;
    final value = field.fieldType == CustomFieldType.linked
        ? (field.linkedId != null ? l10n.linkedFieldValue(field.linkedId!) : '')
        : (field.value ?? '');
    if (field.isHidden) {
      final revealed = !hidePasswords && _revealedFieldIndices.contains(index);
      return _SecretFieldRow(
        label: label,
        value: value,
        revealed: revealed,
        allowRevealAndCopy: !hidePasswords,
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
    this.allowRevealAndCopy = true,
    this.revealButtonKey,
    this.copyButtonKey,
  });

  final String label;
  final String value;
  final bool revealed;
  final VoidCallback onToggleReveal;
  final VoidCallback onCopy;
  final bool allowRevealAndCopy;
  final Key? revealButtonKey;
  final Key? copyButtonKey;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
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
              (allowRevealAndCopy && revealed) ? value : '••••••••••••',
              overflow: TextOverflow.ellipsis,
              maxLines: 3,
              style: FreshWardenTheme.monospace(context),
            ),
          ),
          IconButton(
            key: revealButtonKey,
            tooltip: revealed ? l10n.hideValue : l10n.showValue,
            constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
            padding: const EdgeInsets.all(4),
            onPressed: allowRevealAndCopy ? onToggleReveal : null,
            icon: Icon(
              revealed
                  ? Icons.visibility_off_outlined
                  : Icons.visibility_outlined,
              size: 18,
            ),
          ),
          IconButton(
            key: copyButtonKey,
            tooltip: l10n.copy,
            constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
            padding: const EdgeInsets.all(4),
            onPressed: allowRevealAndCopy ? onCopy : null,
            icon: const Icon(Icons.copy_outlined, size: 18),
          ),
        ],
      ),
    );
  }
}
