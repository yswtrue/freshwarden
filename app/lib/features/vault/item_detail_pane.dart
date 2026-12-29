import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../common/copy_toast.dart';
import '../editor/attachments_section.dart';
import '../editor/move_to_org_dialog.dart';
import 'item_detail_sections.dart';
import 'sidebar_nav.dart';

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
  final Set<String> _revealedKeys = <String>{};

  void _toggleReveal(String key) {
    setState(() {
      if (!_revealedKeys.remove(key)) {
        _revealedKeys.add(key);
      }
    });
  }

  Future<void> _copySensitive(
    String value,
    String label, {
    String? itemId,
  }) async {
    final targetItemId = itemId ?? ref.read(vaultProvider).selectedItem?.id;
    await copySensitiveWithFeedback(
      context: context,
      ref: ref,
      value: value,
      itemId: targetItemId,
      successMessage: (l10n, clearAfter) =>
          l10n.copiedFieldAutoClear(label, clearAfter.inSeconds),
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
    final online = ref.watch(sessionProvider.select((s) => s.online));
    final selectedId = ref.watch(vaultProvider.select((v) => v.selectedItemId));
    final rawItem = ref.watch(vaultProvider.select((v) => v.selectedItem));
    final vaultError = ref.watch(vaultProvider.select((v) => v.error));
    final collections = ref.watch(vaultProvider.select((v) => v.collections));
    final item =
        (rawItem != null && selectedId != null && rawItem.id == selectedId)
            ? rawItem
            : null;
    final scheme = Theme.of(context).colorScheme;

    if (_lastItemId != item?.id) {
      _lastItemId = item?.id;
      _revealedKeys.clear();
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
      if (vaultError != null) {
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
                  vaultError,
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

    final safety = VaultItemSafety.evaluate(item, collections);
    final canMutate = online && safety.canMutate;

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (safety.isInvalidSig) ...[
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
          if (safety.isReadOnly) ...[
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
          if (safety.isPasswordsHidden) ...[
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
          _buildHeader(context, item, canMutate, online),
          const SizedBox(height: 20),
          VaultItemPayloadDetails(
            item: item,
            hidePasswords: safety.isPasswordsHidden,
            isRevealed: _revealedKeys.contains,
            onToggleReveal: _toggleReveal,
            onCopy: _copySensitive,
            onTotpCopied: (clearAfter) {
              unawaited(ref.read(vaultProvider.notifier).recordItemUse(item.id));
              showCopyToast(
                context,
                l10n.totpCopiedAutoClear(clearAfter.inSeconds),
              );
            },
          ),
          if (item.data is! SecureNoteData &&
              item.notes != null &&
              item.notes!.isNotEmpty) ...[
            const SizedBox(height: 16),
            DetailSectionCard(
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
            DetailSectionCard(
              title: l10n.customFields,
              child: Column(
                children: [
                  for (var i = 0; i < item.fields.length; i++)
                    _buildCustomField(
                      item.fields[i],
                      i,
                      hidePasswords: safety.isPasswordsHidden,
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
      SignatureStatus.invalid => l10n.invalidSignature,
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: [
            Icon(
              cipherTypeIcon(item.cipherType),
              size: 26,
              color: scheme.primary,
            ),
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
                onPressed:
                    canMutate ? () => widget.onEditItem?.call(item) : null,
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
      final key = 'custom_$index';
      return SecretFieldRow(
        label: label,
        value: value,
        revealed: !hidePasswords && _revealedKeys.contains(key),
        allowRevealAndCopy: !hidePasswords,
        onToggleReveal: () => _toggleReveal(key),
        onCopy: () => _copySensitive(value, label),
      );
    }
    return CopyableFieldRow(
      label: label,
      value: value,
      onCopy: () => _copySensitive(value, label),
    );
  }
}
