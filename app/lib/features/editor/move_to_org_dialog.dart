import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../state/providers.dart';
import '../vault/sidebar_nav.dart';

/// Displays an explicit confirmation dialog before downgrading an item from
/// authenticated `v2` encryption to legacy `v1` encryption.
Future<bool> showV1DowngradeConfirmDialog(
  BuildContext context, {
  required String itemName,
  required String orgName,
}) async {
  final confirmed = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) {
      final scheme = Theme.of(dialogContext).colorScheme;
      return AlertDialog(
        key: const Key('v1_downgrade_confirm_dialog'),
        icon: Icon(Icons.warning_amber_rounded, color: scheme.error, size: 32),
        title: const Text('Confirm v2 → v1 Encryption Downgrade'),
        content: SizedBox(
          width: 420,
          child: Text(
            'Moving "$itemName" into "$orgName" will downgrade its encryption from '
            'authenticated v2 to legacy v1 and remove v2 cryptographic signature protection.\n\n'
            'Are you sure you want to proceed with this downgrade?',
          ),
        ),
        actions: [
          TextButton(
            key: const Key('v1_downgrade_cancel_button'),
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const Key('v1_downgrade_confirm_button'),
            style: FilledButton.styleFrom(
              backgroundColor: scheme.error,
              foregroundColor: scheme.onError,
            ),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: const Text('Confirm Downgrade'),
          ),
        ],
      );
    },
  );
  return confirmed ?? false;
}

/// Modal dialog for moving a personal vault item into an organization and one
/// or more writable collections, enforcing explicit `V2 → V1` downgrade confirmation.
class MoveToOrgDialog extends ConsumerStatefulWidget {
  const MoveToOrgDialog({
    super.key,
    required this.item,
  });

  final VaultItem item;

  @override
  ConsumerState<MoveToOrgDialog> createState() => _MoveToOrgDialogState();
}

class _MoveToOrgDialogState extends ConsumerState<MoveToOrgDialog> {
  String? _selectedOrgId;
  final Set<String> _selectedCollectionIds = <String>{};
  bool _isSubmitting = false;
  String? _error;

  Future<void> _submit() async {
    final session = ref.read(sessionProvider);
    if (!session.isUnlocked || !session.online || _isSubmitting) return;
    if (!widget.item.canEdit || widget.item.isTrashed) return;

    final vault = ref.read(vaultProvider);
    final summary =
        vault.items.where((i) => i.id == widget.item.id).firstOrNull;
    if (summary != null &&
        (summary.isTrashed ||
            summary.readOnly ||
            summary.signature == SignatureStatus.invalid)) {
      setState(() {
        _error = 'This item can no longer be moved in its current state.';
      });
      return;
    }

    final orgId = _selectedOrgId;
    if (orgId == null) {
      setState(() => _error = 'Select a target organization.');
      return;
    }

    final org = vault.organizations.where((o) => o.id == orgId).firstOrNull;
    if (org == null) {
      setState(() {
        _selectedOrgId = null;
        _selectedCollectionIds.clear();
        _error = 'Selected organization is no longer available.';
      });
      return;
    }
    if (org.profile == EncryptionProfile.unknown) {
      setState(() {
        _error = 'Cannot move item to an organization with unknown encryption profile.';
      });
      return;
    }

    if (_selectedCollectionIds.isEmpty) {
      setState(() => _error = 'Select at least one writable collection.');
      return;
    }

    final validCollectionIds = <String>[];
    for (final cid in _selectedCollectionIds) {
      final col = vault.collections
          .where((c) => c.id == cid && c.organizationId == orgId)
          .firstOrNull;
      if (col == null || col.readOnly) {
        setState(() {
          _error = 'One or more selected collections are read-only or unavailable.';
        });
        return;
      }
      validCollectionIds.add(col.id);
    }

    final requiresDowngrade = widget.item.profile == EncryptionProfile.v2 &&
        org.profile == EncryptionProfile.v1;

    var confirmV1Downgrade = false;
    if (requiresDowngrade) {
      final confirmed = await showV1DowngradeConfirmDialog(
        context,
        itemName: widget.item.name,
        orgName: org.name,
      );
      if (!confirmed || !mounted) return;
      final postSession = ref.read(sessionProvider);
      if (!postSession.isUnlocked || !postSession.online) return;
      confirmV1Downgrade = true;
    }

    await _performMove(
      orgId: orgId,
      orgName: org.name,
      collectionIds: validCollectionIds,
      confirmV1Downgrade: confirmV1Downgrade,
    );
  }

  Future<void> _performMove({
    required String orgId,
    required String orgName,
    required List<String> collectionIds,
    required bool confirmV1Downgrade,
  }) async {
    final session = ref.read(sessionProvider);
    if (!session.isUnlocked || !session.online) return;

    setState(() {
      _isSubmitting = true;
      _error = null;
    });

    try {
      final moved = await ref.read(vaultProvider.notifier).moveItemToOrg(
            id: widget.item.id,
            orgId: orgId,
            collectionIds: collectionIds,
            confirmV1Downgrade: confirmV1Downgrade,
          );
      if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
      Navigator.of(context).pop(moved);
    } on FreshWardenException catch (e) {
      if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
      if (e.code == FreshWardenErrorCode.downgradeConfirmationRequired &&
          !confirmV1Downgrade) {
        setState(() => _isSubmitting = false);
        final confirmed = await showV1DowngradeConfirmDialog(
          context,
          itemName: widget.item.name,
          orgName: orgName,
        );
        if (!confirmed || !mounted) return;
        final postSession = ref.read(sessionProvider);
        if (!postSession.isUnlocked || !postSession.online) return;
        await _performMove(
          orgId: orgId,
          orgName: orgName,
          collectionIds: collectionIds,
          confirmV1Downgrade: true,
        );
        return;
      }
      setState(() {
        _isSubmitting = false;
        _error = e.message;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final online = ref.watch(sessionProvider).online;
    final vault = ref.watch(vaultProvider);
    final scheme = Theme.of(context).colorScheme;

    final orgs = vault.organizations;
    final collections = _selectedOrgId == null
        ? const <CollectionDto>[]
        : vault.collections
            .where((c) => c.organizationId == _selectedOrgId)
            .toList(growable: false);
    final selectedOrg = _selectedOrgId == null
        ? null
        : orgs.where((o) => o.id == _selectedOrgId).firstOrNull;
    final showsDowngradeWarning = selectedOrg != null &&
        widget.item.profile == EncryptionProfile.v2 &&
        selectedOrg.profile == EncryptionProfile.v1;
    final canSubmit = online &&
        widget.item.canEdit &&
        !widget.item.isTrashed &&
        !_isSubmitting &&
        selectedOrg != null &&
        selectedOrg.profile != EncryptionProfile.unknown &&
        _selectedCollectionIds.isNotEmpty;

    return AlertDialog(
      title: Text('Move "${widget.item.name}" to Organization'),
      content: SizedBox(
        width: 440,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (!online)
                Padding(
                  padding: const EdgeInsets.only(bottom: 10),
                  child: Text(
                    'Offline read-only mode: moving items is disabled.',
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: scheme.error,
                        ),
                  ),
                ),
              if (orgs.isEmpty)
                const Text('No organizations are available on this account.')
              else ...[
                InputDecorator(
                  decoration: const InputDecoration(
                    labelText: 'Target Organization',
                    contentPadding:
                        EdgeInsets.symmetric(horizontal: 10, vertical: 2),
                  ),
                  child: DropdownButtonHideUnderline(
                    child: DropdownButton<String>(
                      key: const Key('move_org_dropdown'),
                      isExpanded: true,
                      hint: const Text('Select organization'),
                      value: _selectedOrgId,
                      onChanged: online && !_isSubmitting
                          ? (value) {
                              setState(() {
                                _selectedOrgId = value;
                                _selectedCollectionIds.clear();
                                _error = null;
                              });
                            }
                          : null,
                      items: [
                        for (final org in orgs)
                          DropdownMenuItem<String>(
                            key: Key('move_org_option_${org.id}'),
                            value: org.id,
                            enabled: org.profile != EncryptionProfile.unknown,
                            child: Row(
                              children: [
                                Expanded(
                                  child: Text(
                                    org.profile == EncryptionProfile.unknown
                                        ? '${org.name} (Unsupported profile)'
                                        : org.name,
                                    overflow: TextOverflow.ellipsis,
                                  ),
                                ),
                                const SizedBox(width: 8),
                                EncryptionProfileBadge(profile: org.profile),
                              ],
                            ),
                          ),
                      ],
                    ),
                  ),
                ),
                if (showsDowngradeWarning) ...[
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: scheme.errorContainer,
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(color: scheme.error),
                    ),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Icon(
                          Icons.warning_amber_rounded,
                          size: 18,
                          color: scheme.error,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            'Downgrade warning: this v2 item will be downgraded to v1 when moved to ${selectedOrg.name}. Confirmation will be requested before saving.',
                            style:
                                Theme.of(context).textTheme.bodySmall?.copyWith(
                                      color: scheme.onErrorContainer,
                                    ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
                if (_selectedOrgId != null) ...[
                  const SizedBox(height: 14),
                  Text(
                    'Collections',
                    style: Theme.of(context).textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                  ),
                  const SizedBox(height: 4),
                  if (collections.isEmpty)
                    Text(
                      'No collections in this organization.',
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: scheme.onSurfaceVariant,
                          ),
                    )
                  else
                    for (final col in collections)
                      CheckboxListTile(
                        key: Key('move_collection_${col.id}'),
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        value: _selectedCollectionIds.contains(col.id),
                        onChanged: col.readOnly || !online || _isSubmitting
                            ? null
                            : (checked) {
                                setState(() {
                                  if (checked ?? false) {
                                    _selectedCollectionIds.add(col.id);
                                  } else {
                                    _selectedCollectionIds.remove(col.id);
                                  }
                                });
                              },
                        title: Text(
                          col.readOnly ? '${col.name} (Read-Only)' : col.name,
                        ),
                      ),
                ],
              ],
              if (_error != null) ...[
                const SizedBox(height: 8),
                Text(
                  _error!,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: scheme.error,
                      ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          key: const Key('move_org_cancel_button'),
          onPressed: _isSubmitting ? null : () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('move_org_submit_button'),
          onPressed: canSubmit ? _submit : null,
          child: const Text('Move'),
        ),
      ],
    );
  }
}
