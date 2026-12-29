import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../vault/sidebar_nav.dart';
import 'attachments_section.dart';

/// Displays active safety/offline guard banners at the top of `ItemEditorPane`.
class ItemEditorGuardBanners extends StatelessWidget {
  const ItemEditorGuardBanners({
    super.key,
    required this.safety,
    required this.isOffline,
  });

  final VaultItemSafety safety;
  final bool isOffline;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (safety.isInvalidSig)
          ItemEditorGuardBanner(
            key: const Key('editor_signature_invalid_banner'),
            icon: Icons.gpp_bad_outlined,
            color: scheme.errorContainer,
            borderColor: scheme.error,
            foregroundColor: scheme.onErrorContainer,
            title: l10n.signatureInvalidBannerTitle,
            message: l10n.editorSigInvalidSaveMsg,
          ),
        if (safety.isReadOnly)
          ItemEditorGuardBanner(
            key: const Key('editor_readonly_banner'),
            icon: Icons.lock_outline,
            color: scheme.secondaryContainer,
            borderColor: scheme.outlineVariant,
            foregroundColor: scheme.onSecondaryContainer,
            title: l10n.editorReadOnlyBannerTitle,
            message: l10n.editorReadOnlySaveMsg,
          ),
        if (safety.isTrashed)
          ItemEditorGuardBanner(
            key: const Key('editor_trashed_banner'),
            icon: Icons.delete_outline,
            color: scheme.secondaryContainer,
            borderColor: scheme.outlineVariant,
            foregroundColor: scheme.onSecondaryContainer,
            title: l10n.editorTrashedBannerTitle,
            message: l10n.editorTrashedSaveMsg,
          ),
        if (safety.isPasswordsHidden)
          ItemEditorGuardBanner(
            key: const Key('editor_hide_passwords_banner'),
            icon: Icons.visibility_off_outlined,
            color: scheme.tertiaryContainer,
            borderColor: scheme.outlineVariant,
            foregroundColor: scheme.onTertiaryContainer,
            title: l10n.editorHidePasswordsTitle,
            message: l10n.editorHidePasswordsMsg,
          ),
        if (isOffline)
          ItemEditorGuardBanner(
            key: const Key('editor_offline_banner'),
            icon: Icons.cloud_off_outlined,
            color: scheme.tertiaryContainer,
            borderColor: scheme.outlineVariant,
            foregroundColor: scheme.onTertiaryContainer,
            title: l10n.offlineBannerTitle,
            message: l10n.editorOfflineSaveMsg,
          ),
      ],
    );
  }
}

/// Styled warning/status banner used inside the item editor.
class ItemEditorGuardBanner extends StatelessWidget {
  const ItemEditorGuardBanner({
    super.key,
    required this.icon,
    required this.color,
    required this.borderColor,
    required this.foregroundColor,
    required this.title,
    required this.message,
  });

  final IconData icon;
  final Color color;
  final Color borderColor;
  final Color foregroundColor;
  final String title;
  final String message;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(12),
      margin: const EdgeInsets.only(bottom: 16),
      decoration: BoxDecoration(
        color: color,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: borderColor),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, color: foregroundColor, size: 22),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: Theme.of(context).textTheme.titleSmall?.copyWith(
                        color: foregroundColor,
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 4),
                Text(
                  message,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: foregroundColor,
                      ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// Header row showing item icon, title, encryption profile badge, and optional
/// "Move to Organization" button.
class ItemEditorHeaderRow extends StatelessWidget {
  const ItemEditorHeaderRow({
    super.key,
    required this.cipherType,
    required this.isEditing,
    required this.existing,
    required this.canEdit,
    required this.onMoveToOrg,
  });

  final CipherType cipherType;
  final bool isEditing;
  final VaultItem? existing;
  final bool canEdit;
  final ValueChanged<VaultItem> onMoveToOrg;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final item = existing;

    return Row(
      children: [
        Icon(
          cipherTypeIcon(cipherType),
          size: 24,
          color: scheme.primary,
        ),
        const SizedBox(width: 10),
        Expanded(
          child: Text(
            isEditing ? l10n.editItem : l10n.newItem,
            style: Theme.of(context).textTheme.headlineSmall,
          ),
        ),
        if (item != null) EncryptionProfileBadge(profile: item.profile),
        if (item != null && item.organizationId == null && !item.isTrashed) ...[
          const SizedBox(width: 8),
          OutlinedButton.icon(
            key: const Key('editor_move_to_org_button'),
            onPressed: canEdit ? () => onMoveToOrg(item) : null,
            icon: const Icon(Icons.drive_file_move_outlined, size: 16),
            label: Text(l10n.moveToOrg),
          ),
        ],
      ],
    );
  }
}

/// Metadata card containing item type selector, name input, folder selector,
/// and favorite toggle.
class ItemEditorMetadataCard extends StatelessWidget {
  const ItemEditorMetadataCard({
    super.key,
    required this.cipherType,
    required this.isEditing,
    required this.canEdit,
    required this.nameController,
    required this.folders,
    required this.validFolderId,
    required this.favorite,
    required this.onCipherTypeChanged,
    required this.onFolderChanged,
    required this.onFavoriteChanged,
  });

  final CipherType cipherType;
  final bool isEditing;
  final bool canEdit;
  final TextEditingController nameController;
  final List<FolderDto> folders;
  final String? validFolderId;
  final bool favorite;
  final ValueChanged<CipherType> onCipherTypeChanged;
  final ValueChanged<String?> onFolderChanged;
  final ValueChanged<bool> onFavoriteChanged;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);

    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  flex: 2,
                  child: InputDecorator(
                    decoration: InputDecoration(
                      labelText: l10n.itemType,
                      contentPadding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 2,
                      ),
                    ),
                    child: DropdownButtonHideUnderline(
                      child: DropdownButton<CipherType>(
                        key: const Key('editor_type_dropdown'),
                        isExpanded: true,
                        isDense: true,
                        value: cipherType,
                        onChanged: !isEditing && canEdit
                            ? (value) {
                                if (value != null) {
                                  onCipherTypeChanged(value);
                                }
                              }
                            : null,
                        items: [
                          for (final type in CipherType.values)
                            DropdownMenuItem<CipherType>(
                              key: Key('editor_type_option_${type.name}'),
                              value: type,
                              child: Text(l10n.cipherTypeName(type.name)),
                            ),
                        ],
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  flex: 3,
                  child: TextField(
                    key: const Key('editor_name_field'),
                    controller: nameController,
                    enabled: canEdit,
                    decoration: InputDecoration(
                      labelText: l10n.nameRequired,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: InputDecorator(
                    decoration: InputDecoration(
                      labelText: l10n.folder,
                      contentPadding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 2,
                      ),
                    ),
                    child: DropdownButtonHideUnderline(
                      child: DropdownButton<String?>(
                        key: const Key('editor_folder_dropdown'),
                        isExpanded: true,
                        isDense: true,
                        value: validFolderId,
                        onChanged: canEdit ? onFolderChanged : null,
                        items: [
                          DropdownMenuItem<String?>(
                            key: const Key('editor_folder_option_none'),
                            value: null,
                            child: Text(l10n.noFolder),
                          ),
                          for (final folder in folders)
                            DropdownMenuItem<String?>(
                              key: Key('editor_folder_option_${folder.id}'),
                              value: folder.id,
                              child: Text(folder.name),
                            ),
                        ],
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 12),
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(l10n.favorite),
                    Switch(
                      key: const Key('editor_favorite_switch'),
                      value: favorite,
                      onChanged: canEdit ? onFavoriteChanged : null,
                    ),
                  ],
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

/// Renders [AttachmentsSection] for saved items, or a placeholder card prompting
/// the user to save first when creating a new item.
class ItemEditorAttachmentsOrPlaceholder extends StatelessWidget {
  const ItemEditorAttachmentsOrPlaceholder({
    super.key,
    required this.existing,
    required this.canUpload,
    this.pickAttachmentFile,
    this.saveAttachmentFile,
  });

  final VaultItem? existing;
  final bool canUpload;
  final PickAttachmentFile? pickAttachmentFile;
  final SaveAttachmentFile? saveAttachmentFile;

  @override
  Widget build(BuildContext context) {
    final item = existing;
    if (item != null) {
      return AttachmentsSection(
        item: item,
        canUpload: canUpload,
        pickAttachmentFile: pickAttachmentFile,
        saveAttachmentFile: saveAttachmentFile,
      );
    }
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Text(
          l10n.saveItemFirstForAttachments,
          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                color: scheme.onSurfaceVariant,
              ),
        ),
      ),
    );
  }
}

/// Displays the optional validation/save error and the Cancel/Save action row.
class ItemEditorActionBar extends StatelessWidget {
  const ItemEditorActionBar({
    super.key,
    required this.error,
    required this.isSaving,
    required this.canEdit,
    required this.isEditing,
    required this.onCancel,
    required this.onSave,
  });

  final String? error;
  final bool isSaving;
  final bool canEdit;
  final bool isEditing;
  final VoidCallback onCancel;
  final VoidCallback onSave;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (error != null) ...[
          const SizedBox(height: 12),
          Text(
            error!,
            key: const Key('editor_error_text'),
            style: Theme.of(context).textTheme.bodySmall?.copyWith(
                  color: scheme.error,
                  fontWeight: FontWeight.w600,
                ),
          ),
        ],
        const SizedBox(height: 20),
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: [
            TextButton(
              key: const Key('editor_cancel_button'),
              onPressed: isSaving ? null : onCancel,
              child: Text(l10n.cancel),
            ),
            const SizedBox(width: 8),
            FilledButton.icon(
              key: const Key('editor_save_button'),
              onPressed: canEdit ? onSave : null,
              icon: const Icon(Icons.save_outlined, size: 16),
              label: Text(isEditing ? l10n.saveChanges : l10n.createItem),
            ),
          ],
        ),
      ],
    );
  }
}
