import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../desktop/settings_screen.dart';
import '../editor/folder_dialog.dart';
import 'generator_dialog.dart';

/// Shared cipher type icon helper across vault panes.
IconData cipherTypeIcon(CipherType type) => switch (type) {
      CipherType.login => Icons.key_outlined,
      CipherType.card => Icons.credit_card_outlined,
      CipherType.identity => Icons.person_outline,
      CipherType.secureNote => Icons.note_outlined,
      CipherType.sshKey => Icons.terminal_outlined,
      CipherType.bankAccount => Icons.account_balance_outlined,
      CipherType.driversLicense => Icons.badge_outlined,
      CipherType.passport => Icons.menu_book_outlined,
    };

/// Human-readable label for each [CipherType].
String cipherTypeLabel(CipherType type) => switch (type) {
      CipherType.login => 'Login',
      CipherType.card => 'Card',
      CipherType.identity => 'Identity',
      CipherType.secureNote => 'Secure Note',
      CipherType.sshKey => 'SSH Key',
      CipherType.bankAccount => 'Bank Account',
      CipherType.driversLicense => "Driver's License",
      CipherType.passport => 'Passport',
    };

/// Compact badge indicating `v1` or `v2` encryption profile.
class EncryptionProfileBadge extends StatelessWidget {
  const EncryptionProfileBadge({
    super.key,
    required this.profile,
  });

  final EncryptionProfile profile;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final isV2 = profile == EncryptionProfile.v2;
    final bgColor = isV2
        ? scheme.primaryContainer
        : scheme.surfaceContainerHighest;
    final fgColor = isV2
        ? scheme.onPrimaryContainer
        : scheme.onSurfaceVariant;

    final l10n = AppLocalizations.of(context);
    final tooltipMessage = switch (profile) {
      EncryptionProfile.v2 => l10n.profileV2Tooltip,
      EncryptionProfile.v1 => l10n.profileV1Tooltip,
      EncryptionProfile.unknown => l10n.profileUnknownTooltip,
    };

    return Tooltip(
      message: tooltipMessage,
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
        decoration: BoxDecoration(
          color: bgColor,
          borderRadius: BorderRadius.circular(4),
          border: Border.all(
            color: scheme.outlineVariant.withValues(alpha: 0.5),
          ),
        ),
        child: Text(
          profile.displayLabel,
          style: Theme.of(context).textTheme.labelSmall?.copyWith(
                color: fgColor,
                fontWeight: FontWeight.w600,
              ),
        ),
      ),
    );
  }
}

/// Left-hand navigation pane filtering by All Items, Favorites, Types,
/// Folders, Organizations/Collections, and Trash, with Generator & Lock actions.
class SidebarNav extends ConsumerWidget {
  const SidebarNav({
    super.key,
    this.onOpenSettings,
  });

  final VoidCallback? onOpenSettings;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final session = ref.watch(sessionProvider);
    final vault = ref.watch(vaultProvider);
    final notifier = ref.read(vaultProvider.notifier);
    final filter = vault.filter;
    final scheme = Theme.of(context).colorScheme;
    final online = session.online;

    final activeItems =
        vault.items.where((item) => !item.isTrashed).toList(growable: false);
    final trashedCount = vault.items.where((item) => item.isTrashed).length;
    final favoriteCount = activeItems.where((item) => item.favorite).length;

    final isAllSelected = !filter.inTrash &&
        !filter.favoritesOnly &&
        filter.cipherType == null &&
        filter.folderId == null &&
        filter.organizationId == null &&
        filter.collectionId == null;

    return Material(
      color: scheme.surfaceContainerLow,
      child: Column(
        children: [
          Expanded(
            child: SingleChildScrollView(
              padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 8),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                _NavTile(
                  key: const Key('nav_all_items'),
                  icon: Icons.all_inbox_outlined,
                  label: l10n.allItems,
                  count: activeItems.length,
                  selected: isAllSelected,
                  onTap: notifier.clearFilters,
                ),
                _NavTile(
                  key: const Key('nav_favorites'),
                  icon: Icons.star_outline,
                  label: l10n.filterFavorites,
                  count: favoriteCount,
                  selected: filter.favoritesOnly && !filter.inTrash,
                  onTap: () => notifier.setFavoritesOnly(true),
                ),
                _SectionHeader(l10n.sectionTypes),
                for (final type in CipherType.values)
                  _NavTile(
                    key: Key('nav_type_${type.name}'),
                    icon: cipherTypeIcon(type),
                    label: l10n.cipherTypeName(type.name),
                    count: activeItems
                        .where((item) => item.cipherType == type)
                        .length,
                    selected: filter.cipherType == type && !filter.inTrash,
                    onTap: () => notifier.setCipherTypeFilter(type),
                  ),
                Row(
                  children: [
                    Expanded(child: _SectionHeader(l10n.sectionFolders)),
                    Padding(
                      padding: const EdgeInsets.only(top: 10, right: 4),
                      child: IconButton(
                        key: const Key('sidebar_add_folder_button'),
                        tooltip: online
                            ? l10n.createFolder
                            : l10n.offlineWritesDisabled,
                        constraints: const BoxConstraints(
                          minWidth: 26,
                          minHeight: 26,
                        ),
                        padding: EdgeInsets.zero,
                        onPressed: online
                            ? () {
                                showDialog<FolderDto>(
                                  context: context,
                                  builder: (_) => const FolderDialog(),
                                );
                              }
                            : null,
                        icon: const Icon(Icons.create_new_folder_outlined,
                            size: 16),
                      ),
                    ),
                  ],
                ),
                if (vault.folders.isEmpty)
                  Padding(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
                    child: Text(
                      l10n.noFolders,
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: scheme.onSurfaceVariant,
                          ),
                    ),
                  )
                else
                  for (final folder in vault.folders)
                    _NavTile(
                      key: Key('nav_folder_${folder.id}'),
                      icon: Icons.folder_outlined,
                      label: folder.name,
                      selected: filter.folderId == folder.id && !filter.inTrash,
                      onTap: () => notifier.setFolderFilter(folder.id),
                      trailing: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Text(
                            '${activeItems.where((item) => item.folderId == folder.id).length}',
                            style: Theme.of(context)
                                .textTheme
                                .labelSmall
                                ?.copyWith(
                                  color: scheme.onSurfaceVariant,
                                ),
                          ),
                          PopupMenuButton<String>(
                            key: Key('folder_menu_${folder.id}'),
                            tooltip: l10n.manageFolder(folder.name),
                            enabled: online,
                            padding: EdgeInsets.zero,
                            iconSize: 16,
                            icon: const Icon(Icons.more_vert, size: 16),
                            onSelected: (action) async {
                              if (action == 'rename') {
                                await showDialog<FolderDto>(
                                  context: context,
                                  builder: (_) => FolderDialog(folder: folder),
                                );
                              } else if (action == 'delete') {
                                final confirmed =
                                    await confirmDeleteFolderDialog(
                                  context,
                                  folder,
                                );
                                if (!confirmed) return;
                                try {
                                  await notifier.deleteFolder(folder.id);
                                } on FreshWardenException catch (e) {
                                  if (!context.mounted) return;
                                  ScaffoldMessenger.maybeOf(context)
                                      ?.showSnackBar(
                                    SnackBar(content: Text(e.message)),
                                  );
                                }
                              }
                            },
                            itemBuilder: (_) => [
                              PopupMenuItem<String>(
                                key: Key('folder_rename_${folder.id}'),
                                value: 'rename',
                                child: Text(l10n.rename),
                              ),
                              PopupMenuItem<String>(
                                key: Key('folder_delete_${folder.id}'),
                                value: 'delete',
                                child: Text(l10n.delete),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                _SectionHeader(l10n.sectionOrganizations),
                if (vault.organizations.isEmpty)
                  Padding(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
                    child: Text(
                      l10n.noOrganizations,
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: scheme.onSurfaceVariant,
                          ),
                    ),
                  )
                else
                  for (final org in vault.organizations) ...[
                    _NavTile(
                      key: Key('nav_org_${org.id}'),
                      icon: Icons.business_outlined,
                      label: org.name,
                      trailing: EncryptionProfileBadge(profile: org.profile),
                      selected: filter.organizationId == org.id &&
                          filter.collectionId == null &&
                          !filter.inTrash,
                      onTap: () => notifier.setOrganizationFilter(org.id),
                    ),
                    for (final col in vault.collections
                        .where((c) => c.organizationId == org.id))
                      Padding(
                        padding: const EdgeInsets.only(left: 20),
                        child: _NavTile(
                          key: Key('nav_collection_${col.id}'),
                          icon: col.readOnly
                              ? Icons.lock_outline
                              : Icons.collections_bookmark_outlined,
                          label: col.name,
                          selected: filter.collectionId == col.id &&
                              !filter.inTrash,
                          onTap: () =>
                              notifier.setCollectionFilter(org.id, col.id),
                        ),
                      ),
                  ],
                ],
              ),
            ),
          ),
          const Divider(height: 1),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
            child: _NavTile(
              key: const Key('nav_trash'),
              icon: Icons.delete_outline,
              label: l10n.filterTrash,
              count: trashedCount,
              selected: filter.inTrash,
              onTap: () => notifier.setInTrash(true),
            ),
          ),
          const Divider(height: 1),
          Padding(
            padding: const EdgeInsets.all(8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                OutlinedButton.icon(
                  key: const Key('sidebar_generator_button'),
                  onPressed: () {
                    showDialog<void>(
                      context: context,
                      builder: (_) => const GeneratorDialog(),
                    );
                  },
                  icon: const Icon(Icons.auto_fix_high_outlined, size: 16),
                  label: Text(l10n.generatorTitle),
                ),
                const SizedBox(height: 6),
                OutlinedButton.icon(
                  key: const Key('sidebar_settings_button'),
                  onPressed: onOpenSettings ??
                      () {
                        Navigator.of(context).push(
                          MaterialPageRoute<void>(
                            builder: (_) => const SettingsScreen(),
                          ),
                        );
                      },
                  icon: const Icon(Icons.settings_outlined, size: 16),
                  label: Text(l10n.settingsTitle),
                ),
                const SizedBox(height: 6),
                OutlinedButton.icon(
                  key: const Key('sidebar_lock_button'),
                  onPressed: () =>
                      ref.read(sessionProvider.notifier).lock(manual: true),
                  icon: const Icon(Icons.lock_outline, size: 16),
                  label: Text(l10n.lockVault),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _SectionHeader extends StatelessWidget {
  const _SectionHeader(this.title);

  final String title;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 14, 12, 4),
      child: Text(
        title,
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
              color: Theme.of(context).colorScheme.onSurfaceVariant,
              fontWeight: FontWeight.w700,
              letterSpacing: 0.7,
            ),
      ),
    );
  }
}

class _NavTile extends StatelessWidget {
  const _NavTile({
    super.key,
    required this.icon,
    required this.label,
    required this.selected,
    required this.onTap,
    this.count,
    this.trailing,
  });

  final IconData icon;
  final String label;
  final bool selected;
  final VoidCallback onTap;
  final int? count;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return ListTile(
      dense: true,
      visualDensity: VisualDensity.compact,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6)),
      selected: selected,
      selectedTileColor: scheme.primaryContainer.withValues(alpha: 0.5),
      leading: Icon(icon, size: 18),
      title: Text(
        label,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
      trailing: trailing ??
          (count != null
              ? Text(
                  '$count',
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                )
              : null),
      onTap: onTap,
    );
  }
}
