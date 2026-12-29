import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../l10n/platform_copy.dart';
import '../../state/providers.dart';
import '../../state/settings_notifier.dart';
import 'sidebar_nav.dart';

export '../../state/vault_filtering.dart'
    show filterAndRankItems, filterAndRankVaultItems;

/// Shared vault item list tile used by both desktop [ItemListPane] and mobile `MobileShell`.
class VaultItemListTile extends StatelessWidget {
  const VaultItemListTile({
    super.key,
    required this.item,
    required this.onTap,
    this.selected = false,
    this.dense = true,
    this.leadingIconSize,
    this.showTooltips = false,
    this.signatureInvalidKey,
    this.profileBadgeKey,
  });

  final VaultItemSummary item;
  final VoidCallback onTap;
  final bool selected;
  final bool dense;
  final double? leadingIconSize;
  final bool showTooltips;
  final Key? signatureInvalidKey;
  final Key? profileBadgeKey;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;

    Widget sigIcon = Icon(
      Icons.gpp_bad_outlined,
      key: signatureInvalidKey,
      color: scheme.error,
      size: 16,
    );
    if (showTooltips) {
      sigIcon = Tooltip(message: l10n.invalidSignature, child: sigIcon);
    }

    Widget readOnlyIcon = Icon(
      Icons.lock_outline,
      color: scheme.onSurfaceVariant,
      size: 14,
    );
    if (showTooltips) {
      readOnlyIcon = Tooltip(
        message: l10n.readOnlyCollectionTooltip,
        child: readOnlyIcon,
      );
    }

    return ListTile(
      dense: dense,
      selected: selected,
      selectedTileColor: selected
          ? scheme.primaryContainer.withValues(alpha: 0.45)
          : null,
      leading: Icon(cipherTypeIcon(item.cipherType), size: leadingIconSize),
      title: Text(
        item.name,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
      subtitle: item.subtitle != null
          ? Text(
              item.subtitle!,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            )
          : null,
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (item.signature == SignatureStatus.invalid)
            Padding(
              padding: const EdgeInsets.only(right: 4),
              child: sigIcon,
            ),
          if (item.readOnly)
            Padding(
              padding: const EdgeInsets.only(right: 4),
              child: readOnlyIcon,
            ),
          if (item.favorite)
            Padding(
              padding: const EdgeInsets.only(right: 4),
              child: Icon(
                Icons.star,
                size: 14,
                color: scheme.tertiary,
              ),
            ),
          EncryptionProfileBadge(
            key: profileBadgeKey,
            profile: item.profile,
          ),
        ],
      ),
      onTap: onTap,
    );
  }
}

/// Compact sort-order menu button shared by desktop and mobile vault lists.
class VaultSortMenuButton extends ConsumerWidget {
  const VaultSortMenuButton({
    super.key,
    required this.sortOrder,
  });

  final VaultSortOrder sortOrder;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;

    PopupMenuItem<VaultSortOrder> buildItem(
      VaultSortOrder order,
      String label,
      Key itemKey,
    ) {
      final active = order == sortOrder;
      return PopupMenuItem<VaultSortOrder>(
        key: itemKey,
        value: order,
        child: Row(
          children: [
            SizedBox(
              width: 20,
              child: active
                  ? Icon(Icons.check, size: 16, color: scheme.primary)
                  : null,
            ),
            const SizedBox(width: 8),
            Flexible(
              child: Text(
                label,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
      );
    }

    return PopupMenuButton<VaultSortOrder>(
      tooltip: l10n.sortItemsTooltip,
      initialValue: sortOrder,
      onSelected: (next) =>
          ref.read(settingsProvider.notifier).setVaultSortOrder(next),
      icon: const Icon(Icons.sort, size: 18),
      itemBuilder: (_) => [
        buildItem(
          VaultSortOrder.nameAsc,
          l10n.sortByName,
          const Key('vault_sort_option_name'),
        ),
        buildItem(
          VaultSortOrder.recentlyUsed,
          l10n.sortByRecentlyUsed,
          const Key('vault_sort_option_recent'),
        ),
        buildItem(
          VaultSortOrder.recentlyModified,
          l10n.sortByRecentlyModified,
          const Key('vault_sort_option_modified'),
        ),
      ],
    );
  }
}

/// Middle pane featuring fuzzy search, `+ New` action, and virtualized item list.
class ItemListPane extends ConsumerWidget {
  const ItemListPane({
    super.key,
    required this.searchController,
    required this.searchFocusNode,
    required this.scrollController,
    this.onNewItem,
  });

  final TextEditingController searchController;
  final FocusNode searchFocusNode;
  final ScrollController scrollController;
  final VoidCallback? onNewItem;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final platform = Theme.of(context).platform;
    final online = ref.watch(sessionProvider.select((s) => s.online));
    final searchQuery =
        ref.watch(vaultProvider.select((v) => v.filter.searchQuery));
    final selectedItemId =
        ref.watch(vaultProvider.select((v) => v.selectedItemId));
    final sortOrder =
        ref.watch(settingsProvider.select((s) => s.vaultSortOrder));
    final items = ref.watch(filteredVaultItemsProvider);
    final scheme = Theme.of(context).colorScheme;

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.all(8),
          child: Row(
            children: [
              Expanded(
                child: TextField(
                  key: const Key('vault_search_field'),
                  controller: searchController,
                  focusNode: searchFocusNode,
                  decoration: InputDecoration(
                    hintText: l10n.searchWithShortcut(
                      PlatformCopy.shortcutLabel(platform, 'K'),
                    ),
                    prefixIcon: const Icon(Icons.search, size: 18),
                    suffixIcon: searchQuery.isNotEmpty
                        ? IconButton(
                            tooltip: l10n.clearSearch,
                            onPressed: () {
                              searchController.clear();
                              ref
                                  .read(vaultProvider.notifier)
                                  .setSearchQuery('');
                            },
                            icon: const Icon(Icons.clear, size: 16),
                          )
                        : null,
                  ),
                  onChanged: (value) =>
                      ref.read(vaultProvider.notifier).setSearchQuery(value),
                ),
              ),
              const SizedBox(width: 4),
              VaultSortMenuButton(
                key: const Key('vault_sort_button'),
                sortOrder: sortOrder,
              ),
              const SizedBox(width: 4),
              Tooltip(
                message: online
                    ? l10n.createNewItemWithShortcut(
                        PlatformCopy.shortcutLabel(platform, 'N'),
                      )
                    : l10n.offlineWritesDisabled,
                child: FilledButton.icon(
                  key: const Key('new_item_button'),
                  onPressed: online ? onNewItem : null,
                  style: FilledButton.styleFrom(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 10,
                    ),
                  ),
                  icon: const Icon(Icons.add, size: 16),
                  label: Text(l10n.newShort),
                ),
              ),
            ],
          ),
        ),
        const Divider(height: 1),
        Expanded(
          child: items.isEmpty
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Text(
                      l10n.noItemsMatchFilter,
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                            color: scheme.onSurfaceVariant,
                          ),
                    ),
                  ),
                )
              : ListView.builder(
                  key: const Key('vault_item_list'),
                  controller: scrollController,
                  prototypeItem: const ListTile(
                    dense: true,
                    title: Text(''),
                    subtitle: Text(''),
                  ),
                  itemCount: items.length,
                  itemBuilder: (context, index) {
                    final item = items[index];
                    return VaultItemListTile(
                      key: Key('vault_list_item_${item.id}'),
                      item: item,
                      dense: true,
                      selected: item.id == selectedItemId,
                      leadingIconSize: 20,
                      showTooltips: true,
                      signatureInvalidKey: Key('item_sig_invalid_${item.id}'),
                      profileBadgeKey: Key('item_profile_badge_${item.id}'),
                      onTap: () =>
                          ref.read(vaultProvider.notifier).selectItem(item.id),
                    );
                  },
                ),
        ),
      ],
    );
  }
}
