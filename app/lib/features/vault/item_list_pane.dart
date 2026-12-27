import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../l10n/platform_copy.dart';
import '../../state/providers.dart';
import '../../state/settings_notifier.dart';
import '../../state/vault_notifier.dart';
import 'sidebar_nav.dart';

int _compareVaultItemsBySortOrder(
  VaultItemSummary a,
  VaultItemSummary b,
  VaultSortOrder sortOrder,
) {
  int compareNameAndId() {
    final byLower = a.name.toLowerCase().compareTo(b.name.toLowerCase());
    if (byLower != 0) return byLower;
    final byName = a.name.compareTo(b.name);
    return byName != 0 ? byName : a.id.compareTo(b.id);
  }

  switch (sortOrder) {
    case VaultSortOrder.nameAsc:
      return compareNameAndId();
    case VaultSortOrder.recentlyUsed:
      final aUsed = a.lastUsedUtc;
      final bUsed = b.lastUsedUtc;
      if (aUsed != null && bUsed != null) {
        final byUsed = bUsed.compareTo(aUsed);
        if (byUsed != 0) return byUsed;
      } else if (aUsed != null) {
        return -1;
      } else if (bUsed != null) {
        return 1;
      }
      return compareNameAndId();
    case VaultSortOrder.recentlyModified:
      final aRev = a.revisionDate;
      final bRev = b.revisionDate;
      final aDt = aRev != null ? DateTime.tryParse(aRev)?.toUtc() : null;
      final bDt = bRev != null ? DateTime.tryParse(bRev)?.toUtc() : null;
      if (aDt != null && bDt != null) {
        final byDt = bDt.compareTo(aDt);
        if (byDt != 0) return byDt;
      } else if (aDt != null) {
        return -1;
      } else if (bDt != null) {
        return 1;
      } else if (aRev != null && bRev != null) {
        final byStr = bRev.compareTo(aRev);
        if (byStr != 0) return byStr;
      } else if (aRev != null) {
        return -1;
      } else if (bRev != null) {
        return 1;
      }
      return compareNameAndId();
  }
}

/// Computes the filtered, sorted, and fuzzy-ranked list of [VaultItemSummary] entries
/// for the active [VaultState].
List<VaultItemSummary> filterAndRankVaultItems(
  VaultState vault, {
  VaultSortOrder sortOrder = VaultSortOrder.nameAsc,
}) {
  final filter = vault.filter;
  final query = filter.searchQuery.trim().toLowerCase();

  final baseFiltered = vault.items.where((item) {
    if (filter.inTrash) {
      if (!item.isTrashed) return false;
    } else {
      if (item.isTrashed) return false;
    }
    if (filter.favoritesOnly && !item.favorite) return false;
    if (filter.cipherType != null && item.cipherType != filter.cipherType) {
      return false;
    }
    if (filter.folderId != null && item.folderId != filter.folderId) {
      return false;
    }
    if (filter.organizationId != null &&
        item.organizationId != filter.organizationId) {
      return false;
    }
    if (filter.collectionId != null &&
        !item.collectionIds.contains(filter.collectionId)) {
      return false;
    }
    return true;
  }).toList();

  if (query.isEmpty) {
    baseFiltered.sort((a, b) => _compareVaultItemsBySortOrder(a, b, sortOrder));
    return baseFiltered;
  }

  final scored = <({VaultItemSummary item, int score})>[];
  for (var i = 0; i < baseFiltered.length; i++) {
    final item = baseFiltered[i];
    final score = _scoreItem(item, query);
    if (score >= 0) {
      scored.add((item: item, score: score));
    }
  }

  scored.sort((a, b) {
    final byScore = b.score.compareTo(a.score);
    return byScore != 0
        ? byScore
        : _compareVaultItemsBySortOrder(a.item, b.item, sortOrder);
  });

  return scored.map((entry) => entry.item).toList(growable: false);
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

int _scoreItem(VaultItemSummary item, String query) {
  final nameScore = _fuzzyScore(item.name.toLowerCase(), query, weight: 3);
  final subtitleScore = item.subtitle != null
      ? _fuzzyScore(item.subtitle!.toLowerCase(), query, weight: 2)
      : -1;
  var uriScore = -1;
  for (final uri in item.uris) {
    final s = _fuzzyScore(uri.toLowerCase(), query, weight: 1);
    if (s > uriScore) uriScore = s;
  }
  final best = [nameScore, subtitleScore, uriScore].reduce((a, b) => a > b ? a : b);
  return best;
}

int _fuzzyScore(String candidate, String query, {required int weight}) {
  if (candidate.isEmpty) return -1;
  if (candidate.startsWith(query)) {
    return 1000 * weight;
  }
  final substringIdx = candidate.indexOf(query);
  if (substringIdx >= 0) {
    return (500 - substringIdx.clamp(0, 200)) * weight;
  }

  var qIdx = 0;
  var score = 0;
  var consecutive = 0;
  for (var cIdx = 0; cIdx < candidate.length && qIdx < query.length; cIdx++) {
    if (candidate.codeUnitAt(cIdx) == query.codeUnitAt(qIdx)) {
      consecutive++;
      score += 10 + consecutive * 5;
      qIdx++;
    } else {
      consecutive = 0;
    }
  }
  if (qIdx != query.length) {
    return -1;
  }
  return score * weight;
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
    final session = ref.watch(sessionProvider);
    final vault = ref.watch(vaultProvider);
    final sortOrder = ref.watch(settingsProvider.select((s) => s.vaultSortOrder));
    final items = filterAndRankVaultItems(vault, sortOrder: sortOrder);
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
                    suffixIcon: vault.filter.searchQuery.isNotEmpty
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
                message: session.online
                    ? l10n.createNewItemWithShortcut(
                        PlatformCopy.shortcutLabel(platform, 'N'),
                      )
                    : l10n.offlineWritesDisabled,
                child: FilledButton.icon(
                  key: const Key('new_item_button'),
                  onPressed: session.online ? onNewItem : null,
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
                  itemCount: items.length,
                  itemBuilder: (context, index) {
                    final item = items[index];
                    final selected = item.id == vault.selectedItemId;
                    return ListTile(
                      key: Key('vault_list_item_${item.id}'),
                      dense: true,
                      selected: selected,
                      selectedTileColor:
                          scheme.primaryContainer.withValues(alpha: 0.45),
                      leading: Icon(cipherTypeIcon(item.cipherType), size: 20),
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
                              child: Tooltip(
                                message: 'SignatureInvalid',
                                child: Icon(
                                  Icons.gpp_bad_outlined,
                                  key: Key('item_sig_invalid_${item.id}'),
                                  color: scheme.error,
                                  size: 16,
                                ),
                              ),
                            ),
                          if (item.readOnly)
                            Padding(
                              padding: const EdgeInsets.only(right: 4),
                              child: Tooltip(
                                message: l10n.readOnlyCollectionTooltip,
                                child: Icon(
                                  Icons.lock_outline,
                                  color: scheme.onSurfaceVariant,
                                  size: 14,
                                ),
                              ),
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
                            key: Key('item_profile_badge_${item.id}'),
                            profile: item.profile,
                          ),
                        ],
                      ),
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
