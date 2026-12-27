import 'package:flutter/foundation.dart';

import '../bridge/models.dart';
import 'settings_notifier.dart';
import 'vault_notifier.dart';

/// Single-pass sidebar item counts computed solely from `vault.items`.
@immutable
class VaultSidebarCounts {
  const VaultSidebarCounts({
    required this.activeTotal,
    required this.favorites,
    required this.trashed,
    required this.byType,
    required this.byFolder,
  });

  final int activeTotal;
  final int favorites;
  final int trashed;
  final Map<CipherType, int> byType;
  final Map<String, int> byFolder;

  int countForType(CipherType type) => byType[type] ?? 0;

  int countForFolder(String folderId) => byFolder[folderId] ?? 0;

  /// Computes all sidebar counts in a single pass over [items].
  factory VaultSidebarCounts.fromItems(List<VaultItemSummary> items) {
    var activeTotal = 0;
    var favorites = 0;
    var trashed = 0;
    final byType = <CipherType, int>{};
    final byFolder = <String, int>{};

    for (final item in items) {
      if (item.isTrashed) {
        trashed++;
        continue;
      }
      activeTotal++;
      if (item.favorite) {
        favorites++;
      }
      byType[item.cipherType] = (byType[item.cipherType] ?? 0) + 1;
      final folderId = item.folderId;
      if (folderId != null) {
        byFolder[folderId] = (byFolder[folderId] ?? 0) + 1;
      }
    }

    return VaultSidebarCounts(
      activeTotal: activeTotal,
      favorites: favorites,
      trashed: trashed,
      byType: Map.unmodifiable(byType),
      byFolder: Map.unmodifiable(byFolder),
    );
  }
}

int _compareVaultItemsBySortOrder(
  VaultItemSummary a,
  VaultItemSummary b,
  VaultSortOrder sortOrder,
  Map<String, DateTime?>? parsedRevisionDates,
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
      final aDt = parsedRevisionDates != null
          ? parsedRevisionDates[a.id]
          : (aRev != null ? DateTime.tryParse(aRev)?.toUtc() : null);
      final bDt = parsedRevisionDates != null
          ? parsedRevisionDates[b.id]
          : (bRev != null ? DateTime.tryParse(bRev)?.toUtc() : null);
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

/// Computes the filtered, sorted, and fuzzy-ranked list of [VaultItemSummary]
/// entries with pre-parsed `revisionDate` timestamps for `recentlyModified`.
List<VaultItemSummary> filterAndRankItems({
  required List<VaultItemSummary> items,
  required VaultFilter filter,
  VaultSortOrder sortOrder = VaultSortOrder.nameAsc,
}) {
  final query = filter.searchQuery.trim().toLowerCase();

  final baseFiltered = items.where((item) {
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

  Map<String, DateTime?>? parsedRevisionDates;
  if (sortOrder == VaultSortOrder.recentlyModified && baseFiltered.length > 1) {
    parsedRevisionDates = <String, DateTime?>{
      for (final item in baseFiltered)
        item.id: item.revisionDate != null
            ? DateTime.tryParse(item.revisionDate!)?.toUtc()
            : null,
    };
  }

  if (query.isEmpty) {
    baseFiltered.sort(
      (a, b) =>
          _compareVaultItemsBySortOrder(a, b, sortOrder, parsedRevisionDates),
    );
    return List.unmodifiable(baseFiltered);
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
        : _compareVaultItemsBySortOrder(
            a.item,
            b.item,
            sortOrder,
            parsedRevisionDates,
          );
  });

  return scored.map((entry) => entry.item).toList(growable: false);
}

/// Computes the filtered, sorted, and fuzzy-ranked list of [VaultItemSummary] entries
/// for the active [VaultState].
List<VaultItemSummary> filterAndRankVaultItems(
  VaultState vault, {
  VaultSortOrder sortOrder = VaultSortOrder.nameAsc,
}) =>
    filterAndRankItems(
      items: vault.items,
      filter: vault.filter,
      sortOrder: sortOrder,
    );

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
  final best =
      [nameScore, subtitleScore, uriScore].reduce((a, b) => a > b ? a : b);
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
