import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../bridge/bridge.dart';
import '../bridge/models.dart';
import 'providers.dart';

@immutable
class VaultFilter {
  const VaultFilter({
    this.searchQuery = '',
    this.cipherType,
    this.folderId,
    this.organizationId,
    this.collectionId,
    this.favoritesOnly = false,
    this.inTrash = false,
  });

  final String searchQuery;
  final CipherType? cipherType;
  final String? folderId;
  final String? organizationId;
  final String? collectionId;
  final bool favoritesOnly;
  final bool inTrash;

  /// True when no category, folder, organization, collection, favorite, or trash
  /// filter is active (ignoring search query).
  bool get isAll =>
      !inTrash &&
      !favoritesOnly &&
      cipherType == null &&
      folderId == null &&
      organizationId == null &&
      collectionId == null;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is VaultFilter &&
          searchQuery == other.searchQuery &&
          cipherType == other.cipherType &&
          folderId == other.folderId &&
          organizationId == other.organizationId &&
          collectionId == other.collectionId &&
          favoritesOnly == other.favoritesOnly &&
          inTrash == other.inTrash;

  @override
  int get hashCode => Object.hash(
        searchQuery,
        cipherType,
        folderId,
        organizationId,
        collectionId,
        favoritesOnly,
        inTrash,
      );

  VaultFilter copyWith({
    String? searchQuery,
    CipherType? cipherType,
    bool clearCipherType = false,
    String? folderId,
    bool clearFolderId = false,
    String? organizationId,
    bool clearOrganizationId = false,
    String? collectionId,
    bool clearCollectionId = false,
    bool? favoritesOnly,
    bool? inTrash,
  }) {
    return VaultFilter(
      searchQuery: searchQuery ?? this.searchQuery,
      cipherType: clearCipherType ? null : (cipherType ?? this.cipherType),
      folderId: clearFolderId ? null : (folderId ?? this.folderId),
      organizationId:
          clearOrganizationId ? null : (organizationId ?? this.organizationId),
      collectionId:
          clearCollectionId ? null : (collectionId ?? this.collectionId),
      favoritesOnly: favoritesOnly ?? this.favoritesOnly,
      inTrash: inTrash ?? this.inTrash,
    );
  }
}

@immutable
class VaultState {
  const VaultState({
    this.items = const [],
    this.selectedItemId,
    this.selectedItem,
    this.folders = const [],
    this.collections = const [],
    this.organizations = const [],
    this.filter = const VaultFilter(),
    this.isLoading = false,
    this.error,
  });

  final List<VaultItemSummary> items;
  final String? selectedItemId;
  final VaultItem? selectedItem;
  final List<FolderDto> folders;
  final List<CollectionDto> collections;
  final List<OrganizationDto> organizations;
  final VaultFilter filter;
  final bool isLoading;
  final String? error;

  VaultState copyWith({
    List<VaultItemSummary>? items,
    String? selectedItemId,
    bool clearSelectedItemId = false,
    VaultItem? selectedItem,
    bool clearSelectedItem = false,
    List<FolderDto>? folders,
    List<CollectionDto>? collections,
    List<OrganizationDto>? organizations,
    VaultFilter? filter,
    bool? isLoading,
    String? error,
    bool clearError = false,
  }) {
    return VaultState(
      items: items ?? this.items,
      selectedItemId:
          clearSelectedItemId ? null : (selectedItemId ?? this.selectedItemId),
      selectedItem:
          clearSelectedItem ? null : (selectedItem ?? this.selectedItem),
      folders: folders ?? this.folders,
      collections: collections ?? this.collections,
      organizations: organizations ?? this.organizations,
      filter: filter ?? this.filter,
      isLoading: isLoading ?? this.isLoading,
      error: clearError ? null : (error ?? this.error),
    );
  }
}

class VaultNotifier extends Notifier<VaultState> {
  int _epoch = 0;
  int _loadSeq = 0;
  int _selectSeq = 0;

  FreshWardenBridge get _bridge => ref.read(bridgeProvider);

  @override
  VaultState build() {
    _epoch++;
    _loadSeq++;
    _selectSeq++;
    return const VaultState();
  }

  /// Loads item summaries, folders, collections, and organizations from the bridge.
  Future<void> loadAll() async {
    final startEpoch = _epoch;
    final loadSeq = ++_loadSeq;
    _selectSeq++;
    state = state.copyWith(isLoading: true, clearError: true);
    try {
      // Load collections before items so bridges that derive readOnly flags from
      // cached collection metadata (e.g., FrbFreshWardenBridge) classify items
      // deterministically with no race.
      final collections = await _bridge.listCollections();
      if (_epoch != startEpoch || _loadSeq != loadSeq) return;

      final results = await Future.wait([
        _bridge.listItems(),
        _bridge.listFolders(),
        _bridge.listOrganizations(),
      ]);
      if (_epoch != startEpoch || _loadSeq != loadSeq) return;

      final items = results[0] as List<VaultItemSummary>;
      final folders = results[1] as List<FolderDto>;
      final organizations = results[2] as List<OrganizationDto>;

      VaultItem? refreshedSelected;
      String? itemError;
      final initialSelectedId = state.selectedItemId;
      var selectedId = initialSelectedId;
      void preserveConcurrentSelection() {
        final currentId = state.selectedItemId;
        if (currentId != null && items.any((i) => i.id == currentId)) {
          selectedId = currentId;
          refreshedSelected = state.selectedItem;
          itemError = state.error;
        } else {
          selectedId = null;
          refreshedSelected = null;
          itemError = null;
        }
      }

      if (initialSelectedId != null &&
          items.any((i) => i.id == initialSelectedId)) {
        final itemSelectSeq = ++_selectSeq;
        try {
          final fetched = await _bridge.getItem(initialSelectedId);
          if (_epoch != startEpoch || _loadSeq != loadSeq) return;
          if (_selectSeq == itemSelectSeq &&
              state.selectedItemId == initialSelectedId) {
            refreshedSelected = fetched;
          } else {
            preserveConcurrentSelection();
          }
        } on FreshWardenException catch (e) {
          if (_epoch != startEpoch || _loadSeq != loadSeq) return;
          if (e.code == FreshWardenErrorCode.locked) {
            clear();
            return;
          }
          if (_selectSeq == itemSelectSeq &&
              state.selectedItemId == initialSelectedId) {
            refreshedSelected = null;
            itemError = e.message;
          } else {
            preserveConcurrentSelection();
          }
        }
      } else {
        selectedId = null;
      }

      state = state.copyWith(
        items: List.unmodifiable(items),
        folders: List.unmodifiable(folders),
        collections: List.unmodifiable(collections),
        organizations: List.unmodifiable(organizations),
        selectedItemId: selectedId,
        clearSelectedItemId: selectedId == null,
        selectedItem: refreshedSelected,
        clearSelectedItem: refreshedSelected == null,
        isLoading: false,
        error: itemError,
        clearError: itemError == null,
      );
      unawaited(syncPendingMobileAutofillUsage());
    } on FreshWardenException catch (e) {
      if (_epoch != startEpoch || _loadSeq != loadSeq) return;
      if (e.code == FreshWardenErrorCode.locked) {
        clear();
        return;
      }
      state = state.copyWith(isLoading: false, error: e.message);
    }
  }

  Future<void> selectItem(String? id) async {
    final startEpoch = _epoch;
    final selectSeq = ++_selectSeq;
    if (id == null) {
      state = state.copyWith(
        clearSelectedItemId: true,
        clearSelectedItem: true,
        clearError: true,
      );
      return;
    }
    final switchingIds = state.selectedItemId != id;
    state = state.copyWith(
      selectedItemId: id,
      clearSelectedItem: switchingIds,
      clearError: true,
    );
    try {
      final detail = await _bridge.getItem(id);
      if (_epoch != startEpoch || _selectSeq != selectSeq) return;
      if (state.selectedItemId == id) {
        state = state.copyWith(selectedItem: detail, clearError: true);
      }
    } on FreshWardenException catch (e) {
      if (_epoch != startEpoch || _selectSeq != selectSeq) return;
      if (e.code == FreshWardenErrorCode.locked) {
        clear();
        return;
      }
      if (state.selectedItemId == id) {
        state = state.copyWith(clearSelectedItem: true, error: e.message);
      }
    }
  }

  void setSearchQuery(String query) {
    state = state.copyWith(
      filter: state.filter.copyWith(searchQuery: query),
    );
  }

  void setCipherTypeFilter(CipherType? type) {
    state = state.copyWith(
      filter: state.filter.copyWith(
        cipherType: type,
        clearCipherType: type == null,
        clearFolderId: true,
        clearOrganizationId: true,
        clearCollectionId: true,
        favoritesOnly: false,
        inTrash: false,
      ),
    );
  }

  void setFolderFilter(String? folderId) {
    state = state.copyWith(
      filter: state.filter.copyWith(
        folderId: folderId,
        clearFolderId: folderId == null,
        clearCipherType: true,
        clearOrganizationId: true,
        clearCollectionId: true,
        favoritesOnly: false,
        inTrash: false,
      ),
    );
  }

  void setOrganizationFilter(String? orgId) {
    state = state.copyWith(
      filter: state.filter.copyWith(
        organizationId: orgId,
        clearOrganizationId: orgId == null,
        clearCollectionId: true,
        clearCipherType: true,
        clearFolderId: true,
        favoritesOnly: false,
        inTrash: false,
      ),
    );
  }

  void setCollectionFilter(String orgId, String collectionId) {
    state = state.copyWith(
      filter: state.filter.copyWith(
        organizationId: orgId,
        collectionId: collectionId,
        clearCipherType: true,
        clearFolderId: true,
        favoritesOnly: false,
        inTrash: false,
      ),
    );
  }

  void setFavoritesOnly(bool favoritesOnly) {
    state = state.copyWith(
      filter: state.filter.copyWith(
        favoritesOnly: favoritesOnly,
        clearCipherType: true,
        clearFolderId: true,
        clearOrganizationId: true,
        clearCollectionId: true,
        inTrash: false,
      ),
    );
  }

  void setInTrash(bool inTrash) {
    state = state.copyWith(
      filter: state.filter.copyWith(
        inTrash: inTrash,
        clearCipherType: true,
        clearFolderId: true,
        clearOrganizationId: true,
        clearCollectionId: true,
        favoritesOnly: false,
      ),
    );
  }

  void clearFilters() {
    state = state.copyWith(filter: const VaultFilter());
  }

  Future<VaultItem> createItem(NewVaultItem item) async {
    final startEpoch = _epoch;
    final created = await _bridge.createItem(item);
    if (_epoch != startEpoch) return created;
    await loadAll();
    if (_epoch != startEpoch) return created;
    state = state.copyWith(
      selectedItemId: created.id,
      selectedItem: created,
    );
    return created;
  }

  Future<VaultItem> updateItem(String id, NewVaultItem item) async {
    final startEpoch = _epoch;
    final updated = await _bridge.updateItem(id, item);
    if (_epoch != startEpoch) return updated;
    await loadAll();
    if (_epoch != startEpoch) return updated;
    state = state.copyWith(
      selectedItemId: updated.id,
      selectedItem: updated,
    );
    return updated;
  }

  Future<VaultItem> moveItemToOrg({
    required String id,
    required String orgId,
    required List<String> collectionIds,
    bool confirmV1Downgrade = false,
  }) async {
    final startEpoch = _epoch;
    final moved = await _bridge.moveItemToOrg(
      id: id,
      orgId: orgId,
      collectionIds: collectionIds,
      confirmV1Downgrade: confirmV1Downgrade,
    );
    if (_epoch != startEpoch) return moved;
    await loadAll();
    if (_epoch != startEpoch) return moved;
    state = state.copyWith(
      selectedItemId: moved.id,
      selectedItem: moved,
    );
    return moved;
  }

  Future<void> trashItem(String id) async {
    final startEpoch = _epoch;
    await _bridge.trashItem(id);
    if (_epoch != startEpoch) return;
    if (state.selectedItemId == id) {
      state = state.copyWith(
        clearSelectedItemId: true,
        clearSelectedItem: true,
      );
    }
    await loadAll();
  }

  Future<VaultItem> restoreItem(String id) async {
    final startEpoch = _epoch;
    final restored = await _bridge.restoreItem(id);
    if (_epoch != startEpoch) return restored;
    await loadAll();
    if (_epoch != startEpoch) return restored;
    state = state.copyWith(
      selectedItemId: restored.id,
      selectedItem: restored,
    );
    return restored;
  }

  Future<void> deleteItem(String id) async {
    final startEpoch = _epoch;
    await _bridge.deleteItem(id);
    if (_epoch != startEpoch) return;
    if (state.selectedItemId == id) {
      state = state.copyWith(
        clearSelectedItemId: true,
        clearSelectedItem: true,
      );
    }
    await loadAll();
  }

  Future<FolderDto> createFolder(String name) async {
    final startEpoch = _epoch;
    final created = await _bridge.createFolder(name);
    if (_epoch != startEpoch) return created;
    await loadAll();
    return created;
  }

  Future<FolderDto> updateFolder(String id, String name) async {
    final startEpoch = _epoch;
    final updated = await _bridge.updateFolder(id, name);
    if (_epoch != startEpoch) return updated;
    await loadAll();
    return updated;
  }

  Future<void> deleteFolder(String id) async {
    final startEpoch = _epoch;
    await _bridge.deleteFolder(id);
    if (_epoch != startEpoch) return;
    if (state.filter.folderId == id) {
      state = state.copyWith(
        filter: state.filter.copyWith(clearFolderId: true),
      );
    }
    await loadAll();
  }

  /// Applies a known local last-used timestamp (ms) to the matching item summary in memory.
  void applyItemUsed(String id, int lastUsedUtc) {
    final idx = state.items.indexWhere((item) => item.id == id);
    if (idx < 0) return;
    final current = state.items[idx];
    final existing = current.lastUsedUtc;
    if (existing != null && existing >= lastUsedUtc) return;
    final updated = List<VaultItemSummary>.of(state.items);
    updated[idx] = current.copyWith(lastUsedUtc: lastUsedUtc);
    state = state.copyWith(items: List.unmodifiable(updated));
  }

  /// Records item usage via the backing bridge and updates in-memory state immediately.
  ///
  /// Errors are swallowed so clipboard copy and autofill UX never fail on metadata writes.
  Future<void> recordItemUse(String id, {int? usedAtMs}) async {
    final startEpoch = _epoch;
    try {
      final persisted = await _bridge.recordItemUse(id, usedAtMs: usedAtMs);
      if (_epoch != startEpoch) return;
      applyItemUsed(id, persisted);
    } on FreshWardenException catch (e) {
      if (e.code == FreshWardenErrorCode.locked) {
        clear();
      }
    } catch (_) {
      // Non-fatal metadata error.
    }
  }

  /// Drains pending Android AutoFill usage timestamps into `fw-core`'s SQLite mirror.
  Future<void> syncPendingMobileAutofillUsage() async {
    if (kIsWeb || !Platform.isAndroid) return;
    final accountId = ref.read(sessionProvider).accountId;
    if (accountId == null || accountId.isEmpty) return;
    try {
      final host = ref.read(mobilePlatformHostProvider);
      final pending =
          await host.drainPendingAutofillUsage(accountId: accountId);
      for (final entry in pending) {
        if (entry['accountId'] != accountId) continue;
        final cipherId = entry['cipherId'];
        final usedAtMs = entry['usedAtMs'];
        if (cipherId is String && cipherId.isNotEmpty && usedAtMs is num) {
          await recordItemUse(cipherId, usedAtMs: usedAtMs.toInt());
        }
      }
    } catch (_) {
      // Ignore platform channel errors gracefully.
    }
  }

  /// Immediately clears all in-memory decrypted vault items, selected details, and metadata.
  void clear() {
    _epoch++;
    _loadSeq++;
    _selectSeq++;
    state = const VaultState();
  }
}
