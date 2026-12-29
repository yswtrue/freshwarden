import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../../state/session_notifier.dart';
import '../../state/vault_notifier.dart';
import '../../widgets/offline_banner.dart';
import '../desktop/approval_dialog_scaffold.dart';
import '../desktop/settings_screen.dart';
import '../editor/attachments_section.dart';
import '../editor/item_editor_pane.dart';
import '../vault/generator_dialog.dart';
import '../vault/item_detail_pane.dart';
import '../vault/item_list_pane.dart';
import 'mobile_platform_channel.dart';

/// Single-pane adaptive mobile vault shell with a bottom [NavigationBar]
/// (`Vault`, `Generator`, `Settings`), search bar, item list, and pushed
/// detail/editor routes.
class MobileShell extends ConsumerStatefulWidget {
  const MobileShell({
    super.key,
    this.pickAttachmentFile,
    this.saveAttachmentFile,
    this.onHotkeyChanged,
    this.forceMobileMode,
  });

  final PickAttachmentFile? pickAttachmentFile;
  final SaveAttachmentFile? saveAttachmentFile;
  final ValueChanged<String>? onHotkeyChanged;
  final bool? forceMobileMode;

  @override
  ConsumerState<MobileShell> createState() => _MobileShellState();
}

class _MobileShellState extends ConsumerState<MobileShell> {
  int _tabIndex = 0;
  final _searchController = TextEditingController();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      final pending = ref.read(sessionProvider).pendingDesktopEditDraftJson;
      if (pending != null) {
        _handleDesktopEditDraft(pending);
      }
    });
  }

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  void _showSnackBar(String message) {
    if (!mounted) return;
    final messenger = ScaffoldMessenger.maybeOf(context);
    messenger?.hideCurrentSnackBar();
    messenger?.showSnackBar(
      SnackBar(
        content: Text(message),
        duration: const Duration(seconds: 3),
      ),
    );
  }

  Future<void> _syncVault() async {
    try {
      await ref.read(sessionProvider.notifier).sync();
    } on FreshWardenException catch (e) {
      _showSnackBar(e.message);
    }
  }

  void _lockVault() {
    ref.read(sessionProvider.notifier).lock(manual: true);
  }

  void _openItemDetail(VaultItemSummary summary) {
    ref.read(vaultProvider.notifier).selectItem(summary.id);
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (routeContext) => _MobileItemDetailRoute(
          itemId: summary.id,
          initialTitle: summary.name,
          onEditItem: (item) => _openEditor(
            editingItem: item,
            navigatorContext: routeContext,
          ),
          pickAttachmentFile: widget.pickAttachmentFile,
          saveAttachmentFile: widget.saveAttachmentFile,
        ),
      ),
    );
  }

  void _openEditor({
    VaultItem? editingItem,
    DesktopEditDraft? draft,
    BuildContext? navigatorContext,
  }) {
    final l10n = AppLocalizations.of(context);
    if (!ref.read(sessionProvider).online) {
      _showSnackBar(
        editingItem == null
            ? l10n.offlineCreateDisabled
            : l10n.offlineEditDisabled,
      );
      return;
    }
    if (editingItem != null) {
      final safety = VaultItemSafety.evaluate(
        editingItem,
        ref.read(vaultProvider).collections,
      );
      final reason = safety.blockReason(l10n);
      if (reason != null) {
        _showSnackBar(reason);
        return;
      }
    }

    final nav = Navigator.of(navigatorContext ?? context);
    nav.push(
      MaterialPageRoute<void>(
        builder: (editorContext) {
          final editorL10n = AppLocalizations.of(editorContext);
          return Scaffold(
            appBar: AppBar(
              title: Text(
                editingItem == null ? editorL10n.newItem : editorL10n.editItem,
              ),
            ),
            body: ItemEditorPane(
              editingItem: editingItem,
              draft: draft,
              isMobile: widget.forceMobileMode ?? isMobilePlatform,
              onCancel: () => safeDismissRoute(editorContext),
              onSaved: (_) => safeDismissRoute(editorContext),
              pickAttachmentFile: widget.pickAttachmentFile,
              saveAttachmentFile: widget.saveAttachmentFile,
            ),
          );
        },
      ),
    );
  }

  Future<void> _handleDesktopEditDraft(String draftJson) async {
    final l10n = AppLocalizations.of(context);
    final resolution = await resolveDesktopEditDraft(ref, draftJson, l10n);
    if (!mounted) return;
    switch (resolution) {
      case DesktopEditDraftError(:final message):
        _showSnackBar(message);
      case DesktopEditDraftAborted():
        return;
      case DesktopEditDraftReady(:final draft, :final editingItem):
        _openEditor(editingItem: editingItem, draft: draft);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final isBusy = ref.watch(sessionProvider.select((s) => s.isBusy));
    final online = ref.watch(sessionProvider.select((s) => s.online));

    ref.listen<SessionState>(sessionProvider, (prev, next) {
      if (!next.isUnlocked) {
        ScaffoldMessenger.maybeOf(context)?.hideCurrentSnackBar();
      } else if (next.error != null && next.error != prev?.error) {
        _showSnackBar(l10n.syncFailedNotice(next.error!.message));
      }
      final pending = next.pendingDesktopEditDraftJson;
      if (pending != null && pending != prev?.pendingDesktopEditDraftJson) {
        Future.microtask(() {
          if (mounted) _handleDesktopEditDraft(pending);
        });
      }
    });

    ref.listen<String>(
      vaultProvider.select((v) => v.filter.searchQuery),
      (prev, next) {
        if (next.isEmpty && _searchController.text.isNotEmpty) {
          _searchController.clear();
        }
      },
    );

    return Scaffold(
      appBar: _tabIndex == 0
          ? AppBar(
              title: Text(l10n.appTitle),
              actions: [
                IconButton(
                  key: const Key('mobile_sync_button'),
                  tooltip: l10n.syncVault,
                  onPressed: isBusy ? null : _syncVault,
                  icon: const Icon(Icons.sync),
                ),
                IconButton(
                  key: const Key('mobile_lock_button'),
                  tooltip: l10n.lock,
                  onPressed: _lockVault,
                  icon: const Icon(Icons.lock_outline),
                ),
              ],
            )
          : null,
      body: switch (_tabIndex) {
        0 => _MobileVaultTab(
            searchController: _searchController,
            onSelectItem: _openItemDetail,
          ),
        1 => const _MobileGeneratorTab(),
        _ => SettingsScreen(
            isMobile: true,
            onHotkeyChanged: widget.onHotkeyChanged,
          ),
      },
      floatingActionButton: _tabIndex == 0
          ? FloatingActionButton(
              key: const Key('mobile_new_item_fab'),
              tooltip: online ? l10n.newItem : l10n.offlineWritesDisabled,
              onPressed: online ? () => _openEditor() : null,
              child: const Icon(Icons.add),
            )
          : null,
      bottomNavigationBar: NavigationBar(
        key: const Key('mobile_navigation_bar'),
        selectedIndex: _tabIndex,
        onDestinationSelected: (index) => setState(() => _tabIndex = index),
        destinations: [
          NavigationDestination(
            key: const Key('mobile_nav_vault'),
            icon: const Icon(Icons.lock_outline),
            selectedIcon: const Icon(Icons.lock),
            label: l10n.navVault,
          ),
          NavigationDestination(
            key: const Key('mobile_nav_generator'),
            icon: const Icon(Icons.auto_fix_high_outlined),
            selectedIcon: const Icon(Icons.auto_fix_high),
            label: l10n.navGenerator,
          ),
          NavigationDestination(
            key: const Key('mobile_nav_settings'),
            icon: const Icon(Icons.settings_outlined),
            selectedIcon: const Icon(Icons.settings),
            label: l10n.navSettings,
          ),
        ],
      ),
    );
  }
}

class _MobileVaultTab extends ConsumerWidget {
  const _MobileVaultTab({
    required this.searchController,
    required this.onSelectItem,
  });

  final TextEditingController searchController;
  final ValueChanged<VaultItemSummary> onSelectItem;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = AppLocalizations.of(context);
    final filter = ref.watch(vaultProvider.select((v) => v.filter));
    final sortOrder =
        ref.watch(settingsProvider.select((s) => s.vaultSortOrder));
    final items = ref.watch(filteredVaultItemsProvider);
    final scheme = Theme.of(context).colorScheme;
    final notifier = ref.read(vaultProvider.notifier);

    return Column(
      children: [
        const OfflineBanner(),
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 8, 12, 4),
          child: Row(
            children: [
              Expanded(
                child: TextField(
                  key: const Key('mobile_search_field'),
                  controller: searchController,
                  decoration: InputDecoration(
                    hintText: l10n.searchVault,
                    prefixIcon: const Icon(Icons.search, size: 20),
                    suffixIcon: filter.searchQuery.isNotEmpty
                        ? IconButton(
                            tooltip: l10n.close,
                            onPressed: () {
                              searchController.clear();
                              notifier.setSearchQuery('');
                            },
                            icon: const Icon(Icons.clear, size: 18),
                          )
                        : null,
                  ),
                  onChanged: notifier.setSearchQuery,
                ),
              ),
              const SizedBox(width: 4),
              VaultSortMenuButton(
                key: const Key('mobile_vault_sort_button'),
                sortOrder: sortOrder,
              ),
            ],
          ),
        ),
        SizedBox(
          height: 44,
          child: ListView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.symmetric(horizontal: 12),
            children: [
              _FilterChip(
                label: l10n.filterAll,
                selected: filter.isAll,
                onSelected: notifier.clearFilters,
              ),
              _FilterChip(
                label: l10n.filterFavorites,
                selected: filter.favoritesOnly && !filter.inTrash,
                onSelected: () => notifier.setFavoritesOnly(true),
              ),
              for (final type in CipherType.values)
                _FilterChip(
                  label: l10n.cipherTypeFilterName(type.name),
                  selected: filter.cipherType == type && !filter.inTrash,
                  onSelected: () => notifier.setCipherTypeFilter(type),
                ),
              _FilterChip(
                label: l10n.filterTrash,
                selected: filter.inTrash,
                onSelected: () => notifier.setInTrash(true),
              ),
            ],
          ),
        ),
        const Divider(height: 1),
        Expanded(
          child: items.isEmpty
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Text(
                      l10n.noItemsFound,
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                            color: scheme.onSurfaceVariant,
                          ),
                    ),
                  ),
                )
              : ListView.builder(
                  key: const Key('mobile_vault_item_list'),
                  padding: const EdgeInsets.only(bottom: 80),
                  itemCount: items.length,
                  itemBuilder: (context, index) {
                    final item = items[index];
                    return VaultItemListTile(
                      key: Key('mobile_vault_item_${item.id}'),
                      item: item,
                      dense: false,
                      onTap: () => onSelectItem(item),
                    );
                  },
                ),
        ),
      ],
    );
  }
}

class _FilterChip extends StatelessWidget {
  const _FilterChip({
    required this.label,
    required this.selected,
    required this.onSelected,
  });

  final String label;
  final bool selected;
  final VoidCallback onSelected;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(right: 6),
      child: ChoiceChip(
        label: Text(label),
        selected: selected,
        onSelected: (_) => onSelected(),
      ),
    );
  }
}

class _MobileGeneratorTab extends StatelessWidget {
  const _MobileGeneratorTab();

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(l10n.generatorTitle)),
      body: const SingleChildScrollView(
        padding: EdgeInsets.all(16),
        child: GeneratorBody(
          isMobile: true,
          outputTextKey: Key('mobile_generator_output'),
        ),
      ),
    );
  }
}

class _MobileItemDetailRoute extends ConsumerStatefulWidget {
  const _MobileItemDetailRoute({
    required this.itemId,
    required this.initialTitle,
    required this.onEditItem,
    this.pickAttachmentFile,
    this.saveAttachmentFile,
  });

  final String itemId;
  final String initialTitle;
  final void Function(VaultItem item) onEditItem;
  final PickAttachmentFile? pickAttachmentFile;
  final SaveAttachmentFile? saveAttachmentFile;

  @override
  ConsumerState<_MobileItemDetailRoute> createState() =>
      _MobileItemDetailRouteState();
}

class _MobileItemDetailRouteState
    extends ConsumerState<_MobileItemDetailRoute> {
  bool _popping = false;

  void _popIfActive() {
    if (_popping || !mounted) return;
    final route = ModalRoute.of(context);
    if (route == null || !route.isActive) return;
    _popping = true;
    safeDismissRoute(context);
  }

  @override
  Widget build(BuildContext context) {
    final liveTitle = ref.watch(
      vaultProvider.select((v) {
        if (v.selectedItem?.id == widget.itemId &&
            v.selectedItem?.name != null) {
          return v.selectedItem!.name;
        }
        return v.items
                .where((i) => i.id == widget.itemId)
                .firstOrNull
                ?.name ??
            widget.initialTitle;
      }),
    );

    ref.listen<VaultState>(vaultProvider, (prev, next) {
      final stillExists = next.items.any((i) => i.id == widget.itemId);
      final unselected = next.selectedItemId == null;
      if (!stillExists || unselected) {
        WidgetsBinding.instance.addPostFrameCallback((_) => _popIfActive());
      }
    });

    return Scaffold(
      appBar: AppBar(
        title: Text(
          liveTitle,
          key: const Key('mobile_detail_appbar_title'),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
      ),
      body: Column(
        children: [
          const OfflineBanner(),
          Expanded(
            child: ItemDetailPane(
              onEditItem: widget.onEditItem,
              pickAttachmentFile: widget.pickAttachmentFile,
              saveAttachmentFile: widget.saveAttachmentFile,
            ),
          ),
        ],
      ),
    );
  }
}
