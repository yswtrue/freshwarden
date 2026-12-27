import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../../state/session_notifier.dart';
import '../../state/vault_notifier.dart';
import '../../theme/desktop_theme.dart';
import '../../widgets/offline_banner.dart';
import '../common/copy_toast.dart';
import '../desktop/settings_screen.dart';
import '../editor/attachments_section.dart';
import '../editor/item_editor_pane.dart';
import '../vault/item_detail_pane.dart';
import '../vault/item_list_pane.dart';
import '../vault/sidebar_nav.dart';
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
  });

  final PickAttachmentFile? pickAttachmentFile;
  final SaveAttachmentFile? saveAttachmentFile;
  final ValueChanged<String>? onHotkeyChanged;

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
      final collections = ref.read(vaultProvider).collections;
      final effectiveReadOnly = editingItem.readOnly ||
          isOrgItemReadOnly(
            organizationId: editingItem.organizationId,
            collectionIds: editingItem.collectionIds,
            collections: collections,
          );
      final hidePasswords = isItemPasswordsHidden(
        organizationId: editingItem.organizationId,
        collectionIds: editingItem.collectionIds,
        collections: collections,
      );
      if (!editingItem.canEdit || effectiveReadOnly || hidePasswords) {
        _showSnackBar(
          editingItem.signature == SignatureStatus.invalid
              ? l10n.cannotEditSignatureInvalid
              : hidePasswords
                  ? l10n.editorHidePasswordsMsg
                  : l10n.cannotEditReadOnlyCollection,
        );
        return;
      }
    }

    final nav = Navigator.of(navigatorContext ?? context);
    nav.push(
      MaterialPageRoute<void>(
        builder: (editorContext) => Scaffold(
          appBar: AppBar(
            title: Text(editingItem == null ? l10n.newItem : l10n.editItem),
          ),
          body: ItemEditorPane(
            editingItem: editingItem,
            draft: draft,
            isMobile: isMobilePlatform,
            onCancel: () => Navigator.of(editorContext).maybePop(),
            onSaved: (_) => Navigator.of(editorContext).pop(),
            pickAttachmentFile: widget.pickAttachmentFile,
            saveAttachmentFile: widget.saveAttachmentFile,
          ),
        ),
      ),
    );
  }

  Future<void> _handleDesktopEditDraft(String draftJson) async {
    final l10n = AppLocalizations.of(context);
    ref.read(sessionProvider.notifier).consumePendingDesktopEdit();
    final draft = parseDesktopEditDraft(draftJson);
    if (draft == null) {
      _showSnackBar(l10n.invalidDesktopEditDraft);
      return;
    }
    VaultItem? targetItem;
    final draftId = draft.id;
    if (draftId != null && draftId.isNotEmpty) {
      try {
        final fetched = await ref.read(bridgeProvider).getItem(draftId);
        if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
        if (fetched.isTrashed) {
          _showSnackBar(l10n.cannotEditTrashedItem);
          return;
        }
        targetItem = fetched;
      } on FreshWardenException catch (e) {
        if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
        if (e.code != FreshWardenErrorCode.notFound) {
          _showSnackBar(e.message);
          return;
        }
        targetItem = null;
      }
    }
    if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
    _openEditor(editingItem: targetItem, draft: draft);
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final session = ref.watch(sessionProvider);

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
                  onPressed: session.isBusy ? null : _syncVault,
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
              tooltip: session.online
                  ? l10n.newItem
                  : l10n.offlineWritesDisabled,
              onPressed: session.online ? () => _openEditor() : null,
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
    final vault = ref.watch(vaultProvider);
    final filter = vault.filter;
    final sortOrder = ref.watch(settingsProvider.select((s) => s.vaultSortOrder));
    final items = filterAndRankVaultItems(vault, sortOrder: sortOrder);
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
                selected: !filter.inTrash &&
                    !filter.favoritesOnly &&
                    filter.cipherType == null &&
                    filter.folderId == null &&
                    filter.organizationId == null,
                onSelected: notifier.clearFilters,
              ),
              _FilterChip(
                label: l10n.filterFavorites,
                selected: filter.favoritesOnly && !filter.inTrash,
                onSelected: () => notifier.setFavoritesOnly(true),
              ),
              _FilterChip(
                label: l10n.filterLogins,
                selected: filter.cipherType == CipherType.login && !filter.inTrash,
                onSelected: () =>
                    notifier.setCipherTypeFilter(CipherType.login),
              ),
              _FilterChip(
                label: l10n.filterCards,
                selected: filter.cipherType == CipherType.card && !filter.inTrash,
                onSelected: () => notifier.setCipherTypeFilter(CipherType.card),
              ),
              _FilterChip(
                label: l10n.filterIdentities,
                selected:
                    filter.cipherType == CipherType.identity && !filter.inTrash,
                onSelected: () =>
                    notifier.setCipherTypeFilter(CipherType.identity),
              ),
              _FilterChip(
                label: l10n.filterNotes,
                selected:
                    filter.cipherType == CipherType.secureNote && !filter.inTrash,
                onSelected: () =>
                    notifier.setCipherTypeFilter(CipherType.secureNote),
              ),
              _FilterChip(
                label: l10n.filterSsh,
                selected: filter.cipherType == CipherType.sshKey && !filter.inTrash,
                onSelected: () =>
                    notifier.setCipherTypeFilter(CipherType.sshKey),
              ),
              _FilterChip(
                label: l10n.filterBankAccounts,
                selected:
                    filter.cipherType == CipherType.bankAccount && !filter.inTrash,
                onSelected: () =>
                    notifier.setCipherTypeFilter(CipherType.bankAccount),
              ),
              _FilterChip(
                label: l10n.filterDriversLicenses,
                selected: filter.cipherType == CipherType.driversLicense &&
                    !filter.inTrash,
                onSelected: () =>
                    notifier.setCipherTypeFilter(CipherType.driversLicense),
              ),
              _FilterChip(
                label: l10n.filterPassports,
                selected:
                    filter.cipherType == CipherType.passport && !filter.inTrash,
                onSelected: () =>
                    notifier.setCipherTypeFilter(CipherType.passport),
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
                    return ListTile(
                      key: Key('mobile_vault_item_${item.id}'),
                      leading: Icon(cipherTypeIcon(item.cipherType)),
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
                              child: Icon(
                                Icons.gpp_bad_outlined,
                                color: scheme.error,
                                size: 16,
                              ),
                            ),
                          if (item.readOnly)
                            Padding(
                              padding: const EdgeInsets.only(right: 4),
                              child: Icon(
                                Icons.lock_outline,
                                color: scheme.onSurfaceVariant,
                                size: 14,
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
                          EncryptionProfileBadge(profile: item.profile),
                        ],
                      ),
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

enum _MobileGeneratorMode { password, passphrase, username }

class _MobileGeneratorTab extends ConsumerStatefulWidget {
  const _MobileGeneratorTab();

  @override
  ConsumerState<_MobileGeneratorTab> createState() =>
      _MobileGeneratorTabState();
}

class _MobileGeneratorTabState extends ConsumerState<_MobileGeneratorTab> {
  _MobileGeneratorMode _mode = _MobileGeneratorMode.password;
  int _pwLength = 20;
  bool _pwUpper = true;
  bool _pwLower = true;
  bool _pwNumbers = true;
  bool _pwSpecial = true;
  int _ppWords = 4;
  bool _ppCapitalize = false;
  bool _ppIncludeNumber = false;
  bool _usernameIncludeNumber = true;
  String _output = '';
  bool _isGenerating = false;
  int _genRequestId = 0;
  String? _statusMessage;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    _regenerate();
  }

  Future<void> _regenerate() async {
    final requestId = ++_genRequestId;
    setState(() {
      _isGenerating = true;
      _statusMessage = null;
      _statusIsError = false;
    });
    final bridge = ref.read(bridgeProvider);
    try {
      final result = switch (_mode) {
        _MobileGeneratorMode.password => await bridge.generatePassword(
            PasswordGenOptions(
              length: _pwLength,
              uppercase: _pwUpper,
              lowercase: _pwLower,
              numbers: _pwNumbers,
              special: _pwSpecial,
              minNumbers: _pwNumbers ? 1 : 0,
              minSpecial: _pwSpecial ? 1 : 0,
            ),
          ),
        _MobileGeneratorMode.passphrase => await bridge.generatePassphrase(
            PassphraseGenOptions(
              numWords: _ppWords,
              separator: '-',
              capitalize: _ppCapitalize,
              includeNumber: _ppIncludeNumber,
            ),
          ),
        _MobileGeneratorMode.username => await bridge.generateUsername(
            UsernameGenOptions.randomWord(
              includeNumber: _usernameIncludeNumber,
            ),
          ),
      };
      if (!mounted || requestId != _genRequestId) return;
      setState(() {
        _output = result;
        _isGenerating = false;
      });
    } on FreshWardenException catch (e) {
      if (!mounted || requestId != _genRequestId) return;
      setState(() {
        _statusMessage = e.message;
        _statusIsError = true;
        _isGenerating = false;
      });
    }
  }

  Future<void> _copyOutput() async {
    if (_output.isEmpty) return;
    final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
    try {
      await ref.read(bridgeProvider).copySensitive(
            _output,
            autoClearAfter: clearAfter,
          );
      if (!mounted) return;
      final l10n = AppLocalizations.of(context);
      final msg = l10n.copiedAutoClear(clearAfter.inSeconds);
      setState(() {
        _statusMessage = msg;
        _statusIsError = false;
      });
      showCopyToast(context, msg);
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() {
        _statusMessage = e.message;
        _statusIsError = true;
      });
      showCopyToast(context, e.message, isError: true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;

    return Scaffold(
      appBar: AppBar(title: Text(l10n.generatorTitle)),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            SegmentedButton<_MobileGeneratorMode>(
              segments: [
                ButtonSegment(
                  value: _MobileGeneratorMode.password,
                  label: Text(l10n.generatorPasswordTab),
                ),
                ButtonSegment(
                  value: _MobileGeneratorMode.passphrase,
                  label: Text(l10n.generatorPassphraseTab),
                ),
                ButtonSegment(
                  value: _MobileGeneratorMode.username,
                  label: Text(l10n.generatorUsernameTab),
                ),
              ],
              selected: {_mode},
              onSelectionChanged: (selection) {
                setState(() => _mode = selection.first);
                _regenerate();
              },
            ),
            const SizedBox(height: 16),
            Container(
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: scheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(10),
              ),
              child: SelectableText(
                _output,
                key: const Key('mobile_generator_output'),
                style: FreshWardenTheme.monospace(context).copyWith(
                  fontSize: 15,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: FilledButton.icon(
                    onPressed: _isGenerating ? null : _regenerate,
                    icon: const Icon(Icons.refresh, size: 18),
                    label: Text(l10n.regenerate),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: FilledButton.tonalIcon(
                    onPressed: _output.isEmpty ? null : _copyOutput,
                    icon: const Icon(Icons.copy, size: 18),
                    label: Text(l10n.copy),
                  ),
                ),
              ],
            ),
            if (_statusMessage != null) ...[
              const SizedBox(height: 8),
              Text(
                _statusMessage!,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: _statusIsError ? scheme.error : scheme.primary,
                    ),
              ),
            ],
            const SizedBox(height: 16),
            if (_mode == _MobileGeneratorMode.password) ...[
              Text(l10n.lengthLabel(_pwLength)),
              Slider(
                min: 8,
                max: 64,
                divisions: 56,
                value: _pwLength.toDouble(),
                onChanged: (v) {
                  setState(() => _pwLength = v.round());
                  _regenerate();
                },
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(l10n.uppercaseOption),
                value: _pwUpper,
                onChanged: (v) {
                  setState(() => _pwUpper = v);
                  _regenerate();
                },
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(l10n.lowercaseOption),
                value: _pwLower,
                onChanged: (v) {
                  setState(() => _pwLower = v);
                  _regenerate();
                },
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(l10n.numbersOption),
                value: _pwNumbers,
                onChanged: (v) {
                  setState(() => _pwNumbers = v);
                  _regenerate();
                },
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(l10n.symbolsOption),
                value: _pwSpecial,
                onChanged: (v) {
                  setState(() => _pwSpecial = v);
                  _regenerate();
                },
              ),
            ] else if (_mode == _MobileGeneratorMode.passphrase) ...[
              Text(l10n.wordsCountLabel(_ppWords)),
              Slider(
                min: 3,
                max: 12,
                divisions: 9,
                value: _ppWords.toDouble(),
                onChanged: (v) {
                  setState(() => _ppWords = v.round());
                  _regenerate();
                },
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(l10n.capitalizeWords),
                value: _ppCapitalize,
                onChanged: (v) {
                  setState(() => _ppCapitalize = v);
                  _regenerate();
                },
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(l10n.includeNumberOption),
                value: _ppIncludeNumber,
                onChanged: (v) {
                  setState(() => _ppIncludeNumber = v);
                  _regenerate();
                },
              ),
            ] else ...[
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(l10n.includeNumberOption),
                value: _usernameIncludeNumber,
                onChanged: (v) {
                  setState(() => _usernameIncludeNumber = v);
                  _regenerate();
                },
              ),
            ],
          ],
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
    final nav = Navigator.of(context);
    if (route.isCurrent) {
      nav.pop();
    } else {
      nav.removeRoute(route);
    }
  }

  @override
  Widget build(BuildContext context) {
    final vault = ref.watch(vaultProvider);
    final summary =
        vault.items.where((i) => i.id == widget.itemId).firstOrNull;
    final liveTitle =
        (vault.selectedItem?.id == widget.itemId ? vault.selectedItem?.name : null) ??
            summary?.name ??
            widget.initialTitle;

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
