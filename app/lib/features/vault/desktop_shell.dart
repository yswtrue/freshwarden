import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../l10n/platform_copy.dart';
import '../../state/providers.dart';
import '../../state/session_notifier.dart';
import '../../widgets/offline_banner.dart';
import '../desktop/quick_access_overlay.dart';
import '../desktop/settings_screen.dart';
import '../editor/attachments_section.dart';
import '../editor/item_editor_pane.dart';
import 'generator_dialog.dart';
import 'item_detail_pane.dart';
import 'item_list_pane.dart';
import 'sidebar_nav.dart';

/// Three-pane desktop vault shell with resizable dividers, global keyboard
/// shortcuts, offline read-only banner, fuzzy list, item detail pane, and editor.
class DesktopShell extends ConsumerStatefulWidget {
  const DesktopShell({
    super.key,
    this.onNewItem,
    this.onEditItem,
    this.onOpenQuickAccess,
    this.onOpenSettings,
    this.pickAttachmentFile,
    this.saveAttachmentFile,
  });

  final VoidCallback? onNewItem;
  final void Function(VaultItem item)? onEditItem;
  final VoidCallback? onOpenQuickAccess;
  final VoidCallback? onOpenSettings;
  final PickAttachmentFile? pickAttachmentFile;
  final SaveAttachmentFile? saveAttachmentFile;

  @override
  ConsumerState<DesktopShell> createState() => _DesktopShellState();
}

class _DesktopShellState extends ConsumerState<DesktopShell> {
  static const double _minSidebarWidth = 150;
  static const double _maxSidebarWidth = 340;
  static const double _minListWidth = 200;
  static const double _maxListWidth = 440;
  static const double _minDetailWidth = 240;
  static const double _dividerHitWidth = 8;

  double _sidebarWidth = 200;
  double _listWidth = 250;

  bool _editorOpen = false;
  VaultItem? _editingItem;
  DesktopEditDraft? _draftSeed;
  int _editorSessionId = 0;

  final _searchController = TextEditingController();
  late final FocusNode _searchFocusNode;
  final _shellFocusNode = FocusNode(debugLabel: 'desktop_shell_focus');
  final _listScrollController = ScrollController();

  @override
  void initState() {
    super.initState();
    _searchFocusNode = FocusNode(
      debugLabel: 'vault_search_focus',
      onKeyEvent: _handleSearchKeyEvent,
    );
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
    _searchFocusNode.dispose();
    _shellFocusNode.dispose();
    _listScrollController.dispose();
    super.dispose();
  }

  KeyEventResult _handleSearchKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent && event is! KeyRepeatEvent) {
      return KeyEventResult.ignored;
    }
    if (event.logicalKey == LogicalKeyboardKey.arrowDown) {
      _moveSelection(1);
      return KeyEventResult.handled;
    }
    if (event.logicalKey == LogicalKeyboardKey.arrowUp) {
      _moveSelection(-1);
      return KeyEventResult.handled;
    }
    final isModifier = HardwareKeyboard.instance.isControlPressed ||
        HardwareKeyboard.instance.isMetaPressed;
    if (isModifier && event.logicalKey == LogicalKeyboardKey.keyK) {
      _focusSearch();
      return KeyEventResult.handled;
    }
    if (isModifier && event.logicalKey == LogicalKeyboardKey.keyL) {
      _lockVault();
      return KeyEventResult.handled;
    }
    if (isModifier && event.logicalKey == LogicalKeyboardKey.keyN) {
      _triggerNewItem();
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  bool _isFocusedOnEditableText() {
    final primary = FocusManager.instance.primaryFocus;
    if (primary == null || primary == _searchFocusNode) return false;
    final ctx = primary.context;
    if (ctx == null) return false;
    return ctx.widget is EditableText ||
        ctx.findAncestorWidgetOfExactType<EditableText>() != null;
  }

  KeyEventResult _handleShellKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent && event is! KeyRepeatEvent) {
      return KeyEventResult.ignored;
    }
    if (event.logicalKey == LogicalKeyboardKey.arrowDown) {
      if (_isFocusedOnEditableText()) return KeyEventResult.ignored;
      _moveSelection(1);
      return KeyEventResult.handled;
    }
    if (event.logicalKey == LogicalKeyboardKey.arrowUp) {
      if (_isFocusedOnEditableText()) return KeyEventResult.ignored;
      _moveSelection(-1);
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  void _focusSearch() {
    _searchFocusNode.requestFocus();
  }

  void _lockVault() {
    ref.read(sessionProvider.notifier).lock(manual: true);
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

  void _triggerNewItem() {
    final l10n = AppLocalizations.of(context);
    if (!ref.read(sessionProvider).online) {
      _showSnackBar(l10n.offlineCreateDisabled);
      return;
    }
    if (widget.onNewItem != null) {
      widget.onNewItem!();
      return;
    }
    setState(() {
      _editorOpen = true;
      _editingItem = null;
      _draftSeed = null;
      _editorSessionId++;
    });
  }

  void _triggerEditItem(VaultItem item) {
    final l10n = AppLocalizations.of(context);
    if (!ref.read(sessionProvider).online) {
      _showSnackBar(l10n.offlineEditDisabled);
      return;
    }
    final vault = ref.read(vaultProvider);
    final effectiveReadOnly = item.readOnly ||
        isOrgItemReadOnly(
          organizationId: item.organizationId,
          collectionIds: item.collectionIds,
          collections: vault.collections,
        );
    final hidePasswords = isItemPasswordsHidden(
      organizationId: item.organizationId,
      collectionIds: item.collectionIds,
      collections: vault.collections,
    );
    if (!item.canEdit || effectiveReadOnly || hidePasswords) {
      _showSnackBar(
        item.signature == SignatureStatus.invalid
            ? l10n.cannotEditSignatureInvalid
            : hidePasswords
                ? l10n.editorHidePasswordsMsg
                : l10n.cannotEditReadOnlyCollection,
      );
      return;
    }
    if (widget.onEditItem != null) {
      widget.onEditItem!(item);
      return;
    }
    setState(() {
      _editorOpen = true;
      _editingItem = item;
      _draftSeed = null;
      _editorSessionId++;
    });
  }

  void _closeEditor() {
    setState(() {
      _editorOpen = false;
      _editingItem = null;
      _draftSeed = null;
    });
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
      final vault = ref.read(vaultProvider);
      final summary = vault.items.where((i) => i.id == draftId).firstOrNull;
      if (summary != null &&
          (summary.isTrashed ||
              summary.readOnly ||
              isOrgItemReadOnly(
                organizationId: summary.organizationId,
                collectionIds: summary.collectionIds,
                collections: vault.collections,
              ) ||
              isItemPasswordsHidden(
                organizationId: summary.organizationId,
                collectionIds: summary.collectionIds,
                collections: vault.collections,
              ) ||
              summary.signature == SignatureStatus.invalid)) {
        _showSnackBar(
          summary.isTrashed
              ? l10n.cannotEditTrashedItem
              : summary.signature == SignatureStatus.invalid
                  ? l10n.cannotEditSignatureInvalid
                  : l10n.cannotEditReadOnlyCollection,
        );
        return;
      }
      try {
        final fetched = await ref.read(bridgeProvider).getItem(draftId);
        if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
        final liveCollections = ref.read(vaultProvider).collections;
        final fetchedReadOnly = fetched.readOnly ||
            isOrgItemReadOnly(
              organizationId: fetched.organizationId,
              collectionIds: fetched.collectionIds,
              collections: liveCollections,
            );
        final fetchedHidden = isItemPasswordsHidden(
          organizationId: fetched.organizationId,
          collectionIds: fetched.collectionIds,
          collections: liveCollections,
        );
        if (fetched.isTrashed) {
          _showSnackBar(l10n.cannotEditTrashedItem);
          return;
        }
        if (!fetched.canEdit || fetchedReadOnly || fetchedHidden) {
          _showSnackBar(
            fetched.signature == SignatureStatus.invalid
                ? l10n.cannotEditSignatureInvalid
                : fetchedHidden
                    ? l10n.editorHidePasswordsMsg
                    : l10n.cannotEditReadOnlyCollection,
          );
          return;
        }
        targetItem = fetched;
      } on FreshWardenException catch (e) {
        if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
        if (e.code != FreshWardenErrorCode.notFound) {
          _showSnackBar(e.message);
          return;
        }
        // Only treat missing/deleted draft ID as a new item pre-fill.
        targetItem = null;
      }
    }

    if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
    setState(() {
      _editorOpen = true;
      _editingItem = targetItem;
      _draftSeed = draft;
      _editorSessionId++;
    });
  }

  void _moveSelection(int delta) {
    final vault = ref.read(vaultProvider);
    final items = filterAndRankVaultItems(
      vault,
      sortOrder: ref.read(settingsProvider).vaultSortOrder,
    );
    if (items.isEmpty) return;

    final currentId = vault.selectedItemId;
    final currentIndex =
        currentId == null ? -1 : items.indexWhere((i) => i.id == currentId);

    final int nextIndex;
    if (currentIndex == -1) {
      nextIndex = delta >= 0 ? 0 : items.length - 1;
    } else {
      nextIndex = (currentIndex + delta).clamp(0, items.length - 1);
    }

    ref.read(vaultProvider.notifier).selectItem(items[nextIndex].id);
  }

  Future<void> _syncVault() async {
    try {
      await ref.read(sessionProvider.notifier).sync();
    } on FreshWardenException {
      // Error is recorded in sessionProvider.error.
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final platform = Theme.of(context).platform;
    final session = ref.watch(sessionProvider);

    ref.listen<SessionState>(sessionProvider, (prev, next) {
      if (!next.isUnlocked) {
        if (_editorOpen) {
          _closeEditor();
        }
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

    return CallbackShortcuts(
      bindings: {
        const SingleActivator(LogicalKeyboardKey.keyK, control: true):
            _focusSearch,
        const SingleActivator(LogicalKeyboardKey.keyK, meta: true):
            _focusSearch,
        const SingleActivator(LogicalKeyboardKey.keyL, control: true):
            _lockVault,
        const SingleActivator(LogicalKeyboardKey.keyL, meta: true):
            _lockVault,
        const SingleActivator(LogicalKeyboardKey.keyN, control: true):
            _triggerNewItem,
        const SingleActivator(LogicalKeyboardKey.keyN, meta: true):
            _triggerNewItem,
      },
      child: Focus(
        focusNode: _shellFocusNode,
        autofocus: true,
        onKeyEvent: _handleShellKeyEvent,
        child: Scaffold(
          appBar: AppBar(
            title: Text(l10n.desktopVaultUnlockedTitle),
            actions: [
              IconButton(
                key: const Key('appbar_quick_access_button'),
                tooltip: l10n.quickAccess,
                onPressed: widget.onOpenQuickAccess ??
                    () => showQuickAccessDialog(context),
                icon: const Icon(Icons.bolt_outlined),
              ),
              IconButton(
                key: const Key('appbar_generator_button'),
                tooltip: l10n.openGenerator,
                onPressed: () {
                  showDialog<void>(
                    context: context,
                    builder: (_) => const GeneratorDialog(),
                  );
                },
                icon: const Icon(Icons.auto_fix_high_outlined),
              ),
              IconButton(
                key: const Key('sync_vault_button'),
                tooltip: l10n.syncVault,
                onPressed: session.isBusy ? null : _syncVault,
                icon: const Icon(Icons.sync),
              ),
              IconButton(
                key: const Key('appbar_settings_button'),
                tooltip: l10n.settingsTitle,
                onPressed: widget.onOpenSettings ??
                    () {
                      Navigator.of(context).push(
                        MaterialPageRoute<void>(
                          builder: (_) => const SettingsScreen(isMobile: false),
                        ),
                      );
                    },
                icon: const Icon(Icons.settings_outlined),
              ),
              IconButton(
                key: const Key('lock_vault_button'),
                tooltip: l10n.lockVaultWithShortcut(
                  PlatformCopy.shortcutLabel(platform, 'L'),
                ),
                onPressed: _lockVault,
                icon: const Icon(Icons.lock_outline),
              ),
              const SizedBox(width: 8),
            ],
          ),
          body: Column(
            children: [
              const OfflineBanner(),
              Expanded(
                child: LayoutBuilder(
                  builder: (context, constraints) {
                    final available = constraints.maxWidth -
                        _dividerHitWidth * 2 -
                        _minDetailWidth;
                    final clampedSidebar = _sidebarWidth.clamp(
                      _minSidebarWidth,
                      (_maxSidebarWidth).clamp(
                        _minSidebarWidth,
                        (available - _minListWidth).clamp(
                          _minSidebarWidth,
                          _maxSidebarWidth,
                        ),
                      ),
                    );
                    final remainingForList = available - clampedSidebar;
                    final clampedList = _listWidth.clamp(
                      _minListWidth,
                      (_maxListWidth).clamp(
                        _minListWidth,
                        remainingForList.clamp(_minListWidth, _maxListWidth),
                      ),
                    );

                    return Row(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        SizedBox(
                          width: clampedSidebar,
                          child: SidebarNav(
                            onOpenSettings: widget.onOpenSettings,
                          ),
                        ),
                        _PaneResizeHandle(
                          key: const Key('sidebar_resize_handle'),
                          onDragDelta: (dx) {
                            setState(() {
                              _sidebarWidth = (_sidebarWidth + dx).clamp(
                                _minSidebarWidth,
                                _maxSidebarWidth,
                              );
                            });
                          },
                        ),
                        SizedBox(
                          width: clampedList,
                          child: ItemListPane(
                            searchController: _searchController,
                            searchFocusNode: _searchFocusNode,
                            scrollController: _listScrollController,
                            onNewItem: _triggerNewItem,
                          ),
                        ),
                        _PaneResizeHandle(
                          key: const Key('list_resize_handle'),
                          onDragDelta: (dx) {
                            setState(() {
                              _listWidth = (_listWidth + dx).clamp(
                                _minListWidth,
                                _maxListWidth,
                              );
                            });
                          },
                        ),
                        Expanded(
                          child: _editorOpen
                              ? ItemEditorPane(
                                  key: ValueKey('editor_$_editorSessionId'),
                                  editingItem: _editingItem,
                                  draft: _draftSeed,
                                  onCancel: _closeEditor,
                                  onSaved: (_) => _closeEditor(),
                                  pickAttachmentFile: widget.pickAttachmentFile,
                                  saveAttachmentFile: widget.saveAttachmentFile,
                                )
                              : ItemDetailPane(
                                  onEditItem: _triggerEditItem,
                                  pickAttachmentFile: widget.pickAttachmentFile,
                                  saveAttachmentFile: widget.saveAttachmentFile,
                                ),
                        ),
                      ],
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _PaneResizeHandle extends StatelessWidget {
  const _PaneResizeHandle({
    super.key,
    required this.onDragDelta,
  });

  final ValueChanged<double> onDragDelta;

  @override
  Widget build(BuildContext context) {
    final dividerColor = Theme.of(context).dividerTheme.color ??
        Theme.of(context).colorScheme.outlineVariant;

    return MouseRegion(
      cursor: SystemMouseCursors.resizeColumn,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onHorizontalDragUpdate: (details) => onDragDelta(details.delta.dx),
        child: SizedBox(
          width: _DesktopShellState._dividerHitWidth,
          child: Center(
            child: Container(
              width: 1,
              color: dividerColor,
            ),
          ),
        ),
      ),
    );
  }
}
