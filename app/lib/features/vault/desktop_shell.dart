import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../state/providers.dart';
import '../../widgets/offline_banner.dart';
import 'generator_dialog.dart';
import 'item_detail_pane.dart';
import 'item_list_pane.dart';
import 'sidebar_nav.dart';

/// Three-pane desktop vault shell with resizable dividers, global keyboard
/// shortcuts, offline read-only banner, fuzzy list, and item detail pane.
class DesktopShell extends ConsumerStatefulWidget {
  const DesktopShell({
    super.key,
    this.onNewItem,
    this.onEditItem,
  });

  final VoidCallback? onNewItem;
  final void Function(VaultItem item)? onEditItem;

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

  void _focusSearch() {
    _searchFocusNode.requestFocus();
  }

  void _lockVault() {
    ref.read(sessionProvider.notifier).lock();
  }

  void _triggerNewItem() {
    if (!ref.read(sessionProvider).online) {
      return;
    }
    if (widget.onNewItem != null) {
      widget.onNewItem!();
      return;
    }
    final messenger = ScaffoldMessenger.maybeOf(context);
    messenger?.hideCurrentSnackBar();
    messenger?.showSnackBar(
      const SnackBar(
        content: Text('Item editor will open here.'),
        duration: Duration(seconds: 2),
      ),
    );
  }

  void _moveSelection(int delta) {
    final vault = ref.read(vaultProvider);
    final items = filterAndRankVaultItems(vault);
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
    final session = ref.watch(sessionProvider);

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
        const SingleActivator(LogicalKeyboardKey.arrowDown): () =>
            _moveSelection(1),
        const SingleActivator(LogicalKeyboardKey.arrowUp): () =>
            _moveSelection(-1),
      },
      child: Focus(
        focusNode: _shellFocusNode,
        autofocus: true,
        child: Scaffold(
          appBar: AppBar(
            title: const Text('FreshWarden — Vault Unlocked'),
            actions: [
              IconButton(
                key: const Key('appbar_generator_button'),
                tooltip: 'Open Generator',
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
                tooltip: 'Sync Vault',
                onPressed: session.isBusy ? null : _syncVault,
                icon: const Icon(Icons.sync),
              ),
              IconButton(
                key: const Key('lock_vault_button'),
                tooltip: 'Lock Vault (Ctrl+L)',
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
                          child: const SidebarNav(),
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
                          child: ItemDetailPane(
                            onEditItem: widget.onEditItem,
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
