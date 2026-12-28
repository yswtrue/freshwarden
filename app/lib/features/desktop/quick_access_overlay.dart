import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../l10n/platform_copy.dart';
import '../../state/providers.dart';
import '../../state/vault_notifier.dart';
import '../vault/sidebar_nav.dart';
import 'approval_dialog_scaffold.dart';
import 'window_lifecycle.dart';

/// Builds a [DialogRoute] presenting [QuickAccessOverlay] as a compact floating modal dialog.
DialogRoute<void> buildQuickAccessDialogRoute(
  BuildContext context, {
  VoidCallback? onHotkeyDismiss,
  Future<void> Function()? onBeforeAutoType,
  void Function(String message, {bool isPermissionDenied})? onAutoTypeFailure,
}) {
  return DialogRoute<void>(
    context: context,
    barrierDismissible: true,
    builder: (dialogContext) => Dialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 48),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 560, maxHeight: 460),
        child: QuickAccessOverlay(
          onDismiss: () => safeDismissRoute(dialogContext),
          onHotkeyDismiss: onHotkeyDismiss,
          onBeforeAutoType: onBeforeAutoType,
          onAutoTypeFailure: onAutoTypeFailure,
        ),
      ),
    ),
  );
}

/// Opens [QuickAccessOverlay] as a compact floating modal dialog.
Future<void> showQuickAccessDialog(
  BuildContext context, {
  VoidCallback? onHotkeyDismiss,
  Future<void> Function()? onBeforeAutoType,
  void Function(String message, {bool isPermissionDenied})? onAutoTypeFailure,
}) {
  return Navigator.of(context).push(
    buildQuickAccessDialogRoute(
      context,
      onHotkeyDismiss: onHotkeyDismiss,
      onBeforeAutoType: onBeforeAutoType,
      onAutoTypeFailure: onAutoTypeFailure,
    ),
  );
}

/// Spotlight-style Quick Access overlay for fuzzy lookup, guarded clipboard copy,
/// live TOTP copy, and Shift+Enter Auto-Type with explicit Wayland degradation fallback.
class QuickAccessOverlay extends ConsumerStatefulWidget {
  const QuickAccessOverlay({
    super.key,
    required this.onDismiss,
    this.onHotkeyDismiss,
    this.onStartDragging,
    this.onBeforeAutoType,
    this.onAutoTypeFailure,
  });

  final VoidCallback onDismiss;
  final VoidCallback? onHotkeyDismiss;
  final VoidCallback? onStartDragging;
  final Future<void> Function()? onBeforeAutoType;
  final void Function(String message, {bool isPermissionDenied})?
      onAutoTypeFailure;

  @override
  ConsumerState<QuickAccessOverlay> createState() => _QuickAccessOverlayState();
}

class _QuickAccessOverlayState extends ConsumerState<QuickAccessOverlay> {
  final _searchController = TextEditingController();
  late final FocusNode _searchFocusNode;
  String _query = '';
  int _selectedIndex = 0;
  bool _busy = false;
  Timer? _toastTimer;
  String? _toastMessage;
  bool _toastIsError = false;
  String? _waylandFallbackMessage;
  VaultItemSummary? _waylandFallbackItem;

  @override
  void initState() {
    super.initState();
    _searchFocusNode = FocusNode(
      debugLabel: 'quick_access_search_focus',
      onKeyEvent: _handleKeyEvent,
    );
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _searchFocusNode.requestFocus();
    });
  }

  @override
  void dispose() {
    _toastTimer?.cancel();
    _searchController.dispose();
    _searchFocusNode.dispose();
    super.dispose();
  }

  void _showToast(String message, {bool isError = false}) {
    _toastTimer?.cancel();
    if (!mounted) return;
    setState(() {
      _toastMessage = message;
      _toastIsError = isError;
    });
    _toastTimer = Timer(const Duration(milliseconds: 2500), () {
      if (!mounted) return;
      setState(() {
        _toastMessage = null;
        _toastIsError = false;
      });
    });
  }

  List<VaultItemSummary> _rankedItems() {
    final items = ref.read(vaultProvider).items;
    return filterAndRankItems(
      items: items,
      filter: VaultFilter(searchQuery: _query),
      sortOrder: ref.read(settingsProvider).vaultSortOrder,
    );
  }

  VaultItemSummary? _currentSelected(List<VaultItemSummary> items) {
    if (items.isEmpty) return null;
    final clamped = _selectedIndex.clamp(0, items.length - 1);
    return items[clamped];
  }

  KeyEventResult _handleDismissKeyEvent(FocusNode node, KeyEvent event) {
    if (event is KeyDownEvent) {
      if (event.logicalKey == LogicalKeyboardKey.escape) {
        widget.onDismiss();
        return KeyEventResult.handled;
      }
      if (matchesHotkeyKeyEvent(
        event,
        ref.read(settingsProvider).globalHotkey,
      )) {
        (widget.onHotkeyDismiss ?? widget.onDismiss)();
        return KeyEventResult.handled;
      }
    }
    return KeyEventResult.ignored;
  }

  KeyEventResult _handleKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent && event is! KeyRepeatEvent) {
      return KeyEventResult.ignored;
    }
    if (event is KeyDownEvent &&
        matchesHotkeyKeyEvent(
          event,
          ref.read(settingsProvider).globalHotkey,
        )) {
      (widget.onHotkeyDismiss ?? widget.onDismiss)();
      return KeyEventResult.handled;
    }
    if (event.logicalKey == LogicalKeyboardKey.escape) {
      widget.onDismiss();
      return KeyEventResult.handled;
    }
    final items = _rankedItems();
    if (event.logicalKey == LogicalKeyboardKey.arrowDown) {
      if (items.isNotEmpty) {
        setState(() {
          _selectedIndex = (_selectedIndex + 1).clamp(0, items.length - 1);
        });
      }
      return KeyEventResult.handled;
    }
    if (event.logicalKey == LogicalKeyboardKey.arrowUp) {
      if (items.isNotEmpty) {
        setState(() {
          _selectedIndex = (_selectedIndex - 1).clamp(0, items.length - 1);
        });
      }
      return KeyEventResult.handled;
    }
    if (event.logicalKey == LogicalKeyboardKey.enter ||
        event.logicalKey == LogicalKeyboardKey.numpadEnter) {
      final selected = _currentSelected(items);
      if (selected != null) {
        final isShift = HardwareKeyboard.instance.isShiftPressed;
        if (isShift && selected.cipherType == CipherType.login) {
          _triggerAutoType(selected);
        } else {
          _copyPassword(selected);
        }
      }
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  Future<void> _copyPassword(VaultItemSummary summary) async {
    if (_busy) return;
    final l10n = AppLocalizations.of(context);
    final collections = ref.read(vaultProvider).collections;
    if (isItemPasswordsHidden(
      organizationId: summary.organizationId,
      collectionIds: summary.collectionIds,
      collections: collections,
    )) {
      _showToast(l10n.passwordsHiddenCopyDisabled, isError: true);
      return;
    }
    final bridge = ref.read(bridgeProvider);
    final vaultNotifier = ref.read(vaultProvider.notifier);
    final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
    setState(() {
      _busy = true;
    });
    try {
      final item = await bridge.getItem(summary.id);
      if (!mounted) return;
      final liveCollections = ref.read(vaultProvider).collections;
      if (isItemPasswordsHidden(
            organizationId: item.organizationId,
            collectionIds: item.collectionIds,
            collections: liveCollections,
          ) ||
          isItemPasswordsHidden(
            organizationId: summary.organizationId,
            collectionIds: summary.collectionIds,
            collections: liveCollections,
          )) {
        setState(() => _busy = false);
        _showToast(l10n.passwordsHiddenCopyDisabled, isError: true);
        return;
      }
      final secret = switch (item.data) {
        LoginData(:final password) => password,
        CardData(:final number) => number,
        SshKeyData(:final privateKey) => privateKey,
        _ => item.notes,
      };
      if (secret == null || secret.isEmpty) {
        setState(() => _busy = false);
        _showToast(l10n.quickAccessNoCopyableSecret(summary.name),
            isError: true);
        return;
      }
      if (!ref.read(sessionProvider).isUnlocked) {
        setState(() => _busy = false);
        return;
      }
      await bridge.copySensitive(
        secret,
        autoClearAfter: clearAfter,
      );
      unawaited(vaultNotifier.recordItemUse(summary.id));
      if (!mounted) return;
      setState(() {
        _busy = false;
        _waylandFallbackMessage = null;
        _waylandFallbackItem = null;
      });
      _showToast(
        l10n.quickAccessCopiedSecret(summary.name, clearAfter.inSeconds),
      );
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _busy = false);
      _showToast(e.message, isError: true);
    }
  }

  Future<void> _copyTotp(VaultItemSummary summary) async {
    if (_busy) return;
    final l10n = AppLocalizations.of(context);
    final collections = ref.read(vaultProvider).collections;
    if (isItemPasswordsHidden(
      organizationId: summary.organizationId,
      collectionIds: summary.collectionIds,
      collections: collections,
    )) {
      _showToast(l10n.passwordsHiddenCopyDisabled, isError: true);
      return;
    }
    final bridge = ref.read(bridgeProvider);
    final vaultNotifier = ref.read(vaultProvider.notifier);
    final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
    setState(() {
      _busy = true;
    });
    try {
      final item = await bridge.getItem(summary.id);
      if (!mounted) return;
      final liveCollections = ref.read(vaultProvider).collections;
      if (isItemPasswordsHidden(
            organizationId: item.organizationId,
            collectionIds: item.collectionIds,
            collections: liveCollections,
          ) ||
          isItemPasswordsHidden(
            organizationId: summary.organizationId,
            collectionIds: summary.collectionIds,
            collections: liveCollections,
          )) {
        setState(() => _busy = false);
        _showToast(l10n.passwordsHiddenCopyDisabled, isError: true);
        return;
      }
      final totpSecret = switch (item.data) {
        LoginData(:final totp) => totp,
        _ => null,
      };
      if (totpSecret == null || totpSecret.isEmpty) {
        setState(() => _busy = false);
        _showToast(l10n.quickAccessNoTotpSecret(summary.name), isError: true);
        return;
      }
      if (!ref.read(sessionProvider).isUnlocked) {
        setState(() => _busy = false);
        return;
      }
      final totp = await bridge.computeTotp(totpSecret);
      if (!mounted) return;
      if (!ref.read(sessionProvider).isUnlocked) {
        setState(() => _busy = false);
        return;
      }
      await bridge.copySensitive(totp.code, autoClearAfter: clearAfter);
      unawaited(vaultNotifier.recordItemUse(summary.id));
      if (!mounted) return;
      setState(() => _busy = false);
      _showToast(l10n.quickAccessCopiedTotp(summary.name, totp.remainingSecs));
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _busy = false);
      _showToast(e.message, isError: true);
    }
  }

  Future<void> _waitForShiftRelease() async {
    const step = Duration(milliseconds: 20);
    var elapsed = Duration.zero;
    const maxWait = Duration(milliseconds: 350);
    while (mounted &&
        HardwareKeyboard.instance.isShiftPressed &&
        elapsed < maxWait) {
      await Future<void>.delayed(step);
      elapsed += step;
    }
  }

  Future<void> _triggerAutoType(VaultItemSummary summary) async {
    if (_busy) return;
    final l10n = AppLocalizations.of(context);
    final collections = ref.read(vaultProvider).collections;
    if (isItemPasswordsHidden(
      organizationId: summary.organizationId,
      collectionIds: summary.collectionIds,
      collections: collections,
    )) {
      _showToast(l10n.passwordsHiddenCopyDisabled, isError: true);
      return;
    }
    final platform = Theme.of(context).platform;
    final autoTypeStatus = ref.read(autoTypeStatusProvider);
    if (!autoTypeStatus.available) {
      final notice = autoTypeStatus.notice ?? '';
      if (autoTypeStatus.session.toLowerCase() == 'wayland') {
        setState(() {
          _waylandFallbackMessage =
              PlatformCopy.waylandAutoTypeHint(platform, l10n, notice) ??
                  notice;
          _waylandFallbackItem = summary;
        });
      } else {
        _showToast(
          notice.isNotEmpty ? notice : l10n.quickAccessAutoTypeLoginOnly,
          isError: true,
        );
      }
      return;
    }

    setState(() {
      _busy = true;
      _waylandFallbackMessage = null;
      _waylandFallbackItem = null;
    });
    final bridge = ref.read(bridgeProvider);
    final vaultNotifier = ref.read(vaultProvider.notifier);
    final container = ProviderScope.containerOf(context, listen: false);
    final beforeAutoType = widget.onBeforeAutoType;
    final onAutoTypeFailure = widget.onAutoTypeFailure;
    try {
      final item = await bridge.getItem(summary.id);
      if (!mounted) return;
      final liveCollections = ref.read(vaultProvider).collections;
      if (isItemPasswordsHidden(
            organizationId: item.organizationId,
            collectionIds: item.collectionIds,
            collections: liveCollections,
          ) ||
          isItemPasswordsHidden(
            organizationId: summary.organizationId,
            collectionIds: summary.collectionIds,
            collections: liveCollections,
          )) {
        setState(() => _busy = false);
        _showToast(l10n.passwordsHiddenCopyDisabled, isError: true);
        return;
      }
      final login = item.data;
      if (login is! LoginData) {
        setState(() => _busy = false);
        _showToast(l10n.quickAccessAutoTypeLoginOnly, isError: true);
        return;
      }
      await _waitForShiftRelease();
      if (!mounted) return;
      if (!container.read(sessionProvider).isUnlocked) {
        setState(() => _busy = false);
        return;
      }
      if (beforeAutoType != null) {
        await beforeAutoType();
      }
      if (!container.read(sessionProvider).isUnlocked) {
        if (mounted) {
          setState(() => _busy = false);
        }
        return;
      }
      final postVault = container.read(vaultProvider);
      final liveSummary = postVault.items
          .where((entry) => entry.id == summary.id)
          .firstOrNull;
      if (liveSummary == null || liveSummary.isTrashed || item.isTrashed) {
        if (mounted) {
          setState(() => _busy = false);
        }
        return;
      }
      final postSafety = VaultItemSafety.evaluate(
        item,
        postVault.collections,
        summary: liveSummary,
      );
      if (postSafety.isPasswordsHidden ||
          isItemPasswordsHidden(
            organizationId: summary.organizationId,
            collectionIds: summary.collectionIds,
            collections: postVault.collections,
          )) {
        if (mounted) {
          setState(() => _busy = false);
          _showToast(l10n.passwordsHiddenCopyDisabled, isError: true);
        }
        return;
      }
      await bridge.autoType(
        username: login.username ?? '',
        password: login.password ?? '',
        submit: false,
      );
      unawaited(vaultNotifier.recordItemUse(summary.id));
      if (!mounted) return;
      setState(() => _busy = false);
      _showToast(l10n.quickAccessAutoTyped(summary.name));
    } on AutoTypeError catch (e) {
      final isPerm = e.code == AutoTypeErrorCode.permissionDenied;
      if (!mounted) {
        final msg = e.code == AutoTypeErrorCode.waylandRestricted
            ? (PlatformCopy.waylandAutoTypeHint(platform, l10n, e.message) ??
                e.message)
            : e.message;
        onAutoTypeFailure?.call(msg, isPermissionDenied: isPerm);
        return;
      }
      if (e.code == AutoTypeErrorCode.waylandRestricted) {
        setState(() {
          _busy = false;
          _waylandFallbackMessage =
              PlatformCopy.waylandAutoTypeHint(platform, l10n, e.message) ??
                  e.message;
          _waylandFallbackItem = summary;
        });
      } else {
        setState(() => _busy = false);
        _showToast(e.message, isError: true);
        if (isPerm && Platform.isMacOS) {
          onAutoTypeFailure?.call(e.message, isPermissionDenied: true);
        }
      }
    } on FreshWardenException catch (e) {
      final lowerMsg = e.message.toLowerCase();
      final isWayland = e.code == FreshWardenErrorCode.platformUnavailable &&
          lowerMsg.contains('wayland');
      final isPerm = lowerMsg.contains('accessibility') ||
          lowerMsg.contains('permissiondenied') ||
          lowerMsg.contains('not authorized to send apple events');
      if (!mounted) {
        final msg = isWayland
            ? (PlatformCopy.waylandAutoTypeHint(platform, l10n, e.message) ??
                e.message)
            : e.message;
        onAutoTypeFailure?.call(msg, isPermissionDenied: isPerm);
        return;
      }
      if (isWayland) {
        setState(() {
          _busy = false;
          _waylandFallbackMessage =
              PlatformCopy.waylandAutoTypeHint(platform, l10n, e.message) ??
                  e.message;
          _waylandFallbackItem = summary;
        });
      } else {
        setState(() => _busy = false);
        _showToast(e.message, isError: true);
        if (isPerm && Platform.isMacOS) {
          onAutoTypeFailure?.call(e.message, isPermissionDenied: true);
        }
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final isUnlocked = ref.watch(sessionProvider.select((s) => s.isUnlocked));
    final scheme = Theme.of(context).colorScheme;

    if (!isUnlocked) {
      return CallbackShortcuts(
        bindings: {
          const SingleActivator(LogicalKeyboardKey.escape): widget.onDismiss,
        },
        child: Focus(
          autofocus: true,
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(Icons.lock_outline, size: 36, color: scheme.primary),
                const SizedBox(height: 12),
                Text(
                  l10n.quickAccessLockedMessage,
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.bodyMedium,
                ),
                const SizedBox(height: 16),
                TextButton(
                  onPressed: widget.onDismiss,
                  child: Text(l10n.closeEsc),
                ),
              ],
            ),
          ),
        ),
      );
    }

    final vaultItems = ref.watch(vaultProvider.select((v) => v.items));
    final sortOrder =
        ref.watch(settingsProvider.select((s) => s.vaultSortOrder));
    final items = filterAndRankItems(
      items: vaultItems,
      filter: VaultFilter(searchQuery: _query),
      sortOrder: sortOrder,
    );
    final selected = _currentSelected(items);

    return Focus(
      skipTraversal: true,
      onKeyEvent: _handleDismissKeyEvent,
      child: Material(
        color: scheme.surface,
        borderRadius: BorderRadius.circular(10),
        child: Stack(
        children: [
          Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    if (widget.onStartDragging != null)
                      GestureDetector(
                        behavior: HitTestBehavior.translucent,
                        onPanStart: (_) => widget.onStartDragging!(),
                        child: Padding(
                          padding: const EdgeInsets.only(right: 6),
                          child: Icon(
                            Icons.drag_indicator,
                            size: 18,
                            color: scheme.onSurfaceVariant,
                          ),
                        ),
                      ),
                    Expanded(
                      child: TextField(
                        key: const Key('quick_access_search_field'),
                        controller: _searchController,
                        focusNode: _searchFocusNode,
                        decoration: InputDecoration(
                          hintText: l10n.quickAccessSearchHint,
                          prefixIcon: const Icon(Icons.bolt_outlined, size: 18),
                        ),
                        onChanged: (value) {
                          setState(() {
                            _query = value;
                            _selectedIndex = 0;
                            _waylandFallbackMessage = null;
                            _waylandFallbackItem = null;
                          });
                        },
                      ),
                    ),
                    const SizedBox(width: 8),
                    IconButton(
                      key: const Key('quick_access_close_button'),
                      tooltip: l10n.closeEsc,
                      onPressed: widget.onDismiss,
                      icon: const Icon(Icons.close, size: 18),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                GestureDetector(
                  behavior: HitTestBehavior.translucent,
                  onPanStart: widget.onStartDragging != null
                      ? (_) => widget.onStartDragging!()
                      : null,
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 2),
                    child: Text(
                      l10n.quickAccessShortcutsHint,
                      style: Theme.of(context).textTheme.labelSmall?.copyWith(
                            color: scheme.onSurfaceVariant,
                          ),
                    ),
                  ),
                ),
                if (_waylandFallbackMessage != null &&
                    _waylandFallbackItem != null) ...[
                  const SizedBox(height: 8),
                  Container(
                    key: const Key('wayland_autotype_degradation_banner'),
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: scheme.tertiaryContainer,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: scheme.tertiary),
                    ),
                    child: Row(
                      children: [
                        Icon(
                          Icons.warning_amber_rounded,
                          size: 18,
                          color: scheme.onTertiaryContainer,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            _waylandFallbackMessage!,
                            style:
                                Theme.of(context).textTheme.bodySmall?.copyWith(
                                      color: scheme.onTertiaryContainer,
                                    ),
                          ),
                        ),
                        const SizedBox(width: 8),
                        FilledButton.tonalIcon(
                          key: const Key('quick_access_copy_fallback_button'),
                          onPressed: () =>
                              _copyPassword(_waylandFallbackItem!),
                          icon: const Icon(Icons.copy, size: 14),
                          label: Text(l10n.copyPassword),
                        ),
                      ],
                    ),
                  ),
                ],
                const SizedBox(height: 8),
                const Divider(height: 1),
                Expanded(
                  child: items.isEmpty
                      ? Center(
                          child: Text(
                            l10n.noMatchingVaultItems,
                            style: Theme.of(context)
                                .textTheme
                                .bodyMedium
                                ?.copyWith(
                                  color: scheme.onSurfaceVariant,
                                ),
                          ),
                        )
                      : ListView.builder(
                          prototypeItem: const ListTile(
                            dense: true,
                            title: Text(''),
                            subtitle: Text(''),
                          ),
                          itemCount: items.length,
                          itemBuilder: (context, index) {
                            final item = items[index];
                            final isSelected = selected?.id == item.id;
                            return ListTile(
                              key: Key('quick_access_item_${item.id}'),
                              dense: true,
                              selected: isSelected,
                              selectedTileColor: scheme.primaryContainer
                                  .withValues(alpha: 0.45),
                              leading: Icon(
                                cipherTypeIcon(item.cipherType),
                                size: 18,
                              ),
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
                              trailing: isSelected
                                  ? const Icon(Icons.keyboard_return, size: 14)
                                  : null,
                              onTap: () =>
                                  setState(() => _selectedIndex = index),
                            );
                          },
                        ),
                ),
                if (selected != null) ...[
                  const Divider(height: 1),
                  Padding(
                    padding: const EdgeInsets.only(top: 8),
                    child: Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      children: [
                        FilledButton.icon(
                          key: const Key('quick_access_copy_password_button'),
                          onPressed:
                              _busy ? null : () => _copyPassword(selected),
                          icon: const Icon(Icons.copy, size: 16),
                          label: Text(l10n.copySecret),
                        ),
                        if (selected.hasTotp)
                          OutlinedButton.icon(
                            key: const Key('quick_access_copy_totp_button'),
                            onPressed: _busy ? null : () => _copyTotp(selected),
                            icon: const Icon(Icons.timer_outlined, size: 16),
                            label: Text(l10n.copyTotpShort),
                          ),
                        if (selected.cipherType == CipherType.login)
                          Tooltip(
                            message: 'Shift+Enter',
                            child: OutlinedButton.icon(
                              key: const Key('quick_access_autotype_button'),
                              onPressed: _busy
                                  ? null
                                  : () => _triggerAutoType(selected),
                              icon: const Icon(
                                Icons.keyboard_outlined,
                                size: 16,
                              ),
                              label: Text(l10n.autoTypeAction),
                            ),
                          ),
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
          if (_toastMessage != null)
            Positioned(
              left: 16,
              right: 16,
              bottom: 12,
              child: IgnorePointer(
                child: Material(
                  elevation: 4,
                  borderRadius: BorderRadius.circular(8),
                  color: _toastIsError
                      ? scheme.errorContainer
                      : scheme.inverseSurface,
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 8,
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Icon(
                          _toastIsError
                              ? Icons.error_outline
                              : Icons.check_circle_outline,
                          size: 16,
                          color: _toastIsError
                              ? scheme.onErrorContainer
                              : scheme.onInverseSurface,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            _toastMessage!,
                            key: const Key('quick_access_status_message'),
                            style:
                                Theme.of(context).textTheme.bodySmall?.copyWith(
                                      color: _toastIsError
                                          ? scheme.onErrorContainer
                                          : scheme.onInverseSurface,
                                    ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
        ],
      ),
    ),
    );
  }
}
