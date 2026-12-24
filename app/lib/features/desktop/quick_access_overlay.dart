import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../l10n/platform_copy.dart';
import '../../state/providers.dart';
import '../../state/vault_notifier.dart';
import '../vault/item_list_pane.dart';
import '../vault/sidebar_nav.dart';

/// Opens [QuickAccessOverlay] as a compact floating modal dialog.
Future<void> showQuickAccessDialog(BuildContext context) {
  return showDialog<void>(
    context: context,
    barrierDismissible: true,
    builder: (dialogContext) => Dialog(
      insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 48),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 560, maxHeight: 460),
        child: QuickAccessOverlay(
          onDismiss: () => Navigator.of(dialogContext).pop(),
        ),
      ),
    ),
  );
}

/// Spotlight-style Quick Access overlay for fuzzy lookup, guarded clipboard copy,
/// live TOTP copy, and Auto-Type with explicit Wayland degradation fallback.
class QuickAccessOverlay extends ConsumerStatefulWidget {
  const QuickAccessOverlay({
    super.key,
    required this.onDismiss,
  });

  final VoidCallback onDismiss;

  @override
  ConsumerState<QuickAccessOverlay> createState() => _QuickAccessOverlayState();
}

class _QuickAccessOverlayState extends ConsumerState<QuickAccessOverlay> {
  final _searchController = TextEditingController();
  late final FocusNode _searchFocusNode;
  String _query = '';
  int _selectedIndex = 0;
  bool _enterTriggersAutoType = false;
  bool _busy = false;
  String? _statusMessage;
  String? _waylandFallbackMessage;
  VaultItemSummary? _waylandFallbackItem;
  String? _errorMessage;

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
    _searchController.dispose();
    _searchFocusNode.dispose();
    super.dispose();
  }

  List<VaultItemSummary> _rankedItems() {
    final vault = ref.read(vaultProvider);
    return filterAndRankVaultItems(
      vault.copyWith(filter: VaultFilter(searchQuery: _query)),
    );
  }

  VaultItemSummary? _currentSelected(List<VaultItemSummary> items) {
    if (items.isEmpty) return null;
    final clamped = _selectedIndex.clamp(0, items.length - 1);
    return items[clamped];
  }

  KeyEventResult _handleKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent && event is! KeyRepeatEvent) {
      return KeyEventResult.ignored;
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
        final forceAutoType = _enterTriggersAutoType ||
            HardwareKeyboard.instance.isShiftPressed;
        if (forceAutoType && selected.cipherType == CipherType.login) {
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
    setState(() {
      _busy = true;
      _errorMessage = null;
    });
    try {
      final item = await ref.read(bridgeProvider).getItem(summary.id);
      final secret = switch (item.data) {
        LoginData(:final password) => password,
        CardData(:final number) => number,
        SshKeyData(:final privateKey) => privateKey,
        _ => item.notes,
      };
      if (secret == null || secret.isEmpty) {
        if (!mounted) return;
        setState(() {
          _busy = false;
          _errorMessage = 'No copyable secret stored on "${summary.name}".';
        });
        return;
      }
      final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
      await ref.read(bridgeProvider).copySensitive(
            secret,
            autoClearAfter: clearAfter,
          );
      if (!mounted) return;
      setState(() {
        _busy = false;
        _waylandFallbackMessage = null;
        _waylandFallbackItem = null;
        _statusMessage =
            'Copied secret for "${summary.name}" (clears in ${clearAfter.inSeconds}s).';
      });
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _errorMessage = e.message;
      });
    }
  }

  Future<void> _copyTotp(VaultItemSummary summary) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _errorMessage = null;
    });
    try {
      final bridge = ref.read(bridgeProvider);
      final item = await bridge.getItem(summary.id);
      final totpSecret = switch (item.data) {
        LoginData(:final totp) => totp,
        _ => null,
      };
      if (totpSecret == null || totpSecret.isEmpty) {
        if (!mounted) return;
        setState(() {
          _busy = false;
          _errorMessage = 'No TOTP secret configured for "${summary.name}".';
        });
        return;
      }
      final totp = await bridge.computeTotp(totpSecret);
      final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
      await bridge.copySensitive(totp.code, autoClearAfter: clearAfter);
      if (!mounted) return;
      setState(() {
        _busy = false;
        _statusMessage =
            'Copied TOTP for "${summary.name}" (${totp.remainingSecs}s left).';
      });
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _errorMessage = e.message;
      });
    }
  }

  Future<void> _triggerAutoType(VaultItemSummary summary) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _errorMessage = null;
      _waylandFallbackMessage = null;
      _waylandFallbackItem = null;
    });
    try {
      final bridge = ref.read(bridgeProvider);
      final item = await bridge.getItem(summary.id);
      final login = item.data;
      if (login is! LoginData) {
        if (!mounted) return;
        setState(() {
          _busy = false;
          _errorMessage = 'Auto-Type is supported only for Login items.';
        });
        return;
      }
      await bridge.autoType(
        username: login.username ?? '',
        password: login.password ?? '',
        submit: false,
      );
      if (!mounted) return;
      setState(() {
        _busy = false;
        _statusMessage = 'Auto-Typed credentials for "${summary.name}".';
      });
    } on AutoTypeError catch (e) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context);
      final platform = Theme.of(context).platform;
      if (e.code == AutoTypeErrorCode.waylandRestricted) {
        setState(() {
          _busy = false;
          _waylandFallbackMessage =
              PlatformCopy.waylandAutoTypeHint(platform, l10n, e.message) ??
                  e.message;
          _waylandFallbackItem = summary;
        });
      } else {
        setState(() {
          _busy = false;
          _errorMessage = e.message;
        });
      }
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      final l10n = AppLocalizations.of(context);
      final platform = Theme.of(context).platform;
      final isWayland = e.code == FreshWardenErrorCode.platformUnavailable &&
          e.message.toLowerCase().contains('wayland');
      if (isWayland) {
        setState(() {
          _busy = false;
          _waylandFallbackMessage =
              PlatformCopy.waylandAutoTypeHint(platform, l10n, e.message) ??
                  e.message;
          _waylandFallbackItem = summary;
        });
      } else {
        setState(() {
          _busy = false;
          _errorMessage = e.message;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final session = ref.watch(sessionProvider);
    final vault = ref.watch(vaultProvider);
    final scheme = Theme.of(context).colorScheme;

    if (!session.isUnlocked) {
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
                  'Vault is locked. Unlock FreshWarden to use Quick Access.',
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.bodyMedium,
                ),
                const SizedBox(height: 16),
                TextButton(
                  onPressed: widget.onDismiss,
                  child: const Text('Close (Esc)'),
                ),
              ],
            ),
          ),
        ),
      );
    }

    final items = filterAndRankVaultItems(
      vault.copyWith(filter: VaultFilter(searchQuery: _query)),
    );
    final selected = _currentSelected(items);

    return Material(
      color: scheme.surface,
      borderRadius: BorderRadius.circular(10),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('quick_access_search_field'),
                    controller: _searchController,
                    focusNode: _searchFocusNode,
                    decoration: const InputDecoration(
                      hintText: 'Quick Access — fuzzy search vault (Esc to hide)',
                      prefixIcon: Icon(Icons.bolt_outlined, size: 18),
                    ),
                    onChanged: (value) {
                      setState(() {
                        _query = value;
                        _selectedIndex = 0;
                        _waylandFallbackMessage = null;
                        _waylandFallbackItem = null;
                        _errorMessage = null;
                      });
                    },
                  ),
                ),
                const SizedBox(width: 8),
                IconButton(
                  key: const Key('quick_access_close_button'),
                  tooltip: 'Close (Esc)',
                  onPressed: widget.onDismiss,
                  icon: const Icon(Icons.close, size: 18),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Row(
              children: [
                Text(
                  'Enter: ${_enterTriggersAutoType ? 'Auto-Type' : 'Copy secret'}  •  Esc: Hide',
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                ),
                const Spacer(),
                FilterChip(
                  label: const Text('Enter → Auto-Type'),
                  selected: _enterTriggersAutoType,
                  onSelected: (value) =>
                      setState(() => _enterTriggersAutoType = value),
                  visualDensity: VisualDensity.compact,
                ),
              ],
            ),
            if (_waylandFallbackMessage != null && _waylandFallbackItem != null) ...[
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
                        style: Theme.of(context).textTheme.bodySmall?.copyWith(
                              color: scheme.onTertiaryContainer,
                            ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    FilledButton.tonalIcon(
                      key: const Key('quick_access_copy_fallback_button'),
                      onPressed: () => _copyPassword(_waylandFallbackItem!),
                      icon: const Icon(Icons.copy, size: 14),
                      label: const Text('Copy Password'),
                    ),
                  ],
                ),
              ),
            ],
            if (_errorMessage != null) ...[
              const SizedBox(height: 8),
              Text(
                _errorMessage!,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: scheme.error,
                    ),
              ),
            ],
            if (_statusMessage != null) ...[
              const SizedBox(height: 6),
              Text(
                _statusMessage!,
                key: const Key('quick_access_status_message'),
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: scheme.primary,
                    ),
              ),
            ],
            const SizedBox(height: 8),
            const Divider(height: 1),
            Expanded(
              child: items.isEmpty
                  ? Center(
                      child: Text(
                        'No matching vault items.',
                        style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                              color: scheme.onSurfaceVariant,
                            ),
                      ),
                    )
                  : ListView.builder(
                      itemCount: items.length,
                      itemBuilder: (context, index) {
                        final item = items[index];
                        final isSelected = selected?.id == item.id;
                        return ListTile(
                          key: Key('quick_access_item_${item.id}'),
                          dense: true,
                          selected: isSelected,
                          selectedTileColor:
                              scheme.primaryContainer.withValues(alpha: 0.45),
                          leading: Icon(cipherTypeIcon(item.cipherType), size: 18),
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
                          onTap: () => setState(() => _selectedIndex = index),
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
                      onPressed: _busy ? null : () => _copyPassword(selected),
                      icon: const Icon(Icons.copy, size: 16),
                      label: const Text('Copy Secret'),
                    ),
                    if (selected.hasTotp)
                      OutlinedButton.icon(
                        key: const Key('quick_access_copy_totp_button'),
                        onPressed: _busy ? null : () => _copyTotp(selected),
                        icon: const Icon(Icons.timer_outlined, size: 16),
                        label: const Text('Copy TOTP'),
                      ),
                    if (selected.cipherType == CipherType.login)
                      OutlinedButton.icon(
                        key: const Key('quick_access_autotype_button'),
                        onPressed: _busy ? null : () => _triggerAutoType(selected),
                        icon: const Icon(Icons.keyboard_outlined, size: 16),
                        label: const Text('Auto-Type'),
                      ),
                  ],
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
