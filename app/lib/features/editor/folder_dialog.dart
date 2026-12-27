import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../desktop/approval_dialog_scaffold.dart';

/// Modal dialog for creating or renaming a vault folder.
class FolderDialog extends ConsumerStatefulWidget {
  const FolderDialog({
    super.key,
    this.folder,
  });

  /// When `null`, creates a new folder; otherwise renames this folder.
  final FolderDto? folder;

  @override
  ConsumerState<FolderDialog> createState() => _FolderDialogState();
}

class _FolderDialogState extends ConsumerState<FolderDialog> {
  late final TextEditingController _nameController;
  bool _isSaving = false;
  String? _error;

  bool get _isEditing => widget.folder != null;

  @override
  void initState() {
    super.initState();
    _nameController = TextEditingController(text: widget.folder?.name ?? '');
  }

  @override
  void dispose() {
    _nameController.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_isSaving) return;
    final l10n = AppLocalizations.of(context);
    final session = ref.read(sessionProvider);
    if (!session.isUnlocked) return;
    if (!session.online) {
      setState(() => _error = l10n.folderOfflineError);
      return;
    }

    final trimmed = _nameController.text.trim();
    if (trimmed.isEmpty) {
      setState(() => _error = l10n.folderNameEmptyError);
      return;
    }

    setState(() {
      _isSaving = true;
      _error = null;
    });

    try {
      final notifier = ref.read(vaultProvider.notifier);
      final FolderDto result;
      if (_isEditing) {
        result = await notifier.updateFolder(widget.folder!.id, trimmed);
      } else {
        result = await notifier.createFolder(trimmed);
      }
      if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
      safeDismissRoute(context, result);
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() {
        _isSaving = false;
        _error = e.message;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final online = ref.watch(sessionProvider.select((s) => s.online));

    return AlertDialog(
      title: Text(
        _isEditing ? l10n.folderDialogRenameTitle : l10n.folderDialogNewTitle,
      ),
      content: SizedBox(
        width: 360,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (!online) ...[
              Text(
                l10n.folderOfflineNotice,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: Theme.of(context).colorScheme.error,
                    ),
              ),
              const SizedBox(height: 8),
            ],
            TextField(
              key: const Key('folder_name_field'),
              controller: _nameController,
              autofocus: true,
              enabled: online && !_isSaving,
              decoration: InputDecoration(
                labelText: l10n.folderNameLabel,
                errorText: _error,
              ),
              onSubmitted: (_) => _submit(),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          key: const Key('folder_cancel_button'),
          onPressed: _isSaving ? null : () => Navigator.of(context).pop(),
          child: Text(l10n.cancel),
        ),
        FilledButton(
          key: const Key('folder_save_button'),
          onPressed: online && !_isSaving ? _submit : null,
          child: Text(_isEditing ? l10n.save : l10n.create),
        ),
      ],
    );
  }
}

/// Shows a confirmation dialog before deleting [folder].
Future<bool> confirmDeleteFolderDialog(
  BuildContext context,
  FolderDto folder,
) async {
  final l10n = AppLocalizations.of(context);
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      key: const Key('folder_delete_confirm_dialog'),
      title: Text(l10n.folderDialogDeleteTitle),
      content: Text(l10n.deleteFolderConfirmBody(folder.name)),
      actions: [
        TextButton(
          key: const Key('folder_delete_cancel_button'),
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(l10n.cancel),
        ),
        FilledButton(
          key: const Key('folder_delete_confirm_button'),
          style: FilledButton.styleFrom(
            backgroundColor: Theme.of(dialogContext).colorScheme.error,
            foregroundColor: Theme.of(dialogContext).colorScheme.onError,
          ),
          onPressed: () => Navigator.of(dialogContext).pop(true),
          child: Text(l10n.delete),
        ),
      ],
    ),
  );
  return confirmed ?? false;
}
