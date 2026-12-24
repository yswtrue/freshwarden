import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../state/providers.dart';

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
    final online = ref.read(sessionProvider).online;
    if (!online) {
      setState(() => _error = 'Folder changes are disabled in offline mode.');
      return;
    }

    final trimmed = _nameController.text.trim();
    if (trimmed.isEmpty) {
      setState(() => _error = 'Folder name cannot be empty.');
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
      if (!mounted) return;
      Navigator.of(context).pop(result);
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
    final online = ref.watch(sessionProvider).online;

    return AlertDialog(
      title: Text(_isEditing ? 'Rename Folder' : 'New Folder'),
      content: SizedBox(
        width: 360,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (!online) ...[
              Text(
                'Offline read-only mode: folder edits are disabled.',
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
                labelText: 'Folder Name',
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
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('folder_save_button'),
          onPressed: online && !_isSaving ? _submit : null,
          child: Text(_isEditing ? 'Save' : 'Create'),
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
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      key: const Key('folder_delete_confirm_dialog'),
      title: const Text('Delete Folder'),
      content: Text(
        'Delete folder "${folder.name}"? Items inside will be moved to "No folder".',
      ),
      actions: [
        TextButton(
          key: const Key('folder_delete_cancel_button'),
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('folder_delete_confirm_button'),
          style: FilledButton.styleFrom(
            backgroundColor: Theme.of(dialogContext).colorScheme.error,
            foregroundColor: Theme.of(dialogContext).colorScheme.onError,
          ),
          onPressed: () => Navigator.of(dialogContext).pop(true),
          child: const Text('Delete'),
        ),
      ],
    ),
  );
  return confirmed ?? false;
}
