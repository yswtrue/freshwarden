import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../state/providers.dart';
import '../vault/sidebar_nav.dart';

/// File payload returned by an injected attachment picker callback.
class PickedAttachmentFile {
  const PickedAttachmentFile({
    required this.fileName,
    required this.bytes,
  });

  final String fileName;
  final List<int> bytes;
}

/// Callback invoked when the user chooses a local file to encrypt & upload.
typedef PickAttachmentFile = Future<PickedAttachmentFile?> Function();

/// Callback invoked when the user saves decrypted attachment bytes locally.
typedef SaveAttachmentFile = Future<bool> Function(
  String fileName,
  List<int> bytes,
);

/// Displays item attachments with encrypted download and guarded upload controls.
class AttachmentsSection extends ConsumerStatefulWidget {
  const AttachmentsSection({
    super.key,
    required this.item,
    required this.canUpload,
    this.pickAttachmentFile,
    this.saveAttachmentFile,
  });

  final VaultItem item;
  final bool canUpload;
  final PickAttachmentFile? pickAttachmentFile;
  final SaveAttachmentFile? saveAttachmentFile;

  @override
  ConsumerState<AttachmentsSection> createState() => _AttachmentsSectionState();
}

class _AttachmentsSectionState extends ConsumerState<AttachmentsSection> {
  bool _isBusy = false;

  void _showMessage(String message) {
    if (!mounted) return;
    final messenger = ScaffoldMessenger.maybeOf(context);
    messenger?.hideCurrentSnackBar();
    messenger?.showSnackBar(SnackBar(content: Text(message)));
  }

  Future<PickedAttachmentFile?> _promptLocalFileToUpload() async {
    final pathController = TextEditingController();
    final path = await showDialog<String>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Upload Attachment'),
        content: TextField(
          key: const Key('attachment_path_field'),
          controller: pathController,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'Local file path',
            hintText: '/path/to/file',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () =>
                Navigator.of(dialogContext).pop(pathController.text.trim()),
            child: const Text('Upload'),
          ),
        ],
      ),
    );
    pathController.dispose();
    if (path == null || path.isEmpty) return null;

    try {
      final file = File(path);
      final bytes = await file.readAsBytes();
      final fileName = file.uri.pathSegments.isNotEmpty
          ? file.uri.pathSegments.last
          : path;
      return PickedAttachmentFile(fileName: fileName, bytes: bytes);
    } on IOException catch (e) {
      _showMessage('Failed to read file: ${e.toString()}');
      return null;
    }
  }

  Future<bool> _promptLocalSavePath(String fileName, List<int> bytes) async {
    final pathController = TextEditingController(text: fileName);
    final path = await showDialog<String>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Save Attachment'),
        content: TextField(
          key: const Key('attachment_save_path_field'),
          controller: pathController,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'Destination file path',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () =>
                Navigator.of(dialogContext).pop(pathController.text.trim()),
            child: const Text('Save'),
          ),
        ],
      ),
    );
    pathController.dispose();
    if (path == null || path.isEmpty) return false;

    try {
      await File(path).writeAsBytes(bytes, flush: true);
      return true;
    } on IOException catch (e) {
      _showMessage('Failed to save attachment: ${e.toString()}');
      return false;
    }
  }

  Future<void> _handleUpload() async {
    if (!widget.canUpload || _isBusy) return;
    if (!ref.read(sessionProvider).online || !widget.item.canEdit) {
      _showMessage('Attachment upload is disabled in the current state.');
      return;
    }

    final picker = widget.pickAttachmentFile ?? _promptLocalFileToUpload;
    final picked = await picker();
    if (picked == null || !mounted) return;

    setState(() => _isBusy = true);
    try {
      await ref.read(bridgeProvider).uploadAttachment(
            cipherId: widget.item.id,
            fileName: picked.fileName,
            bytes: picked.bytes,
          );
      await ref.read(vaultProvider.notifier).loadAll();
      _showMessage('Uploaded "${picked.fileName}".');
    } on FreshWardenException catch (e) {
      _showMessage(e.message);
    } finally {
      if (mounted) {
        setState(() => _isBusy = false);
      }
    }
  }

  Future<void> _handleDownload(AttachmentMeta att) async {
    if (_isBusy) return;
    setState(() => _isBusy = true);
    try {
      final bytes = await ref.read(bridgeProvider).downloadAttachment(
            cipherId: widget.item.id,
            attachmentId: att.id,
          );
      if (!mounted) return;
      final saver = widget.saveAttachmentFile ?? _promptLocalSavePath;
      final saved = await saver(att.fileName, bytes);
      if (saved) {
        _showMessage('Saved "${att.fileName}" (${bytes.length} bytes).');
      }
    } on FreshWardenException catch (e) {
      _showMessage(e.message);
    } finally {
      if (mounted) {
        setState(() => _isBusy = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final attachments = widget.item.attachments;

    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 8,
              runSpacing: 8,
              children: [
                Text(
                  'Attachments',
                  style: Theme.of(context).textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                ),
                OutlinedButton.icon(
                  key: const Key('attachment_upload_button'),
                  onPressed: widget.canUpload && !_isBusy ? _handleUpload : null,
                  icon: const Icon(Icons.upload_file_outlined, size: 16),
                  label: const Text('Upload'),
                ),
              ],
            ),
            const SizedBox(height: 8),
            if (attachments.isEmpty)
              Text(
                'No attachments.',
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: scheme.onSurfaceVariant,
                    ),
              )
            else
              for (final att in attachments)
                ListTile(
                  key: Key('attachment_row_${att.id}'),
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  leading: const Icon(Icons.attach_file, size: 18),
                  title: Text(att.fileName),
                  subtitle: att.size != null ? Text('${att.size} bytes') : null,
                  trailing: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      EncryptionProfileBadge(profile: att.profile),
                      const SizedBox(width: 4),
                      IconButton(
                        key: Key('attachment_download_${att.id}'),
                        tooltip: 'Download ${att.fileName}',
                        onPressed: _isBusy ? null : () => _handleDownload(att),
                        icon: const Icon(Icons.download_outlined, size: 18),
                      ),
                    ],
                  ),
                ),
          ],
        ),
      ),
    );
  }
}
