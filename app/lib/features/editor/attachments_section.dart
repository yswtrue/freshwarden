import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../vault/sidebar_nav.dart';

/// Maximum encrypted attachment upload size matching `fw-agent` limits (10 MiB).
const int maxAttachmentSizeBytes = 10 * 1024 * 1024;

/// Sanitizes a remote or user-supplied attachment filename into a safe basename.
///
/// Strips null bytes, splits on `/` and `\`, takes the final non-empty segment,
/// and falls back to `'attachment'` for empty, `.`, or `..` names.
String sanitizeAttachmentFileName(String raw) {
  final withoutNulls = raw.replaceAll('\x00', '');
  final segments = withoutNulls
      .split(RegExp(r'[/\\]'))
      .map((s) => s.trim())
      .where((s) => s.isNotEmpty)
      .toList(growable: false);
  if (segments.isEmpty) {
    return 'attachment';
  }
  final last = segments.last;
  if (last == '.' || last == '..') {
    return 'attachment';
  }
  return last;
}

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

class _PathPromptDialog extends StatefulWidget {
  const _PathPromptDialog({
    required this.title,
    required this.fieldKey,
    required this.labelText,
    required this.confirmLabel,
    this.hintText,
    this.initialValue = '',
  });

  final String title;
  final Key fieldKey;
  final String labelText;
  final String confirmLabel;
  final String? hintText;
  final String initialValue;

  @override
  State<_PathPromptDialog> createState() => _PathPromptDialogState();
}

class _PathPromptDialogState extends State<_PathPromptDialog> {
  late final TextEditingController _controller;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(text: widget.initialValue);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _submit() {
    Navigator.of(context).pop(_controller.text.trim());
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(widget.title),
      content: TextField(
        key: widget.fieldKey,
        controller: _controller,
        autofocus: true,
        decoration: InputDecoration(
          labelText: widget.labelText,
          hintText: widget.hintText,
        ),
        onSubmitted: (_) => _submit(),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(AppLocalizations.of(context).cancel),
        ),
        FilledButton(
          onPressed: _submit,
          child: Text(widget.confirmLabel),
        ),
      ],
    );
  }
}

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

  bool _canUploadLive() {
    if (!widget.canUpload) return false;
    final session = ref.read(sessionProvider);
    if (!session.isUnlocked || !session.online) return false;
    if (!widget.item.canEdit || widget.item.isTrashed) return false;
    final vault = ref.read(vaultProvider);
    final summary =
        vault.items.where((i) => i.id == widget.item.id).firstOrNull;
    final orgId = summary?.organizationId ?? widget.item.organizationId;
    final colIds = (summary != null && summary.collectionIds.isNotEmpty)
        ? summary.collectionIds
        : widget.item.collectionIds;
    if (isOrgItemReadOnly(
      organizationId: orgId,
      collectionIds: colIds,
      collections: vault.collections,
    )) {
      return false;
    }
    if (isItemPasswordsHidden(
      organizationId: orgId,
      collectionIds: colIds,
      collections: vault.collections,
    )) {
      return false;
    }
    if (summary != null &&
        (summary.isTrashed ||
            summary.readOnly ||
            summary.signature == SignatureStatus.invalid)) {
      return false;
    }
    return true;
  }

  Future<PickedAttachmentFile?> _promptLocalFileToUpload() async {
    final l10n = AppLocalizations.of(context);
    final path = await showDialog<String>(
      context: context,
      builder: (_) => _PathPromptDialog(
        title: l10n.uploadAttachmentTitle,
        fieldKey: const Key('attachment_path_field'),
        labelText: l10n.localFilePathLabel,
        hintText: '/path/to/file',
        confirmLabel: l10n.upload,
      ),
    );
    if (!mounted || !ref.read(sessionProvider).isUnlocked) return null;
    if (path == null || path.isEmpty) return null;

    final rawSegments = path
        .replaceAll('\x00', '')
        .split(RegExp(r'[/\\]'))
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList(growable: false);
    if (rawSegments.isEmpty ||
        rawSegments.last == '.' ||
        rawSegments.last == '..') {
      _showMessage(l10n.invalidFileNameError);
      return null;
    }

    try {
      final file = File(path);
      final length = await file.length();
      if (!mounted || !ref.read(sessionProvider).isUnlocked) return null;
      if (length > maxAttachmentSizeBytes) {
        _showMessage(l10n.attachmentTooLargeError);
        return null;
      }
      final bytes = await file.readAsBytes();
      if (!mounted || !ref.read(sessionProvider).isUnlocked) return null;
      if (bytes.length > maxAttachmentSizeBytes) {
        _showMessage(l10n.attachmentTooLargeError);
        return null;
      }
      final fileName = sanitizeAttachmentFileName(path);
      return PickedAttachmentFile(fileName: fileName, bytes: bytes);
    } on IOException catch (e) {
      _showMessage(l10n.failedToReadFile(e.toString()));
      return null;
    }
  }

  Future<bool> _promptLocalSavePath(String fileName, List<int> bytes) async {
    final l10n = AppLocalizations.of(context);
    final safeBaseName = sanitizeAttachmentFileName(fileName);
    final path = await showDialog<String>(
      context: context,
      builder: (_) => _PathPromptDialog(
        title: l10n.saveAttachmentTitle,
        fieldKey: const Key('attachment_save_path_field'),
        labelText: l10n.destinationFilePathLabel,
        confirmLabel: l10n.save,
        initialValue: safeBaseName,
      ),
    );
    if (path == null || path.isEmpty) return false;
    if (!mounted || !ref.read(sessionProvider).isUnlocked) return false;

    try {
      await File(path).writeAsBytes(bytes, flush: true);
      return true;
    } on IOException catch (e) {
      _showMessage(l10n.failedToSaveAttachment(e.toString()));
      return false;
    }
  }

  Future<void> _handleUpload() async {
    if (_isBusy || !_canUploadLive()) return;

    setState(() => _isBusy = true);
    try {
      final picker = widget.pickAttachmentFile ?? _promptLocalFileToUpload;
      final picked = await picker();
      if (picked == null || !mounted || !ref.read(sessionProvider).isUnlocked) {
        return;
      }

      if (!_canUploadLive()) {
        _showMessage(AppLocalizations.of(context).attachmentUploadDisabled);
        return;
      }
      if (picked.bytes.length > maxAttachmentSizeBytes) {
        _showMessage(AppLocalizations.of(context).attachmentTooLargeError);
        return;
      }
      final safeName = sanitizeAttachmentFileName(picked.fileName);

      await ref.read(bridgeProvider).uploadAttachment(
            cipherId: widget.item.id,
            fileName: safeName,
            bytes: picked.bytes,
          );
      if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
      await ref.read(vaultProvider.notifier).loadAll();
      if (!mounted) return;
      _showMessage(AppLocalizations.of(context).uploadedFileNotice(safeName));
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
    final safeName = sanitizeAttachmentFileName(att.fileName);
    try {
      final bytes = await ref.read(bridgeProvider).downloadAttachment(
            cipherId: widget.item.id,
            attachmentId: att.id,
          );
      if (!mounted || !ref.read(sessionProvider).isUnlocked) return;
      final saver = widget.saveAttachmentFile ?? _promptLocalSavePath;
      final saved = await saver(safeName, bytes);
      if (saved && mounted) {
        _showMessage(
          AppLocalizations.of(context).savedFileNotice(safeName, bytes.length),
        );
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
    final l10n = AppLocalizations.of(context);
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
                  l10n.attachments,
                  style: Theme.of(context).textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                ),
                OutlinedButton.icon(
                  key: const Key('attachment_upload_button'),
                  onPressed: widget.canUpload && !_isBusy ? _handleUpload : null,
                  icon: const Icon(Icons.upload_file_outlined, size: 16),
                  label: Text(l10n.upload),
                ),
              ],
            ),
            const SizedBox(height: 8),
            if (attachments.isEmpty)
              Text(
                l10n.noAttachments,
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
                  subtitle: att.size != null
                      ? Text(l10n.attachmentSizeBytes(att.size!))
                      : null,
                  trailing: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      EncryptionProfileBadge(profile: att.profile),
                      const SizedBox(width: 4),
                      IconButton(
                        key: Key('attachment_download_${att.id}'),
                        tooltip: l10n.downloadFileTooltip(
                          sanitizeAttachmentFileName(att.fileName),
                        ),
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
