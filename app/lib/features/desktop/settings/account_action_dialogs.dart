import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../bridge/models.dart';
import '../../../l10n/app_localizations.dart';
import '../../../state/providers.dart';
import '../approval_dialog_scaffold.dart';

/// Modal dialog for exporting the vault to JSON, CSV, or encrypted JSON.
class ExportVaultDialog extends ConsumerStatefulWidget {
  const ExportVaultDialog({
    super.key,
    required this.clipboardClearDuration,
    this.onCompleted,
  });

  final Duration clipboardClearDuration;
  final ValueChanged<String>? onCompleted;

  @override
  ConsumerState<ExportVaultDialog> createState() => _ExportVaultDialogState();
}

class _ExportVaultDialogState extends ConsumerState<ExportVaultDialog> {
  final _masterCtrl = TextEditingController();
  final _exportPwCtrl = TextEditingController();
  final _confirmExportPwCtrl = TextEditingController();
  final _outputPathCtrl = TextEditingController();
  ExportFormat _format = ExportFormat.json;
  String? _dialogError;
  bool _submitting = false;

  void _clearPasswordControllers() {
    _masterCtrl.clear();
    _exportPwCtrl.clear();
    _confirmExportPwCtrl.clear();
  }

  @override
  void dispose() {
    _masterCtrl.dispose();
    _exportPwCtrl.dispose();
    _confirmExportPwCtrl.dispose();
    _outputPathCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final l10n = AppLocalizations.of(context);
    final masterPw = _masterCtrl.text;
    if (masterPw.isEmpty) {
      setState(() => _dialogError = l10n.masterPasswordRequired);
      return;
    }
    String? exportPw;
    if (_format == ExportFormat.encryptedJson) {
      exportPw = _exportPwCtrl.text;
      if (exportPw.isEmpty) {
        setState(() => _dialogError = l10n.exportPasswordRequired);
        return;
      }
      if (exportPw != _confirmExportPwCtrl.text) {
        setState(() => _dialogError = l10n.exportPasswordMismatch);
        return;
      }
    }
    setState(() {
      _submitting = true;
      _dialogError = null;
    });
    try {
      final bridge = ref.read(bridgeProvider);
      final outPath = _outputPathCtrl.text.trim();
      String msg;
      if (outPath.isNotEmpty) {
        final savedFormat = await bridge.exportVaultToFile(
          masterPassword: masterPw,
          format: _format,
          exportPassword: exportPw,
          destinationPath: outPath,
        );
        msg = l10n.exportSavedStatus(savedFormat, outPath);
      } else {
        final exported = await bridge.exportVault(
          masterPassword: masterPw,
          format: _format,
          exportPassword: exportPw,
        );
        if (!mounted || !ref.read(sessionProvider).isUnlocked) {
          if (mounted) {
            _clearPasswordControllers();
            safeDismissRoute(context);
          }
          return;
        }
        await bridge.copySensitive(
          exported.data,
          autoClearAfter: widget.clipboardClearDuration,
        );
        if (!mounted || !ref.read(sessionProvider).isUnlocked) {
          if (mounted) {
            _clearPasswordControllers();
            safeDismissRoute(context);
          }
          return;
        }
        msg = l10n.exportCopiedStatus(exported.format);
      }
      if (mounted) {
        _clearPasswordControllers();
        widget.onCompleted?.call(msg);
        safeDismissRoute(context, msg);
      }
    } on FreshWardenException catch (e) {
      if (mounted) {
        setState(() {
          _submitting = false;
          _dialogError = e.message;
        });
      }
    } catch (_) {
      if (mounted) {
        setState(() {
          _submitting = false;
          _dialogError = l10n.exportUnexpectedError;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final showPlaintextClipboardWarning =
        _format != ExportFormat.encryptedJson &&
            _outputPathCtrl.text.trim().isEmpty;
    return AlertDialog(
      key: const Key('export_vault_dialog'),
      title: Text(l10n.exportVaultDialogTitle),
      content: SingleChildScrollView(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              DropdownButtonFormField<ExportFormat>(
                key: const Key('export_format_dropdown'),
                initialValue: _format,
                isExpanded: true,
                decoration: InputDecoration(labelText: l10n.exportFormatLabel),
                items: [
                  DropdownMenuItem(
                    value: ExportFormat.json,
                    child: Text(l10n.exportFormatJson),
                  ),
                  DropdownMenuItem(
                    value: ExportFormat.csv,
                    child: Text(l10n.exportFormatCsv),
                  ),
                  DropdownMenuItem(
                    value: ExportFormat.encryptedJson,
                    child: Text(l10n.exportFormatEncryptedJson),
                  ),
                ],
                onChanged: _submitting
                    ? null
                    : (value) {
                        if (value != null) {
                          setState(() {
                            _format = value;
                            _dialogError = null;
                          });
                        }
                      },
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('export_master_password_field'),
                controller: _masterCtrl,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.masterPasswordLabel,
                ),
              ),
              if (_format == ExportFormat.encryptedJson) ...[
                const SizedBox(height: 12),
                TextField(
                  key: const Key('export_password_field'),
                  controller: _exportPwCtrl,
                  obscureText: true,
                  autocorrect: false,
                  enableSuggestions: false,
                  enableIMEPersonalizedLearning: false,
                  enabled: !_submitting,
                  decoration: InputDecoration(
                    labelText: l10n.exportPasswordLabel,
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  key: const Key('export_confirm_password_field'),
                  controller: _confirmExportPwCtrl,
                  obscureText: true,
                  autocorrect: false,
                  enableSuggestions: false,
                  enableIMEPersonalizedLearning: false,
                  enabled: !_submitting,
                  decoration: InputDecoration(
                    labelText: l10n.confirmExportPasswordLabel,
                  ),
                ),
              ],
              const SizedBox(height: 12),
              TextField(
                key: const Key('export_output_path_field'),
                controller: _outputPathCtrl,
                enabled: !_submitting,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                decoration: InputDecoration(
                  labelText: l10n.exportOutputPathLabel,
                  helperText: l10n.exportOutputPathHelper,
                ),
                onChanged: (_) => setState(() {}),
              ),
              if (showPlaintextClipboardWarning) ...[
                const SizedBox(height: 12),
                Container(
                  key: const Key('export_plaintext_clipboard_warning'),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: scheme.errorContainer,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: scheme.error),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        Icons.warning_amber_rounded,
                        size: 18,
                        color: scheme.onErrorContainer,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          l10n.exportPlaintextClipboardWarning,
                          style: Theme.of(context)
                              .textTheme
                              .bodySmall
                              ?.copyWith(color: scheme.onErrorContainer),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              if (_dialogError != null) ...[
                const SizedBox(height: 12),
                Text(
                  _dialogError!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _submitting
              ? null
              : () {
                  _clearPasswordControllers();
                  Navigator.of(context).pop();
                },
          child: Text(l10n.cancelAction),
        ),
        FilledButton(
          key: const Key('export_confirm_button'),
          onPressed: _submitting ? null : _submit,
          child: Text(l10n.exportConfirmAction),
        ),
      ],
    );
  }
}

/// Modal dialog for rotating the account master password.
class ChangePasswordDialog extends ConsumerStatefulWidget {
  const ChangePasswordDialog({super.key});

  @override
  ConsumerState<ChangePasswordDialog> createState() =>
      _ChangePasswordDialogState();
}

class _ChangePasswordDialogState extends ConsumerState<ChangePasswordDialog> {
  final _currentCtrl = TextEditingController();
  final _newCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
  final _hintCtrl = TextEditingController();
  String? _dialogError;
  bool _submitting = false;

  void _clearPasswordControllers() {
    _currentCtrl.clear();
    _newCtrl.clear();
    _confirmCtrl.clear();
  }

  @override
  void dispose() {
    _currentCtrl.dispose();
    _newCtrl.dispose();
    _confirmCtrl.dispose();
    _hintCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final l10n = AppLocalizations.of(context);
    final cur = _currentCtrl.text;
    final next = _newCtrl.text;
    if (cur.isEmpty || next.isEmpty) {
      setState(() => _dialogError = l10n.passwordsRequired);
      return;
    }
    if (next != _confirmCtrl.text) {
      setState(() => _dialogError = l10n.newPasswordMismatch);
      return;
    }
    setState(() {
      _submitting = true;
      _dialogError = null;
    });
    try {
      final hint = _hintCtrl.text.trim();
      await ref.read(sessionProvider.notifier).changeMasterPassword(
            currentPassword: cur,
            newPassword: next,
            newHint: hint.isEmpty ? null : hint,
          );
      if (mounted) {
        _clearPasswordControllers();
        safeDismissRoute(context, true);
      }
    } on FreshWardenException catch (e) {
      if (mounted) {
        setState(() {
          _submitting = false;
          _dialogError = e.message;
        });
      }
    } catch (_) {
      if (mounted) {
        setState(() {
          _submitting = false;
          _dialogError = l10n.unexpectedActionError;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return AlertDialog(
      key: const Key('change_password_dialog'),
      title: Text(l10n.changePasswordDialogTitle),
      content: SingleChildScrollView(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                key: const Key('change_password_current_field'),
                controller: _currentCtrl,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.currentPasswordLabel,
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('change_password_new_field'),
                controller: _newCtrl,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                enabled: !_submitting,
                decoration: InputDecoration(labelText: l10n.newPasswordLabel),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('change_password_confirm_field'),
                controller: _confirmCtrl,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.confirmNewPasswordLabel,
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('change_password_hint_field'),
                controller: _hintCtrl,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.newPasswordHintLabel,
                ),
              ),
              if (_dialogError != null) ...[
                const SizedBox(height: 12),
                Text(
                  _dialogError!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _submitting
              ? null
              : () {
                  _clearPasswordControllers();
                  Navigator.of(context).pop();
                },
          child: Text(l10n.cancelAction),
        ),
        FilledButton(
          key: const Key('change_password_confirm_button'),
          onPressed: _submitting ? null : _submit,
          child: Text(l10n.saveAction),
        ),
      ],
    );
  }
}

/// Modal dialog for permanently deleting the active account.
class DeleteAccountDialog extends ConsumerStatefulWidget {
  const DeleteAccountDialog({super.key});

  @override
  ConsumerState<DeleteAccountDialog> createState() =>
      _DeleteAccountDialogState();
}

class _DeleteAccountDialogState extends ConsumerState<DeleteAccountDialog> {
  final _passwordCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
  String? _dialogError;
  bool _submitting = false;

  @override
  void dispose() {
    _passwordCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final l10n = AppLocalizations.of(context);
    final masterPw = _passwordCtrl.text;
    if (masterPw.isEmpty) {
      setState(() => _dialogError = l10n.masterPasswordRequired);
      return;
    }
    if (_confirmCtrl.text.trim() != 'DELETE') {
      setState(() => _dialogError = l10n.deleteAccountConfirmError);
      return;
    }
    setState(() {
      _submitting = true;
      _dialogError = null;
    });
    try {
      await ref
          .read(sessionProvider.notifier)
          .deleteAccount(masterPassword: masterPw);
      if (mounted) {
        _passwordCtrl.clear();
        safeDismissRoute(context, true);
      }
    } on FreshWardenException catch (e) {
      if (mounted) {
        setState(() {
          _submitting = false;
          _dialogError = e.message;
        });
      }
    } catch (_) {
      if (mounted) {
        setState(() {
          _submitting = false;
          _dialogError = l10n.unexpectedActionError;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return AlertDialog(
      key: const Key('delete_account_dialog'),
      title: Text(l10n.deleteAccountDialogTitle),
      content: SingleChildScrollView(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                l10n.deleteAccountWarning,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('delete_account_password_field'),
                controller: _passwordCtrl,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.masterPasswordLabel,
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                key: const Key('delete_account_confirm_field'),
                controller: _confirmCtrl,
                enabled: !_submitting,
                decoration: InputDecoration(
                  labelText: l10n.deleteAccountTypeConfirmLabel,
                ),
              ),
              if (_dialogError != null) ...[
                const SizedBox(height: 12),
                Text(
                  _dialogError!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _submitting
              ? null
              : () {
                  _passwordCtrl.clear();
                  Navigator.of(context).pop();
                },
          child: Text(l10n.cancelAction),
        ),
        FilledButton(
          key: const Key('delete_account_confirm_button'),
          style: FilledButton.styleFrom(
            backgroundColor: Theme.of(context).colorScheme.error,
            foregroundColor: Theme.of(context).colorScheme.onError,
          ),
          onPressed: _submitting ? null : _submit,
          child: Text(l10n.deleteAccountButton),
        ),
      ],
    );
  }
}
