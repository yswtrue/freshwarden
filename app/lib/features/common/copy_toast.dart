import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';

/// Shows a floating bottom toast confirming a clipboard copy or surfacing a copy error.
void showCopyToast(
  BuildContext context,
  String message, {
  bool isError = false,
  Duration duration = const Duration(seconds: 3),
}) {
  final messenger = ScaffoldMessenger.maybeOf(context);
  if (messenger == null) return;
  final scheme = Theme.of(context).colorScheme;
  final bgColor = isError ? scheme.errorContainer : scheme.inverseSurface;
  final fgColor = isError ? scheme.onErrorContainer : scheme.onInverseSurface;
  messenger
    ..hideCurrentSnackBar()
    ..showSnackBar(
      SnackBar(
        behavior: SnackBarBehavior.floating,
        backgroundColor: bgColor,
        duration: duration,
        margin: const EdgeInsets.fromLTRB(16, 0, 16, 16),
        content: Row(
          children: [
            Icon(
              isError ? Icons.error_outline : Icons.check_circle_outline,
              size: 18,
              color: fgColor,
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                message,
                style: TextStyle(color: fgColor),
              ),
            ),
          ],
        ),
      ),
    );
}

/// Copies [value] via [FreshWardenBridge.copySensitive] using the configured
/// auto-clear duration, optionally records item usage, and surfaces a toast.
///
/// Returns `({bool copied, String? message})` so callers that also display an
/// inline status message can reflect the outcome without duplicating logic.
Future<({bool copied, String message})> copySensitiveWithFeedback({
  required BuildContext context,
  required WidgetRef ref,
  required String value,
  required String Function(AppLocalizations l10n, Duration clearAfter)
      successMessage,
  String? itemId,
}) async {
  final clearAfter = ref.read(settingsProvider).clipboardClearDuration;
  try {
    await ref.read(bridgeProvider).copySensitive(
          value,
          autoClearAfter: clearAfter,
        );
    if (itemId != null) {
      unawaited(ref.read(vaultProvider.notifier).recordItemUse(itemId));
    }
    if (!context.mounted) {
      return (copied: true, message: '');
    }
    final l10n = AppLocalizations.of(context);
    final msg = successMessage(l10n, clearAfter);
    showCopyToast(context, msg);
    return (copied: true, message: msg);
  } on FreshWardenException catch (e) {
    if (context.mounted) {
      showCopyToast(context, e.message, isError: true);
    }
    return (copied: false, message: e.message);
  }
}
