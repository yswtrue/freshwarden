import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';

/// Safely dismisses the active [ModalRoute] for [context], returning [result]
/// when it is the current route, or removing it directly when another route has
/// been pushed above it (in which case the route resolves with `null`).
void safeDismissRoute<T>(BuildContext context, [T? result]) {
  final route = ModalRoute.of(context);
  if (route == null || !route.isActive) return;
  final navigator = Navigator.of(context);
  if (route.isCurrent) {
    navigator.pop(result);
  } else {
    navigator.removeRoute(route);
  }
}

/// Returns `true` when [error] indicates an approval request expired or vanished.
bool isApprovalExpiredOrNotFound(FreshWardenException error) {
  if (error.code == FreshWardenErrorCode.notFound ||
      error.code == FreshWardenErrorCode.locked) {
    return true;
  }
  final upper = error.message.toUpperCase();
  return upper.contains('NOT_FOUND') || upper.contains('EXPIRED');
}

/// Shared non-dismissible scaffold for desktop approval prompts (SSH & Passkey UV).
class ApprovalDialogScaffold extends StatelessWidget {
  const ApprovalDialogScaffold({
    super.key,
    required this.icon,
    required this.title,
    required this.body,
    required this.details,
    this.extraContent = const [],
    this.errorMessage,
    this.errorTextKey,
    required this.actions,
    this.actionsOverflowButtonSpacing,
  });

  final IconData icon;
  final String title;
  final String body;
  final List<({String label, String value})> details;
  final List<Widget> extraContent;
  final String? errorMessage;
  final Key? errorTextKey;
  final List<Widget> actions;
  final double? actionsOverflowButtonSpacing;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final textTheme = Theme.of(context).textTheme;

    return PopScope(
      canPop: false,
      child: AlertDialog(
        actionsOverflowButtonSpacing: actionsOverflowButtonSpacing,
        title: Row(
          children: [
            Icon(icon),
            const SizedBox(width: 8),
            Expanded(child: Text(title)),
          ],
        ),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 460),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(body, style: textTheme.bodyMedium),
              if (details.isNotEmpty) const SizedBox(height: 12),
              for (var i = 0; i < details.length; i++) ...[
                if (i > 0) const SizedBox(height: 6),
                ApprovalDetailRow(
                  label: details[i].label,
                  value: details[i].value,
                ),
              ],
              ...extraContent,
              if (errorMessage != null) ...[
                const SizedBox(height: 12),
                Text(
                  errorMessage!,
                  key: errorTextKey,
                  style: textTheme.bodySmall?.copyWith(color: scheme.error),
                ),
              ],
            ],
          ),
        ),
        actions: actions,
      ),
    );
  }
}

/// Label/value metadata row rendered inside [ApprovalDialogScaffold].
class ApprovalDetailRow extends StatelessWidget {
  const ApprovalDetailRow({
    super.key,
    required this.label,
    required this.value,
  });

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SizedBox(
          width: 108,
          child: Text(
            label,
            style: textTheme.labelMedium?.copyWith(
              color: Theme.of(context).colorScheme.onSurfaceVariant,
            ),
          ),
        ),
        Expanded(
          child: SelectableText(
            value,
            style: textTheme.bodyMedium?.copyWith(fontWeight: FontWeight.w600),
          ),
        ),
      ],
    );
  }
}
