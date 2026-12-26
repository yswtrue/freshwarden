import 'package:material_ui/material_ui.dart';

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
