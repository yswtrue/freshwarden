import 'package:material_ui/material_ui.dart';

/// Desktop Material 3 light/dark themes with compact density and tabular monospace helpers.
abstract final class FreshWardenTheme {
  static const Color _seedBlue = Color(0xFF175DDC);

  static ThemeData light({bool isMobile = false}) {
    final scheme = ColorScheme.fromSeed(
      seedColor: _seedBlue,
      brightness: Brightness.light,
    );
    return _baseTheme(scheme, isMobile: isMobile).copyWith(
      scaffoldBackgroundColor: const Color(0xFFF6F7F9),
      dividerTheme: DividerThemeData(
        color: scheme.outlineVariant.withValues(alpha: 0.6),
        thickness: 1,
        space: 1,
      ),
    );
  }

  static ThemeData dark({bool isMobile = false}) {
    final scheme = ColorScheme.fromSeed(
      seedColor: _seedBlue,
      brightness: Brightness.dark,
    );
    return _baseTheme(scheme, isMobile: isMobile).copyWith(
      scaffoldBackgroundColor: const Color(0xFF111317),
      dividerTheme: DividerThemeData(
        color: scheme.outlineVariant.withValues(alpha: 0.45),
        thickness: 1,
        space: 1,
      ),
    );
  }

  static ThemeData _baseTheme(ColorScheme scheme, {required bool isMobile}) {
    return ThemeData(
      useMaterial3: true,
      colorScheme: scheme,
      visualDensity:
          isMobile ? VisualDensity.standard : VisualDensity.compact,
      materialTapTargetSize: isMobile
          ? MaterialTapTargetSize.padded
          : MaterialTapTargetSize.shrinkWrap,
      cardTheme: CardThemeData(
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(8),
          side: BorderSide(
            color: scheme.outlineVariant.withValues(alpha: 0.6),
          ),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        isDense: true,
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(6),
        ),
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 12,
          vertical: 10,
        ),
      ),
    );
  }

  /// Tabular monospace style for passwords, TOTP codes, fingerprints, and secrets.
  static TextStyle monospace(
    BuildContext context, {
    double? fontSize,
    FontWeight? fontWeight,
    Color? color,
    double? letterSpacing,
  }) {
    final base = Theme.of(context).textTheme.bodyMedium;
    return (base ?? const TextStyle()).copyWith(
      fontFamily: 'monospace',
      fontFamilyFallback: const ['JetBrains Mono', 'DejaVu Sans Mono', 'Consolas'],
      fontFeatures: const [FontFeature.tabularFigures()],
      fontSize: fontSize,
      fontWeight: fontWeight,
      color: color,
      letterSpacing: letterSpacing,
    );
  }
}
