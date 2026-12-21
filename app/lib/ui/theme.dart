import 'package:material_ui/material_ui.dart';

class HearthColors {
  static const Color bg = Color(0xFF080B10);
  static const Color surface = Color(0xFF11161F);
  static const Color surface2 = Color(0xFF18202C);
  static const Color border = Color(0xFF243041);
  static const Color text = Color(0xFFEEF3F9);
  static const Color muted = Color(0xFF8B9BB4);
  static const Color accent = Color(0xFF38BDF8);
  static const Color green = Color(0xFF22C55E);
  static const Color amber = Color(0xFFF59E0B);
  static const Color red = Color(0xFFEF4444);
}

ThemeData buildHearthTheme() {
  final scheme = ColorScheme.fromSeed(
    seedColor: HearthColors.accent,
    brightness: Brightness.dark,
  ).copyWith(
    surface: HearthColors.surface,
    primary: HearthColors.accent,
    secondary: HearthColors.green,
    error: HearthColors.red,
  );
  return ThemeData(
    useMaterial3: true,
    brightness: Brightness.dark,
    colorScheme: scheme,
    scaffoldBackgroundColor: HearthColors.bg,
    cardTheme: CardThemeData(
      color: HearthColors.surface,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: const BorderSide(color: HearthColors.border),
      ),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: HearthColors.bg,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: const BorderSide(color: HearthColors.border),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: const BorderSide(color: HearthColors.border),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: const BorderSide(color: HearthColors.accent, width: 2),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: HearthColors.text,
        side: const BorderSide(color: HearthColors.border),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
      ),
    ),
  );
}
