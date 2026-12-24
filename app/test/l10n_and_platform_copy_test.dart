import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/settings_screen.dart';
import 'package:freshwarden_app/features/desktop/tray_controller.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/l10n/platform_copy.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  group('Multi-language (en / zh) & persistence', () {
    test('SettingsNotifier persists and reloads language preference', () async {
      final storage = InMemorySettingsStorage();
      final container1 = ProviderContainer(
        overrides: [settingsStorageProvider.overrideWithValue(storage)],
      );
      addTearDown(container1.dispose);

      expect(container1.read(settingsProvider).language, AppLanguage.system);
      container1.read(settingsProvider.notifier).setLanguage(AppLanguage.zh);
      expect(container1.read(settingsProvider).language, AppLanguage.zh);

      final container2 = ProviderContainer(
        overrides: [settingsStorageProvider.overrideWithValue(storage)],
      );
      addTearDown(container2.dispose);
      await container2.read(settingsProvider.notifier).loadFromStorage();
      expect(container2.read(settingsProvider).language, AppLanguage.zh);
    });

    testWidgets('switching language updates Login, Lock, OfflineBanner, and Settings',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.loggedOut,
        online: false,
      );
      final storage = InMemorySettingsStorage();
      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(fake),
          settingsStorageProvider.overrideWithValue(storage),
        ],
      );
      addTearDown(container.dispose);

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      // Default English fallback.
      expect(find.text('FreshWarden — Sign In'), findsOneWidget);
      expect(find.text('Offline Read-Only Mode'), findsOneWidget);

      // Switch to Simplified Chinese.
      container.read(settingsProvider.notifier).setLanguage(AppLanguage.zh);
      await tester.pumpAndSettle();
      expect(find.text('FreshWarden — 登录'), findsOneWidget);
      expect(find.text('离线只读模式'), findsOneWidget);

      // Switch back to English.
      container.read(settingsProvider.notifier).setLanguage(AppLanguage.en);
      await tester.pumpAndSettle();
      expect(find.text('FreshWarden — Sign In'), findsOneWidget);
      expect(find.text('Offline Read-Only Mode'), findsOneWidget);
    });

    testWidgets('mobile Settings shows Android copy without Linux/Polkit/fw-agent leaks',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
        biometricCapability: const BiometricCapabilityDto(
          available: true,
          enabledByUser: false,
          assurance: BiometricAssurance.softwareGated,
        ),
      );
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(fake)],
      );
      addTearDown(container.dispose);
      await container.read(sessionProvider.notifier).initialize();

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp(
            theme: ThemeData(platform: TargetPlatform.android),
            locale: const Locale('zh'),
            supportedLocales: AppLocalizations.supportedLocales,
            localizationsDelegates: const [
              AppLocalizations.delegate,
              ...GlobalMaterialLocalizations.delegates,
            ],
            home: const SettingsScreen(isMobile: true),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('设置'), findsOneWidget);
      expect(find.text('安全与超时'), findsOneWidget);
      expect(find.text('语言'), findsOneWidget);
      expect(find.textContaining('fw-agent'), findsNothing);
      expect(find.textContaining('Polkit'), findsNothing);
      expect(find.textContaining('Linux'), findsNothing);
      expect(find.textContaining('StrongBox'), findsOneWidget);
    });

    test('TrayController.localizedMenuEntries returns localized labels with stable IDs', () {
      final zh = TrayController.localizedMenuEntries(
        const AppLocalizations(Locale('zh')),
      );
      final en = TrayController.localizedMenuEntries(
        const AppLocalizations(Locale('en')),
      );
      expect(zh.first.id, TrayActionId.openWindow);
      expect(zh.first.label, '打开 FreshWarden');
      expect(en.first.id, TrayActionId.openWindow);
      expect(en.first.label, 'Open FreshWarden');
      expect(en.last.id, TrayActionId.quitUiOnly);
      expect(zh.last.id, TrayActionId.quitUiOnly);
    });
  });

  group('PlatformCopy covers all 5 platforms accurately', () {
    const en = AppLocalizations(Locale('en'));
    const zh = AppLocalizations(Locale('zh'));

    test('shortcuts and hotkey examples adapt to macOS vs Linux/Windows', () {
      expect(PlatformCopy.shortcutLabel(TargetPlatform.macOS, 'k'), '⌘K');
      expect(PlatformCopy.shortcutLabel(TargetPlatform.linux, 'k'), 'Ctrl+K');
      expect(PlatformCopy.shortcutLabel(TargetPlatform.windows, 'n'), 'Ctrl+N');
      expect(
        PlatformCopy.hotkeyExample(TargetPlatform.macOS),
        'Cmd+Shift+Space',
      );
      expect(
        PlatformCopy.hotkeyExample(TargetPlatform.windows),
        'Ctrl+Shift+Space',
      );
    });

    test('biometric notices and restart policies match each target platform', () {
      expect(
        PlatformCopy.biometricMethodName(TargetPlatform.macOS, en),
        'Touch ID',
      );
      expect(
        PlatformCopy.biometricMethodName(TargetPlatform.iOS, en),
        'Face ID / Touch ID',
      );
      expect(
        PlatformCopy.biometricMethodName(TargetPlatform.windows, en),
        'Windows Hello',
      );
      expect(
        PlatformCopy.biometricMethodName(TargetPlatform.android, zh),
        'Android 生物识别',
      );
      expect(
        PlatformCopy.biometricMethodName(TargetPlatform.linux, en),
        'Polkit / fprintd',
      );

      expect(
        PlatformCopy.restartPolicyNotice(
          TargetPlatform.android,
          en,
          isMobile: true,
        ),
        isNot(contains('fw-agent')),
      );
      expect(
        PlatformCopy.restartPolicyNotice(
          TargetPlatform.iOS,
          zh,
          isMobile: true,
        ),
        isNot(contains('fw-agent')),
      );
      expect(
        PlatformCopy.restartPolicyNotice(
          TargetPlatform.linux,
          en,
          isMobile: false,
        ),
        contains('fw-agent'),
      );

      expect(
        PlatformCopy.softwareGatedBiometricNotice(TargetPlatform.linux, en),
        contains('Polkit'),
      );
      expect(
        PlatformCopy.softwareGatedBiometricNotice(TargetPlatform.android, en),
        allOf(contains('StrongBox'), isNot(contains('Linux'))),
      );
      expect(
        PlatformCopy.softwareGatedBiometricNotice(TargetPlatform.iOS, en),
        contains('Secure Enclave'),
      );
      expect(
        PlatformCopy.softwareGatedBiometricNotice(TargetPlatform.windows, en),
        contains('Windows Hello'),
      );
      expect(
        PlatformCopy.closeToTrayTitle(TargetPlatform.macOS, en),
        contains('menu bar'),
      );
      expect(
        PlatformCopy.closeToTrayTitle(TargetPlatform.linux, zh),
        contains('系统托盘'),
      );
      expect(
        PlatformCopy.waylandAutoTypeHint(TargetPlatform.windows, en, 'x'),
        isNull,
      );
      expect(
        PlatformCopy.waylandAutoTypeHint(TargetPlatform.linux, en, 'blocked'),
        contains('Wayland'),
      );
    });
  });
}
