import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/settings_screen.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  testWidgets(
    'LoginScreen language switcher switches between English and Chinese and persists setting',
    (tester) async {
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.loggedOut,
      );
      final storage = InMemorySettingsStorage();
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(storage),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('login_language_button')), findsOneWidget);

      await tester.tap(find.byKey(const Key('login_language_button')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('简体中文').last);
      await tester.pumpAndSettle();

      expect(find.text('FreshWarden — 登录'), findsOneWidget);
      final storedZh = await storage.read();
      expect(storedZh?['language'], 'zh');

      await tester.tap(find.byKey(const Key('login_language_button')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('English').last);
      await tester.pumpAndSettle();

      expect(find.text('FreshWarden — Sign In'), findsOneWidget);
      final storedEn = await storage.read();
      expect(storedEn?['language'], 'en');
    },
  );

  testWidgets(
    'LockScreen language switcher switches between English and Chinese',
    (tester) async {
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.locked,
      );
      final storage = InMemorySettingsStorage();
      addTearDown(bridge.dispose);

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            bridgeProvider.overrideWithValue(bridge),
            settingsStorageProvider.overrideWithValue(storage),
          ],
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('lock_language_button')), findsOneWidget);

      await tester.tap(find.byKey(const Key('lock_language_button')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('简体中文').last);
      await tester.pumpAndSettle();

      expect(find.text('FreshWarden — 已锁定'), findsOneWidget);
      final stored = await storage.read();
      expect(stored?['language'], 'zh');
    },
  );

  testWidgets(
    'SettingsScreen refreshes biometricCapability on open and places language switcher at top',
    (tester) async {
      final bridge = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
        biometricCapability: const BiometricCapabilityDto(
          available: false,
          enabledByUser: false,
          assurance: BiometricAssurance.unavailable,
          notice: 'Touch ID unavailable test notice',
        ),
      );
      final storage = InMemorySettingsStorage();
      addTearDown(bridge.dispose);

      final container = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(bridge),
          settingsStorageProvider.overrideWithValue(storage),
        ],
      );
      addTearDown(container.dispose);

      // Update bridge capability before opening SettingsScreen to verify refresh on open.
      bridge.setBiometricCapability(
        const BiometricCapabilityDto(
          available: true,
          enabledByUser: false,
          assurance: BiometricAssurance.hardwareBound,
          notice: 'Touch ID or macOS login password available.',
        ),
      );

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: const MaterialApp(
            locale: Locale('en'),
            supportedLocales: AppLocalizations.supportedLocales,
            localizationsDelegates: [
              AppLocalizations.delegate,
              ...GlobalMaterialLocalizations.delegates,
            ],
            home: SettingsScreen(),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(
        find.byKey(const Key('settings_language_dropdown')),
        findsOneWidget,
      );
      expect(
        container.read(sessionProvider).biometricCapability?.available,
        isTrue,
      );

      final langDy = tester
          .getTopLeft(find.byKey(const Key('settings_language_dropdown')))
          .dy;
      final bioDy = tester
          .getTopLeft(find.byKey(const Key('settings_biometric_toggle')))
          .dy;
      expect(langDy, lessThan(bioDy));

      // Switch language via dropdown and confirm persistence.
      await tester.tap(find.byKey(const Key('settings_language_dropdown')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('简体中文').last);
      await tester.pumpAndSettle();

      expect(container.read(settingsProvider).language, AppLanguage.zh);
      final stored = await storage.read();
      expect(stored?['language'], 'zh');
    },
  );
}
