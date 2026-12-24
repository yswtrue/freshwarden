import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/frb_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/settings_screen.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:material_ui/material_ui.dart';

Widget _buildSettings(FakeFreshWardenBridge bridge) {
  return ProviderScope(
    overrides: [
      bridgeProvider.overrideWithValue(bridge),
    ],
    child: const MaterialApp(
      locale: Locale('en'),
      supportedLocales: AppLocalizations.supportedLocales,
      localizationsDelegates: [
        AppLocalizations.delegate,
        ...GlobalMaterialLocalizations.delegates,
      ],
      home: SettingsScreen(isMobile: false),
    ),
  );
}

void main() {
  test('parseTwoFactorProvidersFromMessage parses single and multiple providers',
      () {
    expect(
      parseTwoFactorProvidersFromMessage(
        'two-factor authentication required; providers: Authenticator (0), Email (1), YubiKey (3), WebAuthn (7)',
      ),
      [
        TwoFactorProvider.authenticator,
        TwoFactorProvider.email,
        TwoFactorProvider.yubiKey,
        TwoFactorProvider.webAuthn,
      ],
    );
    expect(
      parseTwoFactorProvidersFromMessage('two-factor authentication required'),
      isEmpty,
    );
  });

  testWidgets('Native Messaging installer updates browser chip status',
      (tester) async {
    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
    );
    await tester.pumpWidget(_buildSettings(bridge));
    await tester.pumpAndSettle();

    expect(find.text('chromium: Not installed'), findsOneWidget);

    final idField = find.byKey(const Key('nm_extension_id_field'));
    await tester.ensureVisible(idField);
    await tester.enterText(idField, 'abcdefghijklmnopabcdefghijklmnop');

    final installBtn = find.byKey(const Key('nm_install_button'));
    await tester.ensureVisible(installBtn);
    await tester.tap(installBtn);
    await tester.pumpAndSettle();

    expect(find.text('chromium: Installed'), findsOneWidget);
  });

  testWidgets('Debug Mode toggle updates viewer and clears logs',
      (tester) async {
    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
    );
    await tester.pumpWidget(_buildSettings(bridge));
    await tester.pumpAndSettle();

    final toggle = find.byKey(const Key('settings_debug_mode_toggle'));
    await tester.ensureVisible(toggle);
    await tester.tap(toggle);
    await tester.pumpAndSettle();

    expect(find.textContaining('debug mode set to true'), findsOneWidget);

    final clearBtn = find.byKey(const Key('settings_logs_clear_button'));
    await tester.ensureVisible(clearBtn);
    await tester.tap(clearBtn);
    await tester.pumpAndSettle();

    expect(find.text('Diagnostic logs cleared.'), findsOneWidget);
  });

  test('parseDesktopEditDraft reads title, url, username, password, and id', () {
    final draft = parseDesktopEditDraft(
      '{"mode":"update","id":"item-1","title":"Example Login","url":"https://auth.example.com/login","username":"alice@example.com","password":"new-secret-value"}',
    );
    expect(draft, isNotNull);
    expect(draft!.id, 'item-1');
    expect(draft.name, 'Example Login');
    final login = draft.data as LoginData;
    expect(login.username, 'alice@example.com');
    expect(login.password, 'new-secret-value');
    expect(login.uris.single.uri, 'https://auth.example.com/login');
  });
}
