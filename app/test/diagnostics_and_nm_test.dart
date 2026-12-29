import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/frb_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/settings_screen.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:freshwarden_app/state/settings_notifier.dart';
import 'package:material_ui/material_ui.dart';

Widget _buildSettings(FakeFreshWardenBridge bridge) {
  return ProviderScope(
    overrides: [
      bridgeProvider.overrideWithValue(bridge),
      settingsStorageProvider.overrideWithValue(InMemorySettingsStorage()),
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
    expect(
      tester.widget<TextField>(idField).controller?.text,
      'mklhjhmjolnhbfimjnnicbgejncfgjjk',
    );
    await tester.enterText(idField, 'abcdefghijklmnopabcdefghijklmnop');

    final installBtn = find.byKey(const Key('nm_install_button'));
    await tester.ensureVisible(installBtn);
    await tester.tap(installBtn);
    await tester.pumpAndSettle();

    expect(find.text('chromium: Installed'), findsOneWidget);
  });

  testWidgets(
      'Native Messaging pre-fills official IDs per browser and installs all in one click',
      (tester) async {
    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
    );
    await tester.pumpWidget(_buildSettings(bridge));
    await tester.pumpAndSettle();

    final idField = find.byKey(const Key('nm_extension_id_field'));
    final dropdown = find.byKey(const Key('nm_browser_dropdown'));
    await tester.ensureVisible(dropdown);
    await tester.tap(dropdown);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Microsoft Edge').last);
    await tester.pumpAndSettle();
    expect(
      tester.widget<TextField>(idField).controller?.text,
      'hcjnikmmbnbbaocapgdkcclhmboccelp',
    );

    await tester.tap(dropdown);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Firefox').last);
    await tester.pumpAndSettle();
    expect(
      tester.widget<TextField>(idField).controller?.text,
      'freshwarden@yswtrue.github.io',
    );

    final installAllBtn = find.byKey(const Key('nm_install_all_button'));
    await tester.ensureVisible(installAllBtn);
    await tester.tap(installAllBtn);
    await tester.pumpAndSettle();

    expect(find.text('chromium: Installed'), findsOneWidget);
    expect(find.text('chrome: Installed'), findsOneWidget);
    expect(find.text('brave: Installed'), findsOneWidget);
    expect(find.text('edge: Installed'), findsOneWidget);
    expect(find.text('firefox: Installed'), findsOneWidget);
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

  testWidgets('Diagnostics and NM sections surface IPC errors visibly',
      (tester) async {
    final bridge = _FailingDiagnosticsBridge();
    addTearDown(bridge.dispose);
    await tester.pumpWidget(_buildSettings(bridge));
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('nm_status_error_text')), findsOneWidget);
    expect(find.byKey(const Key('settings_logs_error_text')), findsOneWidget);

    final toggle = find.byKey(const Key('settings_debug_mode_toggle'));
    await tester.ensureVisible(toggle);
    await tester.tap(toggle);
    await tester.pumpAndSettle();

    expect(
      find.textContaining('failed to sync with agent: Agent unreachable'),
      findsOneWidget,
    );
    expect(tester.widget<SwitchListTile>(toggle).value, isFalse);
  });
}

class _FailingDiagnosticsBridge extends FakeFreshWardenBridge {
  _FailingDiagnosticsBridge() : super(initialAuthState: SessionAuthState.unlocked);

  @override
  Future<NativeMessagingStatus> getNativeMessagingStatus() async {
    throw const FreshWardenException(
      code: FreshWardenErrorCode.internal,
      message: 'NM unavailable',
    );
  }

  @override
  Future<DebugLogsInfo> getDebugLogs({int limit = 200}) async {
    throw const FreshWardenException(
      code: FreshWardenErrorCode.internal,
      message: 'Logs unavailable',
    );
  }

  @override
  Future<DebugLogsInfo> setDebugMode(bool enabled) async {
    throw const FreshWardenException(
      code: FreshWardenErrorCode.internal,
      message: 'Agent unreachable',
    );
  }
}
