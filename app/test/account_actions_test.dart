import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/desktop/settings_screen.dart';
import 'package:freshwarden_app/l10n/app_localizations.dart';
import 'package:freshwarden_app/state/providers.dart';
import 'package:material_ui/material_ui.dart';

Widget _buildTestApp(FakeFreshWardenBridge bridge) {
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

Future<void> _unlockSession(WidgetTester tester) async {
  await tester.pumpAndSettle();
  final container = ProviderScope.containerOf(
    tester.element(find.byType(SettingsScreen)),
  );
  await container.read(sessionProvider.notifier).refreshStatus();
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('Export Vault dialog validates and succeeds', (tester) async {
    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
    );
    await tester.pumpWidget(_buildTestApp(bridge));
    await _unlockSession(tester);

    final exportBtn = find.byKey(const Key('settings_export_vault_button'));
    await tester.ensureVisible(exportBtn);
    await tester.tap(exportBtn);
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('export_vault_dialog')), findsOneWidget);
    expect(
      find.byKey(const Key('export_plaintext_clipboard_warning')),
      findsOneWidget,
    );

    final exportPwField = tester.widget<TextField>(
      find.byKey(const Key('export_master_password_field')),
    );
    expect(exportPwField.autocorrect, isFalse);
    expect(exportPwField.enableSuggestions, isFalse);
    expect(exportPwField.enableIMEPersonalizedLearning, isFalse);

    await tester.enterText(
      find.byKey(const Key('export_output_path_field')),
      '/tmp/vault.json',
    );
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('export_plaintext_clipboard_warning')),
      findsNothing,
    );
    await tester.enterText(
      find.byKey(const Key('export_output_path_field')),
      '',
    );
    await tester.pumpAndSettle();
    expect(
      find.byKey(const Key('export_plaintext_clipboard_warning')),
      findsOneWidget,
    );

    // Submitting without master password shows validation error.
    await tester.tap(find.byKey(const Key('export_confirm_button')));
    await tester.pumpAndSettle();
    expect(find.text('Enter your master password.'), findsOneWidget);
    expect(bridge.exportCalls, 0);

    // Provide master password and export JSON.
    await tester.enterText(
      find.byKey(const Key('export_master_password_field')),
      'master-pw',
    );
    await tester.tap(find.byKey(const Key('export_confirm_button')));
    await tester.pumpAndSettle();

    expect(bridge.exportCalls, 1);
    expect(find.byKey(const Key('export_vault_dialog')), findsNothing);
    expect(
      find.text('Exported vault (json) copied to clipboard.'),
      findsOneWidget,
    );
  });

  testWidgets('Change Master Password validates mismatch and locks session',
      (tester) async {
    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
    );
    await tester.pumpWidget(_buildTestApp(bridge));
    await _unlockSession(tester);

    final changeBtn = find.byKey(const Key('settings_change_password_button'));
    await tester.ensureVisible(changeBtn);
    await tester.tap(changeBtn);
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('change_password_current_field')),
      'old-pw',
    );
    await tester.enterText(
      find.byKey(const Key('change_password_new_field')),
      'new-pw-1',
    );
    await tester.enterText(
      find.byKey(const Key('change_password_confirm_field')),
      'new-pw-2',
    );
    await tester.tap(find.byKey(const Key('change_password_confirm_button')));
    await tester.pumpAndSettle();
    expect(find.text('New master passwords do not match.'), findsOneWidget);
    expect(bridge.changePasswordCalls, 0);

    await tester.enterText(
      find.byKey(const Key('change_password_confirm_field')),
      'new-pw-1',
    );
    await tester.tap(find.byKey(const Key('change_password_confirm_button')));
    await tester.pumpAndSettle();

    expect(bridge.changePasswordCalls, 1);
    final status = await bridge.getStatus();
    expect(status.authState, SessionAuthState.locked);
  });

  testWidgets('Delete Account requires DELETE confirmation and logs out',
      (tester) async {
    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
    );
    await tester.pumpWidget(_buildTestApp(bridge));
    await _unlockSession(tester);

    final deleteBtn = find.byKey(const Key('settings_delete_account_button'));
    await tester.ensureVisible(deleteBtn);
    await tester.tap(deleteBtn);
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byKey(const Key('delete_account_password_field')),
      'master-pw',
    );
    await tester.enterText(
      find.byKey(const Key('delete_account_confirm_field')),
      'nope',
    );
    await tester.tap(find.byKey(const Key('delete_account_confirm_button')));
    await tester.pumpAndSettle();
    expect(
      find.text('Type DELETE exactly to confirm account deletion.'),
      findsOneWidget,
    );
    expect(bridge.deleteAccountCalls, 0);

    await tester.enterText(
      find.byKey(const Key('delete_account_confirm_field')),
      'DELETE',
    );
    await tester.tap(find.byKey(const Key('delete_account_confirm_button')));
    await tester.pumpAndSettle();

    expect(bridge.deleteAccountCalls, 1);
    final status = await bridge.getStatus();
    expect(status.authState, SessionAuthState.loggedOut);
  });

  testWidgets('Offline mode disables online-only account actions',
      (tester) async {
    final bridge = FakeFreshWardenBridge.seeded(
      initialAuthState: SessionAuthState.unlocked,
      online: false,
    );
    await tester.pumpWidget(_buildTestApp(bridge));
    await _unlockSession(tester);

    final exportButton = tester.widget<OutlinedButton>(
      find.byKey(const Key('settings_export_vault_button')),
    );
    final changeButton = tester.widget<OutlinedButton>(
      find.byKey(const Key('settings_change_password_button')),
    );
    final deleteButton = tester.widget<FilledButton>(
      find.byKey(const Key('settings_delete_account_button')),
    );

    expect(exportButton.onPressed, isNotNull);
    expect(changeButton.onPressed, isNull);
    expect(deleteButton.onPressed, isNull);
  });
}
