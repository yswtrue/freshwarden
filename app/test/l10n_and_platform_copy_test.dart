import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:freshwarden_app/app.dart';
import 'package:freshwarden_app/bridge/fake_bridge.dart';
import 'package:freshwarden_app/bridge/models.dart';
import 'package:freshwarden_app/features/auth/new_device_otp_dialog.dart';
import 'package:freshwarden_app/features/auth/two_factor_dialog.dart';
import 'package:freshwarden_app/features/desktop/passkey_uv_dialog.dart';
import 'package:freshwarden_app/features/desktop/settings_screen.dart';
import 'package:freshwarden_app/features/desktop/ssh_approval_dialog.dart';
import 'package:freshwarden_app/features/desktop/tray_controller.dart';
import 'package:freshwarden_app/features/editor/folder_dialog.dart';
import 'package:freshwarden_app/features/editor/item_editor_pane.dart';
import 'package:freshwarden_app/features/editor/move_to_org_dialog.dart';
import 'package:freshwarden_app/features/mobile/mobile_qr_scanner_sheet.dart';
import 'package:freshwarden_app/features/vault/item_detail_pane.dart';
import 'package:freshwarden_app/features/vault/sidebar_nav.dart';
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

      // Default English fallback (LoginScreen must not display OfflineBanner).
      expect(find.text('FreshWarden — Sign In'), findsOneWidget);
      expect(find.text('Offline Read-Only Mode'), findsNothing);

      // Switch to Simplified Chinese.
      container.read(settingsProvider.notifier).setLanguage(AppLanguage.zh);
      await tester.pumpAndSettle();
      expect(find.text('FreshWarden — 登录'), findsOneWidget);
      expect(find.text('离线只读模式'), findsNothing);

      // Switch back to English.
      container.read(settingsProvider.notifier).setLanguage(AppLanguage.en);
      await tester.pumpAndSettle();
      expect(find.text('FreshWarden — Sign In'), findsOneWidget);
      expect(find.text('Offline Read-Only Mode'), findsNothing);

      // Once unlocked offline, OfflineBanner displays and follows language switches.
      final unlockedFake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
        online: false,
      );
      final unlockedContainer = ProviderContainer(
        overrides: [
          bridgeProvider.overrideWithValue(unlockedFake),
          settingsStorageProvider.overrideWithValue(storage),
        ],
      );
      addTearDown(unlockedContainer.dispose);
      await tester.pumpWidget(
        UncontrolledProviderScope(
          key: const ValueKey('unlocked_offline_l10n'),
          container: unlockedContainer,
          child: const FreshWardenApp(),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Offline Read-Only Mode'), findsOneWidget);

      unlockedContainer
          .read(settingsProvider.notifier)
          .setLanguage(AppLanguage.zh);
      await tester.pumpAndSettle();
      expect(find.text('离线只读模式'), findsOneWidget);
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
      expect(en.last.id, TrayActionId.quitApp);
      expect(zh.last.id, TrayActionId.quitApp);
      expect(en.last.label, 'Quit FreshWarden');
      expect(zh.last.label, '退出 FreshWarden');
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
        'Touch ID / macOS Password',
      );
      expect(
        PlatformCopy.biometricMethodName(TargetPlatform.iOS, en),
        'Face ID / Touch ID / Passcode',
      );
      expect(
        PlatformCopy.biometricMethodName(TargetPlatform.windows, en),
        'Windows Hello',
      );
      expect(
        PlatformCopy.biometricMethodName(TargetPlatform.android, zh),
        'Android 指纹 / 锁屏凭据',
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

  group('Simplified Chinese widget coverage for vault, editor & dialogs', () {
    Widget wrapZh(ProviderContainer container, Widget child) {
      return UncontrolledProviderScope(
        container: container,
        child: MaterialApp(
          locale: const Locale('zh'),
          supportedLocales: AppLocalizations.supportedLocales,
          localizationsDelegates: const [
            AppLocalizations.delegate,
            ...GlobalMaterialLocalizations.delegates,
          ],
          home: Scaffold(body: child),
        ),
      );
    }

    testWidgets('SidebarNav, ItemDetailPane, and TotpTile render in zh',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(fake)],
      );
      addTearDown(container.dispose);
      await container.read(sessionProvider.notifier).initialize();
      await container.read(vaultProvider.notifier).selectItem('item-github');

      await tester.pumpWidget(
        wrapZh(
          container,
          const Row(
            children: [
              SizedBox(width: 240, child: SidebarNav()),
              Expanded(child: ItemDetailPane()),
            ],
          ),
        ),
      );
      await tester.pump(const Duration(milliseconds: 100));

      expect(find.text('全部条目'), findsOneWidget);
      expect(find.text('文件夹'), findsOneWidget);
      expect(find.text('组织'), findsOneWidget);
      expect(find.text('锁定密码库'), findsOneWidget);
      expect(find.text('登录凭据'), findsOneWidget);
      expect(find.text('动态口令 (TOTP)'), findsOneWidget);
      expect(find.text('编辑'), findsOneWidget);
      expect(find.text('移至组织'), findsOneWidget);
    });

    testWidgets('ItemEditorPane renders Simplified Chinese labels and actions',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(fake)],
      );
      addTearDown(container.dispose);
      await container.read(sessionProvider.notifier).initialize();

      await tester.pumpWidget(
        wrapZh(
          container,
          ItemEditorPane(
            onCancel: () {},
            onSaved: (_) {},
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('新建条目'), findsOneWidget);
      expect(find.text('条目类型'), findsOneWidget);
      expect(find.text('名称 *'), findsOneWidget);
      expect(find.text('文件夹'), findsOneWidget);
      expect(find.text('收藏'), findsOneWidget);
      expect(find.text('添加网址'), findsOneWidget);
      expect(find.text('自定义字段'), findsOneWidget);
      expect(find.text('取消'), findsOneWidget);
      expect(find.text('创建条目'), findsOneWidget);
    });

    testWidgets('Auth, approval, folder, move, and QR dialogs render in zh',
        (tester) async {
      final fake = FakeFreshWardenBridge.seeded(
        initialAuthState: SessionAuthState.unlocked,
      );
      final container = ProviderContainer(
        overrides: [bridgeProvider.overrideWithValue(fake)],
      );
      addTearDown(container.dispose);
      await container.read(sessionProvider.notifier).initialize();
      final item = await fake.getItem('item-github');

      await tester.pumpWidget(
        wrapZh(
          container,
          const TwoFactorDialog(
            providers: [
              TwoFactorProvider.authenticator,
              TwoFactorProvider.email,
            ],
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('双重验证 (2FA)'), findsOneWidget);
      expect(find.text('验证方式'), findsOneWidget);
      expect(find.text('记住此设备'), findsOneWidget);

      await tester.pumpWidget(
        wrapZh(container, const NewDeviceOtpDialog(email: 'a@b.test')),
      );
      await tester.pumpAndSettle();
      expect(find.text('新设备验证'), findsOneWidget);
      expect(find.text('新设备邮箱验证码'), findsOneWidget);

      await tester.pumpWidget(
        wrapZh(
          container,
          const SshApprovalDialog(
            event: SshApprovalRequestedEvent(
              requestId: 'r1',
              keyName: 'dev-key',
              host: 'github.com',
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('SSH 签名请求'), findsOneWidget);
      expect(find.text('允许 5 分钟'), findsOneWidget);
      expect(find.text('仅允许一次'), findsOneWidget);

      await tester.pumpWidget(
        wrapZh(
          container,
          const PasskeyUvDialog(
            event: PasskeyUvRequestedEvent(
              requestId: 'uv1',
              rpId: 'example.com',
              origin: 'https://example.com',
              action: 'create',
              userName: 'alice@example.com',
              persistMode: 'create_new',
              targetItemName: 'Example Account',
              uvRequired: false,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Passkey 验证请求'), findsOneWidget);
      expect(find.text('依赖方 (RP)'), findsOneWidget);
      expect(find.text('账号'), findsOneWidget);
      expect(find.text('保存位置'), findsOneWidget);
      expect(find.text('新建登录条目：Example Account'), findsOneWidget);
      expect(find.text('确认保存'), findsOneWidget);

      await tester.pumpWidget(wrapZh(container, const FolderDialog()));
      await tester.pumpAndSettle();
      expect(find.text('新建文件夹'), findsOneWidget);
      expect(find.text('文件夹名称'), findsOneWidget);

      await tester.pumpWidget(wrapZh(container, MoveToOrgDialog(item: item)));
      await tester.pumpAndSettle();
      expect(find.text('目标组织'), findsOneWidget);
      expect(find.text('移动'), findsOneWidget);

      await tester.pumpWidget(wrapZh(container, const MobileQrScannerSheet()));
      await tester.pumpAndSettle();
      expect(find.text('添加 TOTP 验证器'), findsOneWidget);
      expect(find.text('使用相机扫描'), findsOneWidget);
    });
  });
}
