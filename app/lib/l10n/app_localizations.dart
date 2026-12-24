import 'package:flutter/widgets.dart';

/// User-selectable UI language preference.
enum AppLanguage {
  system,
  en,
  zh;

  /// Converts this preference to an explicit [Locale], or `null` to follow the OS.
  Locale? toLocale() => switch (this) {
        AppLanguage.system => null,
        AppLanguage.en => const Locale('en'),
        AppLanguage.zh => const Locale('zh'),
      };
}

/// Lightweight, zero-codegen localizations supporting English (`en`) and
/// Simplified Chinese (`zh`).
///
/// English defaults intentionally mirror existing widget labels so callers
/// render consistently even in isolated widget tests without localization
/// delegates registered.
class AppLocalizations {
  const AppLocalizations(this.locale);

  final Locale locale;

  static const supportedLocales = <Locale>[
    Locale('en'),
    Locale('zh'),
  ];

  static const LocalizationsDelegate<AppLocalizations> delegate =
      _AppLocalizationsDelegate();

  static AppLocalizations of(BuildContext context) {
    return Localizations.of<AppLocalizations>(context, AppLocalizations) ??
        const AppLocalizations(Locale('en'));
  }

  bool get isZh => locale.languageCode == 'zh';

  String _t(String en, String zh) => isZh ? zh : en;

  // ---------- Common ----------
  String get appTitle => 'FreshWarden';
  String get cancel => _t('Cancel', '取消');
  String get save => _t('Save', '保存');
  String get saveChanges => _t('Save Changes', '保存更改');
  String get create => _t('Create', '创建');
  String get createItem => _t('Create Item', '创建条目');
  String get delete => _t('Delete', '删除');
  String get edit => _t('Edit', '编辑');
  String get copy => _t('Copy', '复制');
  String get copied => _t('Copied', '已复制');
  String get apply => _t('Apply', '应用');
  String get retry => _t('Retry', '重试');
  String get close => _t('Close', '关闭');
  String get done => _t('Done', '完成');
  String get confirm => _t('Confirm', '确认');
  String get unlock => _t('Unlock', '解锁');
  String get lock => _t('Lock', '锁定');
  String get logOut => _t('Log Out', '退出登录');
  String get back => _t('Back', '返回');
  String get search => _t('Search', '搜索');
  String get generate => _t('Generate', '生成');
  String get regenerate => _t('Regenerate', '重新生成');
  String get upload => _t('Upload', '上传');
  String get download => _t('Download', '下载');
  String get restore => _t('Restore', '恢复');
  String get trash => _t('Trash', '回收站');
  String get moveToOrg => _t('Move to Org', '移至组织');
  String get showPassword => _t('Show password', '显示密码');
  String get hidePassword => _t('Hide password', '隐藏密码');
  String get approve => _t('Approve', '批准');
  String get deny => _t('Deny', '拒绝');
  String get yes => _t('Yes', '是');
  String get no => _t('No', '否');
  String get unsigned => _t('Unsigned', '未签名');
  String get verified => _t('Verified', '已验证');
  String get invalidSignature => _t('Invalid signature', '签名无效');
  String get masterPassword => _t('Master Password', '主密码');
  String get emailAddress => _t('Email Address', '邮箱地址');
  String get notes => _t('Notes', '备注');
  String get favorite => _t('Favorite', '收藏');
  String get folder => _t('Folder', '文件夹');
  String get noFolder => _t('No folder', '无文件夹');
  String get nameRequired => _t('Name *', '名称 *');
  String get itemType => _t('Item Type', '条目类型');

  // ---------- Navigation & Shells ----------
  String get navVault => _t('Vault', '密码库');
  String get navGenerator => _t('Generator', '生成器');
  String get navSettings => _t('Settings', '设置');
  String get filterAll => _t('All', '全部');
  String get filterFavorites => _t('Favorites', '收藏');
  String get filterLogins => _t('Logins', '登录');
  String get filterCards => _t('Cards', '卡片');
  String get filterIdentities => _t('Identities', '身份');
  String get filterNotes => _t('Notes', '安全笔记');
  String get filterSsh => _t('SSH', 'SSH');
  String get filterTrash => _t('Trash', '回收站');
  String get desktopVaultUnlockedTitle =>
      _t('FreshWarden — Vault Unlocked', 'FreshWarden — 已解锁');
  String get quickAccess => _t('Quick Access', '快速访问');
  String get openGenerator => _t('Open Generator', '打开生成器');
  String get syncVault => _t('Sync Vault', '同步密码库');
  String get searchVault => _t('Search vault', '搜索密码库');
  String searchWithShortcut(String shortcut) =>
      _t('Search ($shortcut)', '搜索 ($shortcut)');
  String lockVaultWithShortcut(String shortcut) =>
      _t('Lock Vault ($shortcut)', '锁定密码库 ($shortcut)');
  String createNewItemWithShortcut(String shortcut) =>
      _t('Create a new vault item ($shortcut)', '新建条目 ($shortcut)');
  String get offlineWritesDisabled =>
      _t('Writes disabled while offline', '离线状态下已禁用写入');
  String get noItemsFound => _t('No matching items.', '没有匹配的条目。');
  String get selectItemPrompt =>
      _t('Select an item to view details.', '选择一个条目查看详情。');

  // ---------- Auth & Lock ----------
  String get signInTitle => _t('FreshWarden — Sign In', 'FreshWarden — 登录');
  String get signInSubtitle => _t(
        'Connect to Bitwarden Cloud or your self-hosted Vaultwarden server.',
        '连接到 Bitwarden 官方云或自托管 Vaultwarden 服务器。',
      );
  String get serverLabel => _t('Server', '服务器');
  String get serverUs => _t('US', 'US');
  String get serverEu => _t('EU', 'EU');
  String get serverSelfHosted => _t('Self-hosted', '自托管');
  String get serverUrlLabel => _t('Server URL', '服务器地址');
  String get customCaLabel => _t(
        'Custom CA Certificate (PEM, optional)',
        '自定义 CA 证书（PEM，可选）',
      );
  String get authMethodApiKey => _t('API Key', 'API 密钥');
  String get signInButton => _t('Sign In', '登录');
  String get lockTitle => _t('FreshWarden — Locked', 'FreshWarden — 已锁定');
  String lockedAccountPrefix(String account) =>
      _t('Locked account: $account', '已锁定账户：$account');
  String get twoFactorTitle => _t('Two-Factor Verification', '双重验证 (2FA)');
  String get verificationCode => _t('Verification Code', '验证码');
  String get rememberDevice => _t('Remember this device', '记住此设备');
  String get newDeviceOtpTitle =>
      _t('New Device Verification', '新设备验证');
  String get enterMasterPasswordError =>
      _t('Please enter your master password.', '请输入主密码。');
  String get enterEmailError =>
      _t('Please enter your email address.', '请输入邮箱地址。');
  String get enterServerUrlError =>
      _t('Please enter a valid server URL.', '请输入有效的服务器地址。');

  // ---------- Offline Banner ----------
  String get offlineBannerTitle =>
      _t('Offline Read-Only Mode', '离线只读模式');
  String get offlineBannerBody => _t(
        'Browse, search, copy secrets, and TOTP codes remain available; writes disabled while offline.',
        '仍可浏览、搜索、复制密码及查看动态口令；离线状态下已禁用写入。',
      );
  String get retrySync => _t('Retry Sync', '重试同步');

  // ---------- Generator ----------
  String get generatorTitle => _t('Generator', '生成器');
  String get generatorPasswordTab => _t('Password', '密码');
  String get generatorPassphraseTab => _t('Passphrase', '密码短语');
  String get generatorUsernameTab => _t('Username', '用户名');
  String lengthLabel(int length) => _t('Length: $length', '长度：$length');
  String get uppercaseOption => _t('Uppercase (A–Z)', '大写字母 (A–Z)');
  String get lowercaseOption => _t('Lowercase (a–z)', '小写字母 (a–z)');
  String get numbersOption => _t('Numbers (0–9)', '数字 (0–9)');
  String get symbolsOption => _t('Symbols (!@#\$)', '符号 (!@#\$)');
  String get avoidAmbiguousOption =>
      _t('Avoid ambiguous (O/0/l/1)', '避免易混淆字符 (O/0/l/1)');
  String get wordCountLabel => _t('Words', '词数');
  String get separatorLabel => _t('Separator', '分隔符');
  String get capitalizeOption => _t('Capitalize', '首字母大写');
  String get includeNumberOption => _t('Include number', '包含数字');

  // ---------- Item Detail & Editor ----------
  String get newItem => _t('New Item', '新建条目');
  String get editItem => _t('Edit Item', '编辑条目');
  String get loginCredentials => _t('Login Credentials', '登录凭据');
  String get username => _t('Username', '用户名');
  String get password => _t('Password', '密码');
  String get authenticatorTotp =>
      _t('Authenticator (TOTP)', '动态口令 (TOTP)');
  String get totpKeyField =>
      _t('Authenticator Key (TOTP / otpauth://)', '验证器密钥 (TOTP / otpauth://)');
  String get scanQr => _t('Scan QR', '扫描二维码');
  String get secretSeed => _t('Secret Seed', '密钥种子');
  String get uris => _t('URIs', '网址 (URI)');
  String get uri => _t('URI', '网址');
  String get addUri => _t('Add URI', '添加网址');
  String get noUrisConfigured => _t('No URIs configured.', '未配置网址。');
  String get customFields => _t('Custom Fields', '自定义字段');
  String get addField => _t('Add Field', '添加字段');
  String get noCustomFields => _t('No custom fields.', '无自定义字段。');
  String get attachments => _t('Attachments', '附件');
  String get noAttachments => _t('No attachments.', '无附件。');
  String get saveItemFirstForAttachments => _t(
        'Save this item first to upload encrypted attachments.',
        '请先保存该条目，然后再上传加密附件。',
      );
  String get typeLogin => _t('Login', '登录');
  String get typeCard => _t('Card', '卡片');
  String get typeIdentity => _t('Identity', '身份');
  String get typeSecureNote => _t('Secure Note', '安全笔记');
  String get typeSshKey => _t('SSH Key', 'SSH 密钥');
  String get permanentlyDelete => _t('Delete Permanently', '永久删除');

  // ---------- Settings ----------
  String get settingsTitle => _t('Settings', '设置');
  String get securityAndTimeouts => _t('Security & Timeouts', '安全与超时');
  String get autoLockTimeoutLabel =>
      _t('Auto-lock idle timeout (seconds)', '空闲自动锁定时间（秒）');
  String get autoLockTimeoutHelper =>
      _t('30 – 86400 seconds', '30 – 86400 秒');
  String get clipboardClearLabel =>
      _t('Clipboard auto-clear (seconds)', '剪贴板自动清空（秒）');
  String get clipboardClearHelper => _t('5 – 300 seconds', '5 – 300 秒');
  String get saveTimeouts => _t('Save Timeouts', '保存超时设置');
  String get lockInBackgroundTitle =>
      _t('Lock vault in background', '切入后台自动锁定');
  String get lockInBackgroundSubtitle => _t(
        'Locks automatically when the app is paused or hidden.',
        '当应用暂停或切至后台时自动锁定密码库。',
      );
  String get timeoutAutoLockError => _t(
        'Auto-lock timeout must be between 30 and 86400 seconds.',
        '自动锁定时间必须在 30 到 86400 秒之间。',
      );
  String get timeoutClipboardError => _t(
        'Clipboard auto-clear delay must be between 5 and 300 seconds.',
        '剪贴板自动清空时间必须在 5 到 300 秒之间。',
      );
  String get timeoutSaved => _t('Timeout preferences saved.', '超时设置已保存。');
  String get biometricSectionTitle =>
      _t('Biometric Unlock (Opt-In)', '生物识别解锁（可选）');
  String get enableBiometricTitle =>
      _t('Enable biometric unlock', '启用生物识别解锁');
  String get biometricUnavailableSubtitle => _t(
        'Biometric unlock is unavailable on this device.',
        '此设备不支持或未配置生物识别解锁。',
      );
  String get biometricEnabledStatus => _t(
        'Biometric unlock enabled for this account.',
        '已为此账户启用生物识别解锁。',
      );
  String get biometricDisabledStatus =>
      _t('Biometric unlock disabled.', '已禁用生物识别解锁。');
  String get appearanceTitle => _t('Appearance', '外观');
  String get themeSystem => _t('System', '跟随系统');
  String get themeLight => _t('Light', '浅色');
  String get themeDark => _t('Dark', '深色');
  String get languageTitle => _t('Language', '语言');
  String get languageSystem => _t('System', '跟随系统');
  String get languageEnglish => 'English';
  String get languageChinese => '简体中文';
  String get desktopSectionTitle =>
      _t('Desktop Tray, Hotkey & Auto-Type', '桌面托盘、快捷键与自动输入');
  String get closeToTraySubtitle => _t(
        'Keeps tray icon, global hotkey, Quick Access, and clipboard auto-clear active.',
        '保持托盘图标、全局快捷键、快速访问与剪贴板自动清空持续生效。',
      );
  String get globalHotkeyLabel =>
      _t('Global Quick Access hotkey', '全局快速访问快捷键');
  String hotkeyHelper(String example) =>
      _t('Example: $example', '示例：$example');
  String get hotkeyEmptyError =>
      _t('Global hotkey cannot be empty.', '全局快捷键不能为空。');
  String hotkeyInvalidError(String hotkey, String example) => _t(
        'Invalid hotkey "$hotkey". Use modifiers plus a supported key (e.g., $example or Alt+F12).',
        '快捷键“$hotkey”无效。请使用修饰键加支持的按键（例如 $example 或 Alt+F12）。',
      );
  String hotkeyUpdatedStatus(String hotkey) => _t(
        'Global hotkey updated to "$hotkey".',
        '全局快捷键已更新为“$hotkey”。',
      );
  String get sshAgentSectionTitle =>
      _t('Built-in SSH Agent', '内置 SSH Agent');
  String get sshSocketCopied => _t(
        'Copied SSH_AUTH_SOCK path to clipboard.',
        '已复制 SSH_AUTH_SOCK 路径到剪贴板。',
      );

  // ---------- Tray ----------
  String get trayOpenWindow => _t('Open FreshWarden', '打开 FreshWarden');
  String get trayQuickAccess => _t('Quick Access', '快速访问');
  String get trayLockNow => _t('Lock Now', '立即锁定');
  String get trayQuitUiOnly =>
      _t('Quit UI (keep fw-agent)', '退出界面（仅留 fw-agent）');

  // ---------- Approvals & Dialogs ----------
  String get sshApprovalTitle =>
      _t('SSH Signature Request', 'SSH 签名请求');
  String get passkeyUvTitle =>
      _t('Passkey Verification Required', 'Passkey 用户验证请求');
  String get qrScannerTitle => _t('Scan TOTP QR Code', '扫描 TOTP 二维码');
  String get pasteOtpAuthHint => _t(
        'Paste otpauth:// URI or scan with camera',
        '粘贴 otpauth:// 链接或使用相机扫描',
      );
  String get folderDialogNewTitle => _t('New Folder', '新建文件夹');
  String get folderDialogRenameTitle => _t('Rename Folder', '重命名文件夹');
  String get folderDialogDeleteTitle => _t('Delete Folder', '删除文件夹');
  String get moveToOrgTitle =>
      _t('Move to Organization', '移至组织');
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  bool isSupported(Locale locale) =>
      locale.languageCode == 'en' || locale.languageCode == 'zh';

  @override
  Future<AppLocalizations> load(Locale locale) async =>
      AppLocalizations(locale);

  @override
  bool shouldReload(covariant _AppLocalizationsDelegate old) => false;
}
