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
  String get filterBankAccounts => _t('Bank', '银行账户');
  String get filterDriversLicenses => _t('License', '驾驶证');
  String get filterPassports => _t('Passport', '护照');
  String get filterTrash => _t('Trash', '回收站');
  String cipherTypeFilterName(String typeKey) => switch (typeKey) {
        'login' => filterLogins,
        'card' => filterCards,
        'identity' => filterIdentities,
        'secureNote' => filterNotes,
        'sshKey' => filterSsh,
        'bankAccount' => filterBankAccounts,
        'driversLicense' => filterDriversLicenses,
        'passport' => filterPassports,
        _ => cipherTypeName(typeKey),
      };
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
  String get emailAndMasterPasswordRequiredError => _t(
        'Email and master password are required.',
        '请输入邮箱和主密码。',
      );
  String get clientIdAndSecretRequiredError => _t(
        'Client ID and client secret are required.',
        '请输入客户端 ID 和客户端密钥。',
      );
  String get clearCaPemTooltip => _t('Clear CA PEM', '清除 CA 证书');
  String get noActiveAccountToUnlockError => _t(
        'No active account is available to unlock.',
        '没有可解锁的活动账户。',
      );
  String unlockRequestedBanner(String reason) =>
      _t('Unlock requested: $reason', '请求解锁：$reason');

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
  String get typeBankAccount => _t('Bank Account', '银行账户');
  String get typeDriversLicense => _t("Driver's License", '驾驶证');
  String get typePassport => _t('Passport', '护照');
  String get bankAccountDetails => _t('Bank Account Details', '银行账户详情');
  String get driversLicenseDetails => _t("Driver's License Details", '驾驶证详情');
  String get passportDetails => _t('Passport Details', '护照详情');
  String get bankName => _t('Bank Name', '银行名称');
  String get nameOnAccount => _t('Name on Account', '户名');
  String get accountType => _t('Account Type', '账户类型');
  String get accountNumber => _t('Account Number', '账号');
  String get routingNumber => _t('Routing Number', '路由号');
  String get branchNumber => _t('Branch Number', '支行号');
  String get pinLabel => _t('PIN', 'PIN 码');
  String get swiftCode => _t('SWIFT Code', 'SWIFT 代码');
  String get ibanLabel => _t('IBAN', 'IBAN');
  String get bankContactPhone => _t('Bank Phone', '银行电话');
  String get dateOfBirth => _t('Date of Birth', '出生日期');
  String get licenseNumber => _t('License Number', '证件号码');
  String get issuingCountry => _t('Issuing Country', '签发国家');
  String get issuingState => _t('Issuing State', '签发州/省');
  String get issueDate => _t('Issue Date', '签发日期');
  String get expirationDate => _t('Expiration Date', '有效期至');
  String get issuingAuthority => _t('Issuing Authority', '签发机关');
  String get licenseClass => _t('License Class', '准驾车型');
  String get surname => _t('Surname', '姓');
  String get givenName => _t('Given Name', '名');
  String get sexLabel => _t('Sex', '性别');
  String get birthPlace => _t('Birth Place', '出生地');
  String get nationality => _t('Nationality', '国籍');
  String get passportNumber => _t('Passport Number', '护照号');
  String get passportType => _t('Passport Type', '护照类型');
  String get nationalIdNumber => _t('National ID', '身份证号');
  String get unnamedField => _t('Unnamed Field', '未命名字段');
  String linkedFieldValue(int id) => _t('Linked (#$id)', '关联字段 (#$id)');
  String get permanentlyDelete => _t('Delete Permanently', '永久删除');

  // ---------- Settings ----------
  String get settingsTitle => _t('Settings', '设置');
  String get securityAndTimeouts => _t('Security & Timeouts', '安全与超时');
  String get autoLockTimeoutLabel =>
      _t('Auto-lock idle timeout (seconds)', '空闲自动锁定时间（秒）');
  String get autoLockTimeoutHelper =>
      _t('30 – 86400 seconds', '30 – 86400 秒');
  String get autoLockOnExitOnlyTitle => _t(
        'Never auto-lock (lock only on app exit)',
        '不自动锁定（仅在应用退出时锁定）',
      );
  String get autoLockOnExitOnlySubtitle => _t(
        'Keep the vault unlocked while the app is running (including in the system tray). Locks only when you lock manually or quit the app.',
        '应用运行期间（含最小化到托盘）保持解锁，仅在手动锁定或退出应用时锁定。',
      );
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
      _t('System Authentication Unlock (Opt-In)', '系统鉴权解锁（可选）');
  String get enableBiometricTitle =>
      _t('Enable system authentication unlock', '启用系统鉴权解锁');
  String get biometricUnavailableSubtitle => _t(
        'System authentication unlock is unavailable on this device.',
        '此设备不支持或未配置系统鉴权解锁。',
      );
  String get biometricEnabledStatus => _t(
        'System authentication unlock enabled for this account.',
        '已为此账户启用系统鉴权解锁。',
      );
  String get biometricDisabledStatus =>
      _t('System authentication unlock disabled.', '已禁用系统鉴权解锁。');
  String get autoPromptSystemAuthTitle =>
      _t('Auto-prompt system authentication when locked', '锁定时自动弹出系统鉴权');
  String get autoPromptSystemAuthSubtitle => _t(
        'Automatically opens the OS password/biometric prompt once when entering the lock screen or returning to the app.',
        '进入锁定页面或回到前台时自动弹出一次系统密码或指纹/面容验证窗口。',
      );
  String get unlockWithSystemAuth =>
      _t('Unlock with System Authentication', '使用系统鉴权解锁');
  String lockSoftwareGatedNotice(String? detail) {
    final suffix = (detail != null && detail.isNotEmpty) ? ' $detail' : '';
    return _t(
      'This unlock method is software-gated and provides lower security than hardware-bound biometrics.$suffix',
      '此系统鉴权解锁方式属于软件门控，安全性低于硬件绑定的生物识别。$suffix',
    );
  }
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
        'Hides to tray and keeps hotkey, Quick Access, and clipboard auto-clear active. When off, closing the window exits both the app and fw-agent.',
        '关闭窗口时隐藏到托盘并保持快捷键、快速访问与剪贴板自动清空生效；关闭此选项后将同时退出客户端与 fw-agent。',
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
  String get trayQuitApp => _t('Quit FreshWarden', '退出 FreshWarden');

  // ---------- Approvals & Dialogs ----------
  String get sshApprovalTitle =>
      _t('SSH Signature Request', 'SSH 签名请求');
  String get passkeyUvTitle =>
      _t('Passkey Verification Required', 'Passkey 用户验证请求');
  String get unlockRequestedTitle =>
      _t('Unlock Requested', '请求解锁');
  String unlockRequestedDialogBody(String reason) => _t(
        'Sign in to FreshWarden to continue.\n\nReason: $reason',
        '请登录 FreshWarden 以继续操作。\n\n原因：$reason',
      );
  String get ok => _t('OK', '确定');
  String get unlockNotificationTitle =>
      _t('Unlock FreshWarden', 'FreshWarden 需要解锁');
  String sshNotificationBody(String keyName, String host) =>
      '$keyName · $host';
  String get passkeyNotificationTitle =>
      _t('Passkey Verification', 'Passkey 身份验证请求');
  String get saveCredentialNotificationTitle =>
      _t('Save or Update Login', '保存或更新登录凭证');
  String get saveCredentialNotificationBody => _t(
        'Review the captured login credentials in FreshWarden.',
        '请在 FreshWarden 中确认保存或更新捕获的登录凭证。',
      );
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
  String get verify => _t('Verify', '验证');

  // ---------- 2FA & New Device OTP ----------
  String newDeviceOtpBody(String emailSuffix) => _t(
        'A verification code was sent to your email$emailSuffix because this is a new device.',
        '由于这是一台新设备，验证码已发送至您的邮箱$emailSuffix。',
      );
  String get newDeviceEmailCodeLabel =>
      _t('New Device Email Code', '新设备邮箱验证码');
  String get enterEmailOtpError => _t(
        'Please enter the verification code sent to your email.',
        '请输入发送至您邮箱的验证码。',
      );
  String get twoFactorAuthTitle =>
      _t('Two-Factor Authentication', '双重验证 (2FA)');
  String get twoFactorAuthBody => _t(
        'Enter the verification code from your second factor to finish signing in.',
        '请输入您的第二重验证码以完成登录。',
      );
  String get verificationMethodLabel => _t('Verification Method', '验证方式');
  String methodPrefix(String label) => _t('Method: $label', '验证方式：$label');
  String get enterTwoFactorCodeError =>
      _t('Please enter a verification code.', '请输入验证码。');
  String get twoFactorTotpLabel =>
      _t('Authenticator App (TOTP)', '验证器应用 (TOTP)');
  String get twoFactorEmailLabel => _t('Email Verification', '邮箱验证');
  String get twoFactorDuoLabel => _t('Duo Security', 'Duo 安全验证');
  String get twoFactorYubiKeyLabel => _t('YubiKey OTP', 'YubiKey OTP');
  String get twoFactorU2fLabel =>
      _t('FIDO U2F Security Key', 'FIDO U2F 安全密钥');
  String get twoFactorRememberLabel =>
      _t('Remembered Device Token', '已记住设备令牌');
  String get twoFactorOrgDuoLabel => _t('Organization Duo', '组织 Duo');
  String get twoFactorWebAuthnLabel => _t('FIDO2 / WebAuthn', 'FIDO2 / WebAuthn');

  // ---------- SSH & Passkey UV Approval ----------
  String get sshApprovalBody => _t(
        'An SSH client is requesting a signature using the following key:',
        'SSH 客户端正请求使用以下密钥进行签名：',
      );
  String get sshKeyLabel => _t('Key', '密钥');
  String get sshHostContextLabel => _t('Host / Context', '主机 / 上下文');
  String sshUnverifiedUserHostWarning(String user) => _t(
        'Unverified destination host: SSH only provided the username "$user". The target server cannot be verified from this signing request.',
        '目标主机未经验证：SSH 仅提供了用户名“$user”，无法从此签名请求验证目标服务器。',
      );
  String get sshUnverifiedHostWarning => _t(
        'Unverified host: the SSH client did not provide a recognizable host or context. Only approve if you just initiated this SSH operation.',
        '主机未经验证：SSH 客户端未提供可识别的主机或上下文。请仅在您刚发起该 SSH 操作时批准。',
      );
  String get allowFiveMinutes => _t('Allow 5 min', '允许 5 分钟');
  String get allowUntilLock => _t('Until locked', '直到重新锁定');
  String get allowOnce => _t('Allow once', '仅允许一次');
  String get passkeyUvTitleFull =>
      _t('Passkey Verification Request', 'Passkey 验证请求');
  String get passkeyUvBody => _t(
        'A site requires user verification to complete this passkey operation:',
        '网站需要用户验证以完成此 Passkey 操作：',
      );
  String get relyingPartyLabel => _t('Relying Party', '依赖方 (RP)');
  String get originLabel => _t('Origin', '来源 (Origin)');
  String get actionLabel => _t('Action', '操作');
  String passkeyVerifyReason(String action, String rpId) => _t(
        'Verify passkey $action for $rpId',
        '验证 $rpId 的 Passkey 操作（$action）',
      );
  String passkeyBioFailedWithError(String error) => _t(
        'Biometric verification failed: $error. Passkey request was not approved.',
        '生物识别验证失败：$error。未批准该 Passkey 请求。',
      );
  String get passkeyBioFailed => _t(
        'Biometric verification failed. Passkey request was not approved.',
        '生物识别验证失败，未批准该 Passkey 请求。',
      );
  String get passkeySoftwareGatedFallback => _t(
        'OS biometric verification on this platform is software-gated.',
        '此平台上的系统生物识别验证属于软件门控。',
      );
  String get verifyWithBiometrics =>
      _t('Verify with Biometrics', '使用生物识别验证');
  String get continueWithoutUv =>
      _t('Continue without UV', '不使用 UV 继续');
  String get passkeyAccountLabel => _t('Account', '账号');
  String get passkeySaveTargetLabel => _t('Save to', '保存位置');
  String passkeyPersistCreateNew(String name) => _t(
        'New login item: $name',
        '新建登录条目：$name',
      );
  String passkeyPersistAttachExisting(String name) => _t(
        'Attach to existing item: $name',
        '绑定到已有条目：$name',
      );
  String get passkeyConfirmAndSave => _t('Confirm & Save', '确认保存');
  String get passkeyVerifyWithMasterPassword =>
      _t('Verify with master password', '使用主密码验证');
  String get passkeyUseMasterPasswordOption =>
      _t('Use master password instead', '改用主密码验证');
  String get passkeyMasterPasswordLabel => _t('Master Password', '主密码');
  String get passkeyMasterPasswordRequiredNotice => _t(
        'Biometrics are unavailable. Enter your master password to verify this passkey request.',
        '当前无可用生物识别，请输入主密码以完成本次通行密钥验证。',
      );
  String get passkeyMasterPasswordEmpty => _t(
        'Please enter your master password.',
        '请输入主密码。',
      );
  String get passkeyMasterPasswordInvalid => _t(
        'Incorrect master password. Please try again.',
        '主密码错误，请重试。',
      );
  String get passkeySaveConfirmNotice => _t(
        'Confirm saving this passkey to your vault.',
        '请确认将该通行密钥保存到你的密码库。',
      );

  // ---------- TOTP Tile ----------
  String totpCopiedAutoClear(int seconds) => _t(
        'TOTP copied to clipboard — auto-clears in ${seconds}s',
        '动态口令已复制 — 将在 $seconds 秒后自动清空',
      );
  String get copyTotpCode => _t('Copy TOTP code', '复制动态口令');
  String get hideTotpSeed => _t('Hide TOTP seed', '隐藏密钥种子');
  String get revealTotpSeed => _t('Reveal TOTP seed', '显示密钥种子');
  String copiedAutoClear(int seconds) => _t(
        'Copied — auto-clears in ${seconds}s',
        '已复制 — 将在 $seconds 秒后自动清空',
      );
  String copiedLabelAutoClear(String label, int seconds) => _t(
        '$label copied — auto-clears in ${seconds}s',
        '$label 已复制 — 将在 $seconds 秒后自动清空',
      );
  String copiedToClipboardAutoClear(int seconds) => _t(
        'Copied to clipboard — auto-clears in ${seconds}s',
        '已复制到剪贴板 — 将在 $seconds 秒后自动清空',
      );

  // ---------- Sidebar & List ----------
  String get allItems => _t('All Items', '全部条目');
  String get sectionTypes => _t('TYPES', '类型');
  String get sectionFolders => _t('FOLDERS', '文件夹');
  String get sectionOrganizations => _t('ORGANIZATIONS', '组织');
  String get createFolder => _t('Create folder', '新建文件夹');
  String get noFolders => _t('No folders', '无文件夹');
  String get noOrganizations => _t('No organizations', '无组织');
  String manageFolder(String name) => _t('Manage folder $name', '管理文件夹 $name');
  String get rename => _t('Rename', '重命名');
  String get lockVault => _t('Lock Vault', '锁定密码库');
  String get newShort => _t('New', '新建');
  String get clearSearch => _t('Clear search', '清空搜索');
  String cipherTypeName(String typeKey) => switch (typeKey) {
        'login' => typeLogin,
        'card' => typeCard,
        'identity' => typeIdentity,
        'secureNote' => typeSecureNote,
        'sshKey' => typeSshKey,
        'bankAccount' => typeBankAccount,
        'driversLicense' => typeDriversLicense,
        'passport' => typePassport,
        _ => typeKey,
      };

  // ---------- Quick Access ----------
  String get quickAccessLockedMessage => _t(
        'Vault is locked. Unlock FreshWarden to use Quick Access.',
        '密码库已锁定。请先解锁 FreshWarden 以使用快速访问。',
      );
  String get closeEsc => _t('Close (Esc)', '关闭 (Esc)');
  String get quickAccessSearchHint => _t(
        'Quick Access — fuzzy search vault (Esc to hide)',
        '快速访问 — 模糊搜索密码库（按 Esc 隐藏）',
      );
  String get quickAccessShortcutsHint => _t(
        'Enter: Copy  •  Shift+Enter: Auto-Type  •  Esc: Hide',
        'Enter：复制密码  •  Shift+Enter：自动输入  •  Esc：隐藏',
      );
  String get copySecret => _t('Copy Secret', '复制密码');
  String get copyTotpShort => _t('Copy TOTP', '复制动态口令');
  String get autoTypeAction => _t('Auto-Type', '自动输入');
  String quickAccessCopiedSecret(String name, int seconds) => _t(
        'Copied secret for "$name" — clears in ${seconds}s',
        '已复制「$name」的密码 — $seconds 秒后自动清空',
      );
  String quickAccessCopiedTotp(String name, int remainingSecs) => _t(
        'Copied TOTP for "$name" (${remainingSecs}s left)',
        '已复制「$name」的动态口令（剩余 $remainingSecs 秒）',
      );
  String quickAccessAutoTyped(String name) => _t(
        'Auto-Typed credentials for "$name".',
        '已自动输入「$name」的凭据。',
      );
  String quickAccessNoCopyableSecret(String name) => _t(
        'No copyable secret stored on "$name".',
        '「$name」没有可复制的密钥。',
      );
  String quickAccessNoTotpSecret(String name) => _t(
        'No TOTP secret configured for "$name".',
        '「$name」未配置动态口令密钥。',
      );
  String get quickAccessAutoTypeLoginOnly => _t(
        'Auto-Type is supported only for Login items.',
        '自动输入仅支持登录条目。',
      );
  String get copyPassword => _t('Copy Password', '复制密码');
  String get noMatchingVaultItems =>
      _t('No matching vault items.', '没有匹配的密码库条目。');

  // ---------- Settings (Auto-Type & SSH Agent) ----------
  String autoTypeStatusTitle(String session, bool available) => _t(
        'Auto-Type ($session) — ${available ? 'Available' : 'Restricted'}',
        '自动输入 ($session) — ${available ? '可用' : '受限'}',
      );
  String get macOsAccessibilityNotificationBody => _t(
        'Auto-Type needs macOS Accessibility permission. Click this notification to open System Settings.',
        '自动输入需要 macOS 辅助功能权限。点击此通知即可打开系统设置。',
      );
  String get macOsAccessibilityGranted => _t(
        'macOS Accessibility permission: Granted',
        'macOS 辅助功能权限：已授权',
      );
  String get macOsAccessibilityNotGranted => _t(
        'macOS Accessibility permission: Not granted',
        'macOS 辅助功能权限：未授权',
      );
  String get macOsAccessibilityGuide => _t(
        'Enable FreshWarden in System Settings → Privacy & Security → Accessibility. After reinstalling an ad-hoc build, remove (-) and re-add (+) FreshWarden.',
        '请在「系统设置 → 隐私与安全性 → 辅助功能」中勾选 FreshWarden（覆盖安装新版后请先点「-」删除再点「+」重新添加）。',
      );
  String get openAccessibilitySettingsButton =>
      _t('Open Accessibility Settings', '打开辅助功能设置');
  String get refreshPermissionStatusButton =>
      _t('Refresh Status', '刷新状态');
  String get sshAgentTitle => _t('SSH Agent', 'SSH Agent');
  String get refreshSshAgentStatus =>
      _t('Refresh SSH Agent status', '刷新 SSH Agent 状态');
  String sshAgentQueryError(String err) => _t(
        'Unable to query SSH Agent status: $err',
        '无法查询 SSH Agent 状态：$err',
      );
  String sshAgentStatusLabel(bool running) => _t(
        running ? 'Status: Running' : 'Status: Stopped',
        running ? '状态：运行中' : '状态：已停止',
      );
  String sshAgentKeysCount(int count) => _t('Keys: $count', '密钥数：$count');
  String get copySshAuthSock => _t('Copy SSH_AUTH_SOCK', '复制 SSH_AUTH_SOCK');
  String get sshFallbackNotice => _t(
        'Default SSH agent socket or pipe is already in use; FreshWarden is using a fallback endpoint.',
        '默认 SSH Agent 套接字或管道已被占用，FreshWarden 正在使用备用端点。',
      );

  // ---------- Generator Extras ----------
  String get copyGeneratedValue => _t('Copy generated value', '复制生成结果');
  String get lengthTitle => _t('Length', '长度');
  String get avoidAmbiguousShort => _t('Avoid Ambiguous', '避免易混淆字符');
  String get numberOfWords => _t('Number of Words', '单词数量');
  String wordsCountLabel(int count) => _t('Words: $count', '词数：$count');
  String get separatorHyphen => _t('Hyphen (-)', '连字符 (-)');
  String get separatorDot => _t('Dot (.)', '点 (.)');
  String get separatorUnderscore => _t('Underscore (_)', '下划线 (_)');
  String get separatorSpace => _t('Space', '空格');
  String get capitalizeWords => _t('Capitalize words', '单词首字母大写');

  // ---------- Item Detail Pane ----------
  String get selectItemToInspect =>
      _t('Select an item to inspect details.', '选择一个条目以查看详情。');
  String get signatureInvalidBannerTitle => _t(
        'Signature Verification Failed (SignatureInvalid)',
        '签名验证失败 (SignatureInvalid)',
      );
  String get signatureInvalidBannerBody => _t(
        'Cryptographic signature verification failed for this payload. Editing and deletion are blocked to prevent tampering.',
        '此条目的密码学签名校验失败。为防止篡改，已阻止编辑与删除。',
      );
  String get readOnlyCollectionBanner => _t(
        'Read-Only Collection — Editing and deletion are disabled.',
        '只读集合 — 已禁用编辑与删除。',
      );
  String get copyNotes => _t('Copy notes', '复制备注');
  String copyField(String label) => _t('Copy $label', '复制$label');
  String get offlineModeLabel => _t('Offline mode', '离线模式');
  String get emptySecureNote => _t('Empty secure note.', '空安全笔记。');
  String get encryptedNoteBelow =>
      _t('Encrypted note content displayed below.', '加密笔记内容显示在下方。');
  String get noUsernameOrPassword =>
      _t('No username or password saved.', '未保存用户名或密码。');
  String get passkeys => _t('Passkeys', '通行密钥 (Passkeys)');
  String get cardDetails => _t('Card Details', '卡片详情');
  String get cardholder => _t('Cardholder', '持卡人');
  String get cardBrand => _t('Brand', '卡组织');
  String get cardNumber => _t('Card Number', '卡号');
  String get expiration => _t('Expiration', '有效期');
  String get securityCode => _t('Security Code', '安全码');
  String get identityDetails => _t('Identity Details', '身份详情');
  String get fullName => _t('Full Name', '全名');
  String get email => _t('Email', '邮箱');
  String get phone => _t('Phone', '电话');
  String get company => _t('Company', '公司');
  String get address => _t('Address', '地址');
  String get ssn => _t('SSN', '社保号 (SSN)');
  String get passport => _t('Passport', '护照号');
  String get license => _t('License', '驾驶证');
  String get sshKeyDetails => _t('SSH Key Details', 'SSH 密钥详情');
  String get publicKey => _t('Public Key', '公钥');
  String get privateKey => _t('Private Key', '私钥');
  String get fingerprint => _t('Fingerprint', '指纹');
  String copiedFieldAutoClear(String label, int seconds) => _t(
        '$label copied to clipboard — auto-clears in ${seconds}s',
        '$label 已复制到剪贴板 — 将在 $seconds 秒后自动清空',
      );

  // ---------- Editor Fields ----------
  String get cardholderName => _t('Cardholder Name', '持卡人姓名');
  String get cardBrandHint =>
      _t('Brand (Visa, Mastercard, Amex, ...)', '卡组织（Visa、Mastercard、Amex 等）');
  String get hideCardNumber => _t('Hide card number', '隐藏卡号');
  String get showCardNumber => _t('Show card number', '显示卡号');
  String get expMonthLabel => _t('Exp. Month (MM)', '过期月份 (MM)');
  String get expYearLabel => _t('Exp. Year (YYYY)', '过期年份 (YYYY)');
  String get hideCode => _t('Hide code', '隐藏安全码');
  String get showCode => _t('Show code', '显示安全码');
  String get keyFingerprintLabel => _t('Key Fingerprint', '密钥指纹');
  String get hide => _t('Hide', '隐藏');
  String get revealOrEdit => _t('Reveal / Edit', '显示 / 编辑');
  String get titleLabel => _t('Title', '称谓');
  String get firstNameLabel => _t('First Name', '名');
  String get middleNameLabel => _t('Middle Name', '中间名');
  String get lastNameLabel => _t('Last Name', '姓');
  String get address1Label => _t('Address 1', '地址 1');
  String get address2Label => _t('Address 2', '地址 2');
  String get address3Label => _t('Address 3', '地址 3');
  String get cityLabel => _t('City', '城市');
  String get stateRegionLabel => _t('State / Region', '州 / 省 / 地区');
  String get postalCodeLabel => _t('Postal Code', '邮政编码');
  String get countryLabel => _t('Country', '国家 / 地区');
  String get ssnNationalIdLabel => _t('SSN / National ID', '社保号 / 身份证号');
  String get hideSsn => _t('Hide SSN', '隐藏社保号');
  String get showSsn => _t('Show SSN', '显示社保号');
  String get passportNumberLabel => _t('Passport Number', '护照号');
  String get hidePassport => _t('Hide passport', '隐藏护照号');
  String get showPassport => _t('Show passport', '显示护照号');
  String get licenseNumberLabel => _t('License Number', '驾驶证号');
  String get hideLicense => _t('Hide license', '隐藏驾驶证号');
  String get showLicense => _t('Show license', '显示驾驶证号');
  String get generateStrongPassword =>
      _t('Generate strong password', '生成强密码');
  String get hideTotpSecret => _t('Hide TOTP secret', '隐藏 TOTP 密钥');
  String get showTotpSecret => _t('Show TOTP secret', '显示 TOTP 密钥');
  String get scanQrFromScreen =>
      _t('Scan otpauth:// QR code from screen', '从屏幕扫描 otpauth:// 二维码');
  String uriIndexedLabel(int index) => _t('URI $index', '网址 $index');
  String get matchDetectionLabel => _t('Match Detection', '匹配规则');
  String get removeUri => _t('Remove URI', '移除网址');
  String uriMatchName(String? key) => switch (key) {
        null => _t('Default', '默认'),
        'baseDomain' => _t('Base Domain', '主域名'),
        'host' => _t('Host', '主机名'),
        'startsWith' => _t('Starts With', '前缀匹配'),
        'exact' => _t('Exact', '精确匹配'),
        'regex' => _t('Regex', '正则表达式'),
        'never' => _t('Never', '从不匹配'),
        _ => key,
      };
  String passkeysAttachedNotice(int count) => _t(
        '$count passkey(s) attached — preserved on save.',
        '已绑定 $count 个通行密钥 — 保存时将保留。',
      );

  // ---------- Folder Dialog ----------
  String get folderOfflineError => _t(
        'Folder changes are disabled in offline mode.',
        '离线模式下已禁用文件夹修改。',
      );
  String get folderNameEmptyError =>
      _t('Folder name cannot be empty.', '文件夹名称不能为空。');
  String get folderOfflineNotice => _t(
        'Offline read-only mode: folder edits are disabled.',
        '离线只读模式：已禁用文件夹编辑。',
      );
  String get folderNameLabel => _t('Folder Name', '文件夹名称');
  String deleteFolderConfirmBody(String name) => _t(
        'Delete folder "$name"? Items inside will be moved to "No folder".',
        '确定删除文件夹“$name”吗？其中条目将移至“无文件夹”。',
      );

  // ---------- Attachments ----------
  String get uploadAttachmentTitle => _t('Upload Attachment', '上传附件');
  String get localFilePathLabel => _t('Local file path', '本地文件路径');
  String get invalidFileNameError => _t('Invalid file name.', '文件名无效。');
  String get attachmentTooLargeError => _t(
        'Attachment exceeds maximum allowed size (10 MiB).',
        '附件超过最大允许大小（10 MiB）。',
      );
  String get saveAttachmentTitle => _t('Save Attachment', '保存附件');
  String get destinationFilePathLabel =>
      _t('Destination file path', '目标保存路径');
  String get attachmentUploadDisabled => _t(
        'Attachment upload is disabled in the current state.',
        '当前状态下已禁用附件上传。',
      );
  String uploadedFileNotice(String name) =>
      _t('Uploaded "$name".', '已上传“$name”。');
  String savedFileNotice(String name, int bytes) =>
      _t('Saved "$name" ($bytes bytes).', '已保存“$name”（$bytes 字节）。');
  String downloadFileTooltip(String name) => _t('Download $name', '下载 $name');

  // ---------- Move to Org & V2->V1 Downgrade ----------
  String get downgradeDialogTitle => _t(
        'Confirm v2 → v1 Encryption Downgrade',
        '确认 v2 → v1 加密降级',
      );
  String downgradeDialogBody(String itemName, String orgName) => _t(
        'Moving "$itemName" into "$orgName" will downgrade its encryption from '
            'authenticated v2 to legacy v1 and remove v2 cryptographic signature protection.\n\n'
            'Are you sure you want to proceed with this downgrade?',
        '将“$itemName”移至组织“$orgName”会将其加密方式从带签名的 v2 降级为旧版 v1，并移除 v2 密码学签名保护。\n\n'
            '确定要继续降级吗？',
      );
  String get confirmDowngrade => _t('Confirm Downgrade', '确认降级');
  String moveItemToOrgTitle(String name) =>
      _t('Move "$name" to Organization', '将“$name”移至组织');
  String get targetOrganizationLabel => _t('Target Organization', '目标组织');
  String get selectOrganizationHint => _t('Select organization', '选择组织');
  String get noOrganizationsAvailable => _t(
        'No organizations are available on this account.',
        '此账户暂无可用组织。',
      );
  String get moveOfflineNotice => _t(
        'Offline read-only mode: moving items is disabled.',
        '离线只读模式：已禁用移动条目。',
      );
  String get collectionsLabel => _t('Collections', '集合');
  String get noCollectionsInOrg =>
      _t('No collections in this organization.', '此组织暂无集合。');
  String get move => _t('Move', '移动');
  String get readOnlySuffix => _t(' (Read-Only)', '（只读）');
  String get unsupportedProfileSuffix =>
      _t(' (Unsupported profile)', '（不支持的加密版本）');
  String downgradeBannerWarning(String orgName) => _t(
        'Downgrade warning: this v2 item will be downgraded to v1 when moved to $orgName. Confirmation will be requested before saving.',
        '降级警告：移至 $orgName 后此 v2 条目将被降级为 v1。保存前会要求您再次确认。',
      );
  String get itemCannotBeMovedError => _t(
        'This item can no longer be moved in its current state.',
        '此条目当前状态下无法移动。',
      );
  String get selectTargetOrgError =>
      _t('Select a target organization.', '请选择目标组织。');
  String get selectedOrgUnavailableError => _t(
        'Selected organization is no longer available.',
        '所选组织已不可用。',
      );
  String get unknownOrgProfileError => _t(
        'Cannot move item to an organization with unknown encryption profile.',
        '无法将条目移动到加密版本未知的组织。',
      );
  String get selectWritableCollectionError => _t(
        'Select at least one writable collection.',
        '请至少选择一个可写集合。',
      );
  String get collectionReadOnlyOrUnavailableError => _t(
        'One or more selected collections are read-only or unavailable.',
        '所选集合中存在只读或不可用的集合。',
      );

  // ---------- Mobile QR Scanner Sheet ----------
  String get addTotpTitle => _t('Add TOTP Authenticator', '添加 TOTP 验证器');
  String get addTotpSubtitle => _t(
        'Scan a QR code with your camera or paste an otpauth:// URI manually.',
        '使用相机扫描二维码，或手动粘贴 otpauth:// 链接。',
      );
  String get scanning => _t('Scanning…', '扫描中…');
  String get scanWithCamera => _t('Scan with Camera', '使用相机扫描');
  String get pasteOtpUriLabel => _t('Paste otpauth:// URI', '粘贴 otpauth:// 链接');
  String get useUri => _t('Use URI', '使用此链接');
  String get qrScannerUnavailable => _t(
        'Camera QR scanner is unavailable on this device. Paste an otpauth:// URI below.',
        '此设备无法使用相机扫码，请在下方粘贴 otpauth:// 链接。',
      );
  String get qrScannerLaunchFailed => _t(
        'Failed to launch camera QR scanner. Paste an otpauth:// URI below.',
        '启动相机扫码失败，请在下方粘贴 otpauth:// 链接。',
      );

  // ---------- Item Editor Pane ----------
  String get editorNameRequiredError =>
      _t('Item name is required.', '条目名称不能为空。');
  String get editorSignatureInvalidNotice => _t(
        'Editing blocked: cryptographic signature verification failed (SignatureInvalid).',
        '已阻止编辑：密码学签名校验失败 (SignatureInvalid)。',
      );
  String get editorReadOnlyNotice => _t(
        'Editing blocked: this item belongs to a read-only collection.',
        '已阻止编辑：此条目属于只读集合。',
      );
  String get editorCustomFieldName => _t('Field Name', '字段名称');
  String get editorCustomFieldValue => _t('Value', '值');
  String get editorCustomFieldType => _t('Field Type', '字段类型');
  String get customFieldText => _t('Text', '文本');
  String get customFieldHidden => _t('Hidden', '隐藏文本');
  String get customFieldBoolean => _t('Boolean', '布尔值');
  String get customFieldLinked => _t('Linked', '关联');
  String get removeField => _t('Remove field', '移除字段');
  String get editorSigInvalidSaveMsg => _t(
        'Saving edits to this item is blocked because cryptographic signature verification failed.',
        '由于密码学签名校验失败，已阻止保存对此条目的修改。',
      );
  String get editorReadOnlyBannerTitle => _t('Read-Only Collection', '只读集合');
  String get editorReadOnlySaveMsg => _t(
        'This organization collection is read-only. Saving edits is disabled.',
        '此组织集合为只读，已禁用保存修改。',
      );
  String get editorOfflineSaveMsg => _t(
        'Cannot save item changes while offline. Reconnect and sync before saving.',
        '离线状态下无法保存修改，请重新联网并同步后再保存。',
      );
  String get editorSecureNoteInfo => _t(
        'Secure note contents are encrypted and stored in the Notes field below.',
        '安全笔记内容会加密保存在下方的“备注”字段中。',
      );
  String get fieldTypeShort => _t('Type', '类型');
  String get fieldNameShort => _t('Name', '名称');
  String get linkedIdLabel => _t('Linked ID', '关联 ID');
  String get trueLabel => _t('True', '是');
  String get falseLabel => _t('False', '否');
  String get hideValue => _t('Hide value', '隐藏值');
  String get showValue => _t('Show value', '显示值');
  String get moveUp => _t('Move up', '上移');
  String get moveDown => _t('Move down', '下移');

  // Account & vault data actions (export, change master password, delete account)
  String get accountActionsTitle => _t('Account & Vault Data', '账户与密码库数据');
  String get accountActionsOfflineNotice => _t(
        'Changing master password and deleting your account require an online connection.',
        '修改主密码和删除账户需要联网登录状态。',
      );
  String get exportVaultButton => _t('Export Vault', '导出密码库');
  String get exportVaultSubtitle => _t(
        'Export decrypted JSON, CSV, or password-protected encrypted JSON.',
        '导出为明文 JSON、CSV 或密码保护的加密 JSON。',
      );
  String get exportVaultDialogTitle => _t('Export Vault', '导出密码库');
  String get exportFormatLabel => _t('Export format', '导出格式');
  String get exportFormatJson => _t('JSON (unencrypted)', 'JSON（明文）');
  String get exportFormatCsv => _t('CSV (unencrypted)', 'CSV（明文）');
  String get exportFormatEncryptedJson =>
      _t('Encrypted JSON (password-protected)', '加密 JSON（密码保护）');
  String get masterPasswordLabel => _t('Master password', '主密码');
  String get exportPasswordLabel => _t('Export password', '导出密码');
  String get confirmExportPasswordLabel =>
      _t('Confirm export password', '确认导出密码');
  String get exportOutputPathLabel =>
      _t('Output file path (optional)', '输出文件路径（可选）');
  String get exportOutputPathHelper => _t(
        'Leave blank to copy the exported payload to clipboard.',
        '留空则将导出内容复制到剪贴板。',
      );
  String get exportConfirmAction => _t('Export', '导出');
  String get exportPasswordMismatch =>
      _t('Export passwords do not match.', '两次输入的导出密码不一致。');
  String get exportPasswordRequired =>
      _t('Enter an export password.', '请输入导出密码。');
  String get masterPasswordRequired =>
      _t('Enter your master password.', '请输入主密码。');
  String exportSavedStatus(String format, String path) => _t(
        'Exported vault ($format) to $path.',
        '已将密码库（$format）导出到 $path。',
      );
  String exportCopiedStatus(String format) => _t(
        'Exported vault ($format) copied to clipboard.',
        '已将密码库（$format）导出内容复制到剪贴板。',
      );

  String get changePasswordButton => _t('Change Master Password', '修改主密码');
  String get changePasswordSubtitle => _t(
        'Rotate your master password and lock the current session.',
        '更换主密码并锁定当前会话，需使用新密码重新登录。',
      );
  String get changePasswordDialogTitle =>
      _t('Change Master Password', '修改主密码');
  String get currentPasswordLabel => _t('Current master password', '当前主密码');
  String get newPasswordLabel => _t('New master password', '新主密码');
  String get confirmNewPasswordLabel =>
      _t('Confirm new master password', '确认新主密码');
  String get newPasswordHintLabel =>
      _t('Master password hint (optional)', '主密码提示（可选）');
  String get newPasswordMismatch =>
      _t('New master passwords do not match.', '两次输入的新主密码不一致。');
  String get passwordsRequired =>
      _t('Current and new master passwords are required.', '请输入当前主密码和新主密码。');
  String get changePasswordSuccess => _t(
        'Master password changed. Please sign in with your new password.',
        '主密码已修改，请使用新主密码重新登录。',
      );

  String get deleteAccountButton => _t('Delete Account', '删除账户');
  String get deleteAccountSubtitle => _t(
        'Permanently delete your account from the server and wipe local data.',
        '永久删除服务器账户并清除本地所有密码库数据。',
      );
  String get deleteAccountDialogTitle => _t('Delete Account', '删除账户');
  String get deleteAccountWarning => _t(
        'This action is permanent and cannot be undone. All vault data on the server and in local cache will be destroyed.',
        '此操作不可撤销！服务器与本地缓存中的所有密码库数据将被永久删除。',
      );
  String get deleteAccountTypeConfirmLabel =>
      _t('Type DELETE to confirm', '输入 DELETE 以确认');
  String get deleteAccountConfirmError =>
      _t('Type DELETE exactly to confirm account deletion.', '请准确输入 DELETE 以确认删除。');
  String get deleteAccountSuccess => _t(
        'Account deleted and local vault data purged.',
        '账户已删除，本地数据已清除。',
      );
  String get cancelAction => _t('Cancel', '取消');
  String get saveAction => _t('Save', '保存');

  // Browser extension / Native Messaging host installer
  String get browserExtensionTitle =>
      _t('Browser Extension (Native Messaging)', '浏览器扩展连接（Native Messaging）');
  String get browserExtensionSubtitle => _t(
        'Register FreshWarden so Chromium, Chrome, Brave, Edge, or Firefox extensions can connect.',
        '注册 FreshWarden 宿主配置，解决浏览器扩展提示“Specified native messaging host not found”问题。',
      );
  String get nmBrowserLabel => _t('Browser', '浏览器');
  String get nmExtensionIdLabel => _t('Extension ID', '扩展 ID');
  String get nmExtensionIdHelper => _t(
        'Official store IDs are pre-filled automatically. Edit only for locally loaded development builds.',
        '已自动填入官方商店固定扩展 ID；仅在本地加载开发版扩展时需要手动修改。',
      );
  String get nmInstallAllButton =>
      _t('One-Click Install for All Browsers', '一键配置全部浏览器');
  String get nmInstalledAllSuccess => _t(
        'Installed Native Messaging manifests for all supported browsers. Reload extensions to connect.',
        '已为全部支持的浏览器配置 Native Messaging 宿主，请在浏览器中重新加载扩展。',
      );
  String get nmInstallButton =>
      _t('Install / Update Host Config', '安装 / 更新宿主配置');
  String get nmInstalledLabel => _t('Installed', '已安装');
  String get nmNotInstalledLabel => _t('Not installed', '未安装');
  String nmInstalledSuccess(String browser) => _t(
        'Installed Native Messaging manifest for $browser. Restart the browser extension to connect.',
        '已为 $browser 安装 Native Messaging 宿主配置，请在浏览器中重新加载扩展。',
      );
  String nmFwPathLabel(String? path) => path == null
      ? _t('fw CLI binary: not found', 'fw CLI 可执行文件：未找到')
      : _t('fw CLI binary: $path', 'fw CLI 可执行文件：$path');

  // Diagnostics & debug mode
  String get diagnosticsTitle => _t('Diagnostics & Debug Mode', '日志与调试模式');
  String get debugModeTitle => _t('Enable Debug Mode', '启用调试模式');
  String get debugModeSubtitle => _t(
        'Outputs secret-free verbose logs from the vault core, HTTP API, and UI.',
        '输出不含任何密码或令牌的详细调试日志（涵盖核心、HTTP 接口与界面）。',
      );
  String get refreshLogsButton => _t('Refresh Logs', '刷新日志');
  String get copyLogsButton => _t('Copy Logs', '复制日志');
  String get clearLogsButton => _t('Clear Logs', '清空日志');
  String get logsCopiedStatus =>
      _t('Diagnostic logs copied to clipboard.', '诊断日志已复制到剪贴板。');
  String get logsClearedStatus =>
      _t('Diagnostic logs cleared.', '诊断日志已清空。');
  String get noLogsYet =>
      _t('No diagnostic logs recorded yet.', '暂无诊断日志。');
  String logFileLabel(String path) => _t('Log file: $path', '日志文件：$path');

  // Vault sorting
  String get sortItemsTooltip => _t('Sort items', '排序方式');
  String get sortByName => _t('Name (A-Z)', '按名称');
  String get sortByRecentlyUsed => _t('Recently used', '最近使用');
  String get sortByRecentlyModified => _t('Recently modified', '最近修改');

  // Remaining localized UI copy
  String get clientIdLabel => _t('Client ID', '客户端 ID');
  String get clientSecretLabel => _t('Client Secret', '客户端密钥');
  String get offlineCreateDisabled => _t(
        'Creating items is disabled in offline read-only mode.',
        '离线只读模式下禁止创建条目。',
      );
  String get offlineEditDisabled => _t(
        'Editing is disabled in offline read-only mode.',
        '离线只读模式下禁止编辑条目。',
      );
  String get cannotEditSignatureInvalid => _t(
        'Cannot edit item: signature verification failed.',
        '无法编辑条目：签名验证失败。',
      );
  String get cannotEditReadOnlyCollection => _t(
        'Cannot edit item in a read-only collection.',
        '无法编辑只读集合中的条目。',
      );
  String get cannotEditTrashedItem => _t(
        'Cannot edit a trashed item. Restore it first.',
        '无法编辑回收站中的条目，请先恢复。',
      );
  String get invalidDesktopEditDraft => _t(
        'Invalid desktop edit draft ignored.',
        '已忽略无效的桌面编辑草稿。',
      );
  String get noItemsMatchFilter => _t(
        'No vault items match the current filter.',
        '没有符合当前筛选条件的密码库条目。',
      );
  String get readOnlyCollectionTooltip =>
      _t('Read-only collection', '只读集合');
  String get profileV2Tooltip =>
      _t('Authenticated v2 encryption', '已认证的 v2 加密');
  String get profileV1Tooltip => _t('Legacy v1 encryption', '传统 v1 加密');
  String get profileUnknownTooltip =>
      _t('Unknown encryption profile', '未知加密配置');
  String get generatorWordTab => _t('Word', '单词');
  String get generatorPlusEmailTab => _t('Plus Email', '加号邮箱');
  String get generatorCatchAllTab => _t('Catch-All', '泛解析邮箱');
  String get includeTrailingNumber =>
      _t('Include trailing number', '包含末尾数字');
  String get baseEmailLabel => _t('Base Email', '基础邮箱');
  String get catchAllDomainLabel => _t('Catch-All Domain', '泛解析域名');
  String attachmentSizeBytes(int size) => _t('$size bytes', '$size 字节');
  String failedToReadFile(String error) =>
      _t('Failed to read file: $error', '读取文件失败：$error');
  String failedToSaveAttachment(String error) =>
      _t('Failed to save attachment: $error', '保存附件失败：$error');
  String scannedTotpQrForIssuer(String issuer) =>
      _t('Scanned TOTP QR for $issuer.', '已扫描 $issuer 的 TOTP 二维码。');
  String get scannedTotpQrGeneric =>
      _t('Scanned TOTP QR code.', '已扫描 TOTP 二维码。');
  String get scannedTotpQrFromScreen =>
      _t('Scanned TOTP QR from screen.', '已从屏幕扫描 TOTP 二维码。');
  String get editorDowngradeConfirmError => _t(
        'Encryption downgrade confirmation required (v2 → v1). Your edits were kept — use "Move to Org" separately to confirm a v1 downgrade.',
        '需要确认加密降级（v2 → v1）。您的修改已保留，请单独使用“移至组织”确认 v1 降级。',
      );
  String get editorTrashedBannerTitle => _t('Item in Trash', '条目在回收站中');
  String get editorTrashedSaveMsg => _t(
        'Restore this item from the Trash before making edits or uploading attachments.',
        '编辑或上传附件前，请先从回收站恢复此条目。',
      );
  String get editorHidePasswordsTitle =>
      _t('Passwords Hidden by Collection Policy', '集合策略已隐藏密码');
  String get editorHidePasswordsMsg => _t(
        'This organization collection hides passwords. Viewing, copying, and editing secrets are disabled.',
        '该组织集合已启用隐藏密码策略，禁止查看、复制或编辑敏感凭据。',
      );
  String get passwordsHiddenBanner => _t(
        'Passwords are hidden by organization collection policy.',
        '组织集合策略已隐藏此条目的密码。',
      );
  String get passwordsHiddenCopyDisabled => _t(
        'Copying secrets is disabled because this collection hides passwords.',
        '该集合已启用隐藏密码策略，禁止复制敏感凭据。',
      );
  String customFieldUnknown(int type) =>
      _t('Unknown ($type)', '未知类型 ($type)');
  String get linkedIdInvalidError => _t(
        'Linked ID must be an integer between 0 and 4294967295.',
        '关联 ID 必须是 0 到 4294967295 之间的整数。',
      );
  String get discardChangesTitle => _t('Discard Unsaved Changes?', '放弃未保存的更改？');
  String get discardChangesBody => _t(
        'You have unsaved edits in this item. Discard them and leave the editor?',
        '当前条目有未保存的更改，确定要放弃并离开编辑器吗？',
      );
  String get discardAction => _t('Discard', '放弃');
  String get keepEditingAction => _t('Keep Editing', '继续编辑');
  String get unsavedEditsMoveToOrgTitle =>
      _t('Unsaved Changes', '存在未保存的更改');
  String get unsavedEditsMoveToOrgBody => _t(
        'Save your edits before moving this item to an organization, or discard unsaved edits and move the existing item.',
        '将此条目移至组织前，您可以先保存当前修改，或放弃修改直接移动原条目。',
      );
  String get saveAndMoveAction => _t('Save & Move', '保存并移动');
  String get discardAndMoveAction => _t('Discard & Move', '放弃更改并移动');
  String get deleteItemConfirmTitle =>
      _t('Delete Item Permanently?', '永久删除条目？');
  String deleteItemConfirmBody(String name) => _t(
        'Permanently delete "$name"? This action cannot be undone.',
        '确定要永久删除“$name”吗？此操作无法撤销。',
      );
  String get itemLoadErrorTitle =>
      _t('Failed to Load Item', '加载条目失败');
  String get retryAction => _t('Retry', '重试');
  String syncFailedNotice(String error) =>
      _t('Sync failed: $error', '同步失败：$error');
  String get approvalTimedOutNotice => _t(
        'Request timed out and was denied.',
        '请求已超时并自动拒绝。',
      );

  // Sensitive field reveal/hide tooltips
  String get showAccountNumber => _t('Show account number', '显示账号');
  String get hideAccountNumber => _t('Hide account number', '隐藏账号');
  String get showRoutingNumber => _t('Show routing number', '显示银行路由号');
  String get hideRoutingNumber => _t('Hide routing number', '隐藏银行路由号');
  String get showPin => _t('Show PIN', '显示 PIN 码');
  String get hidePin => _t('Hide PIN', '隐藏 PIN 码');
  String get showIban => _t('Show IBAN', '显示 IBAN');
  String get hideIban => _t('Hide IBAN', '隐藏 IBAN');
  String get showLicenseNumber => _t('Show license number', '显示驾驶证号');
  String get hideLicenseNumber => _t('Hide license number', '隐藏驾驶证号');
  String get showPassportNumber => _t('Show passport number', '显示护照号');
  String get hidePassportNumber => _t('Hide passport number', '隐藏护照号');
  String get showNationalIdNumber =>
      _t('Show national ID number', '显示身份证号');
  String get hideNationalIdNumber =>
      _t('Hide national ID number', '隐藏身份证号');

  // Export, biometric prompt, and diagnostic error copy
  String get exportPlaintextClipboardWarning => _t(
        'Warning: No output file path is set. The entire vault will be copied to the clipboard in plaintext (unencrypted) and auto-cleared after the configured timeout.',
        '警告：未指定输出文件路径，整个密码库将以明文（未加密）形式复制到剪贴板，并在设定时间后自动清空。',
      );
  String get exportUnexpectedError => _t(
        'Export failed due to an unexpected error.',
        '导出失败：发生意外错误。',
      );
  String get unexpectedActionError => _t(
        'Operation failed due to an unexpected error.',
        '操作失败：发生意外错误。',
      );
  String get biometricUnlockPromptReason =>
      _t('Unlock FreshWarden vault', '解锁 FreshWarden 密码库');
  String get biometricEnrollPromptReason => _t(
        'Enable biometric unlock for FreshWarden',
        '为 FreshWarden 启用生物识别解锁',
      );
  String debugModeSyncError(String error) => _t(
        'Debug mode was not changed; failed to sync with agent: $error',
        '调试模式未更改；同步至后台服务失败：$error',
      );
  String nmStatusLoadError(String error) => _t(
        'Failed to load Native Messaging status: $error',
        '加载 Native Messaging 状态失败：$error',
      );
  String debugLogsLoadError(String error) => _t(
        'Failed to load diagnostic logs: $error',
        '加载诊断日志失败：$error',
      );

  // Localized otpauth:// URI validation errors
  String get otpUriEmptyError =>
      _t('OTP URI cannot be empty.', 'OTP 链接不能为空。');
  String get otpUriInvalidPercentError => _t(
        'Invalid percent-encoding in OTP URI.',
        'OTP 链接包含无效的百分号编码。',
      );
  String get otpUriExpectedSchemeError =>
      _t('Expected an otpauth:// URI.', '请输入 otpauth:// 格式的链接。');
  String get otpUriUnsupportedTypeError => _t(
        'Unsupported OTP type. Expected otpauth://totp/... or otpauth://hotp/...',
        '不支持的 OTP 类型，仅支持 otpauth://totp/... 或 otpauth://hotp/...。',
      );
  String get otpUriInvalidParamEncodingError => _t(
        'Invalid percent-encoding in OTP URI parameters.',
        'OTP 链接参数包含无效的百分号编码。',
      );
  String get otpUriMissingSecretError => _t(
        'Missing required "secret" parameter.',
        '缺少必需的 "secret" 参数。',
      );
  String get otpUriInvalidSecretError => _t(
        'OTP secret must be valid Base32 text.',
        'OTP 密钥必须是有效的 Base32 字符串。',
      );
  String otpUriUnsupportedAlgorithmError(String algorithm) => _t(
        'Unsupported OTP algorithm "$algorithm".',
        '不支持的 OTP 算法 "$algorithm"。',
      );
  String get otpUriInvalidDigitsError => _t(
        'OTP digits must be 6, 7, or 8.',
        'OTP 位数必须为 6、7 或 8。',
      );
  String get otpUriInvalidPeriodError => _t(
        'OTP period must be a positive integer.',
        'OTP 周期必须为正整数。',
      );
  String get otpUriInvalidCounterError => _t(
        'HOTP counter must be a non-negative integer.',
        'HOTP 计数器必须为非负整数。',
      );
  String get otpUriInvalidLabelEncodingError => _t(
        'Invalid percent-encoding in OTP label.',
        'OTP 标签包含无效的百分号编码。',
      );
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
