import 'package:flutter/foundation.dart';

import 'app_localizations.dart';

/// Pure, platform-parameterized copy helpers ensuring Linux, macOS, Windows,
/// Android, and iOS never display another platform's terminology.
abstract final class PlatformCopy {
  /// Formats a single-letter desktop shortcut (e.g. `K`, `N`, `L`) for [platform].
  static String shortcutLabel(TargetPlatform platform, String key) {
    final upper = key.toUpperCase();
    if (platform == TargetPlatform.macOS) {
      return '⌘$upper';
    }
    return 'Ctrl+$upper';
  }

  /// Example global Quick Access accelerator for [platform].
  static String hotkeyExample(TargetPlatform platform) {
    if (platform == TargetPlatform.macOS) {
      return 'Cmd+Shift+Space';
    }
    return 'Ctrl+Shift+Space';
  }

  /// Localized human-readable name for the platform system authentication mechanism.
  static String biometricMethodName(
    TargetPlatform platform,
    AppLocalizations l10n,
  ) {
    return switch (platform) {
      TargetPlatform.macOS =>
        l10n.isZh ? 'Touch ID / 系统密码' : 'Touch ID / macOS Password',
      TargetPlatform.iOS =>
        l10n.isZh ? 'Face ID / Touch ID / 锁屏密码' : 'Face ID / Touch ID / Passcode',
      TargetPlatform.windows => 'Windows Hello',
      TargetPlatform.android => l10n.isZh
          ? 'Android 指纹 / 锁屏凭据'
          : 'Android Biometrics / Screen Lock',
      TargetPlatform.linux =>
        l10n.isZh ? 'Polkit 系统密码 / 指纹' : 'Polkit / fprintd',
      TargetPlatform.fuchsia => l10n.isZh ? '系统鉴权' : 'OS System Auth',
    };
  }

  /// Restart-requires-master-password policy notice adapted for mobile vs desktop.
  static String restartPolicyNotice(
    TargetPlatform platform,
    AppLocalizations l10n, {
    required bool isMobile,
  }) {
    if (isMobile ||
        platform == TargetPlatform.android ||
        platform == TargetPlatform.iOS) {
      return l10n.isZh
          ? '重启策略：FreshWarden 绝不会持久化保存您的主密码或密码库解密密钥。重启应用后默认始终需要重新输入主密码。'
          : 'Restart policy: FreshWarden never persists your master password or vault decryption key. Restarting the app always requires your master password by default.';
    }
    return l10n.isZh
        ? '重启策略：FreshWarden 绝不会持久化保存您的主密码或密码库解密密钥。重启应用或 fw-agent 后默认始终需要重新输入主密码。'
        : 'Restart policy: FreshWarden never persists your master password or vault decryption key. Restarting the app or fw-agent always requires your master password by default.';
  }

  /// Subtitle explaining opt-in biometric unlock for [platform].
  static String biometricEnableSubtitle(
    TargetPlatform platform,
    AppLocalizations l10n, {
    required bool available,
  }) {
    if (!available) {
      return l10n.biometricUnavailableSubtitle;
    }
    final method = biometricMethodName(platform, l10n);
    return l10n.isZh
        ? '默认关闭。启用后可通过 $method 验证解锁。'
        : 'Disabled by default. Opt in to unlock after OS verification ($method).';
  }

  /// Assurance warning shown when biometric unlock is software-gated or unverified.
  ///
  /// Preserves the existing Linux warning wording verbatim for desktop tests.
  static String softwareGatedBiometricNotice(
    TargetPlatform platform,
    AppLocalizations l10n,
  ) {
    return switch (platform) {
      TargetPlatform.linux => l10n.isZh
          ? 'Linux Polkit 系统密码 / 指纹鉴权属于软件门控解锁，安全性低于硬件绑定生物识别（Touch ID / Windows Hello）。'
          : 'Linux Polkit/fingerprint system authentication is software-gated and provides lower security assurance than hardware-bound biometrics (Touch ID / Windows Hello).',
      TargetPlatform.android => l10n.isZh
          ? '尚未检测到硬件级（TEE / StrongBox）生物识别密钥绑定。启用后请确保已设置强锁屏凭据；高敏感操作仍建议验证主密码。'
          : 'Hardware-backed biometric key binding (TEE / StrongBox) could not be confirmed yet. This fallback provides lower assurance than hardware-bound StrongBox/TEE keys.',
      TargetPlatform.iOS => l10n.isZh
          ? '尚未检测到安全隔区（Secure Enclave）密钥绑定。此回退路径的保证级别低于硬件绑定生物识别。'
          : 'Secure Enclave biometric key binding could not be confirmed yet. This fallback provides lower assurance than hardware-bound Face ID / Touch ID keys.',
      TargetPlatform.macOS => l10n.isZh
          ? '尚未确认 Touch ID 硬件安全隔区绑定。此回退路径的保证级别低于硬件绑定生物识别。'
          : 'Hardware-bound Touch ID key binding could not be confirmed yet. This fallback provides lower assurance than Secure Enclave-bound biometrics.',
      TargetPlatform.windows => l10n.isZh
          ? '尚未确认 Windows Hello / TPM 硬件绑定。此回退路径的保证级别低于硬件绑定生物识别。'
          : 'Hardware-bound Windows Hello / TPM key binding could not be confirmed yet. This fallback provides lower assurance than TPM-bound biometrics.',
      TargetPlatform.fuchsia => l10n.isZh
          ? '当前生物识别为软件门控，保证级别低于硬件绑定生物识别。'
          : 'Biometric unlock is software-gated and provides lower security assurance than hardware-bound biometrics.',
    };
  }

  /// Close-button minimization toggle label (menu bar on macOS vs system tray).
  static String closeToTrayTitle(
    TargetPlatform platform,
    AppLocalizations l10n,
  ) {
    if (platform == TargetPlatform.macOS) {
      return l10n.isZh
          ? '关闭窗口 [X] 时隐藏至菜单栏'
          : 'Hide window to menu bar on close [X]';
    }
    return l10n.isZh
        ? '关闭窗口 [X] 时隐藏至系统托盘'
        : 'Hide window to tray on close [X]';
  }

  /// Wayland Auto-Type restriction hint (only relevant on Linux).
  static String? waylandAutoTypeHint(
    TargetPlatform platform,
    AppLocalizations l10n,
    String detail,
  ) {
    if (platform != TargetPlatform.linux) {
      return null;
    }
    return l10n.isZh
        ? 'Wayland 限制跨窗口自动输入：$detail'
        : 'Wayland restricts cross-window Auto-Type: $detail';
  }
}
