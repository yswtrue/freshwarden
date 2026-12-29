import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../../state/session_notifier.dart';
import '../../widgets/language_menu_button.dart';

/// Vault lock screen requiring master password or optional platform biometrics to unlock.
class LockScreen extends ConsumerStatefulWidget {
  const LockScreen({super.key});

  @override
  ConsumerState<LockScreen> createState() => _LockScreenState();
}

class _LockScreenState extends ConsumerState<LockScreen> {
  final _passwordController = TextEditingController();
  final _passwordFocusNode = FocusNode();
  bool _obscurePassword = true;
  String? _validationError;
  bool _initialAutoPromptAttempted = false;
  int _lastHandledPromptSeq = 0;
  bool _systemAuthInFlight = false;

  @override
  void initState() {
    super.initState();
    _lastHandledPromptSeq = ref.read(sessionProvider).systemAuthPromptSeq;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _maybeAutoPromptSystemAuth(fromExplicitTrigger: false);
    });
  }

  @override
  void dispose() {
    _passwordController.dispose();
    _passwordFocusNode.dispose();
    super.dispose();
  }

  void _maybeAutoPromptSystemAuth({required bool fromExplicitTrigger}) {
    if (!mounted || _systemAuthInFlight) return;
    if (!fromExplicitTrigger && _initialAutoPromptAttempted) return;
    final session = ref.read(sessionProvider);
    if (!session.isLocked ||
        session.isBusy ||
        session.accountId == null ||
        session.accountId!.isEmpty) {
      return;
    }
    final forceExternal = fromExplicitTrigger && session.systemAuthPromptForce;
    if (!fromExplicitTrigger && session.suppressAutoPromptOnLock) return;
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (!forceExternal &&
        lifecycle != null &&
        lifecycle != AppLifecycleState.resumed) {
      return;
    }
    final settings = ref.read(settingsProvider);
    if (!settings.autoPromptSystemAuthOnLock && !forceExternal) return;
    final bio = session.biometricCapability;
    if (bio == null || !bio.available || !bio.enabledByUser) return;

    _initialAutoPromptAttempted = true;
    unawaited(_unlockWithBiometrics());
  }

  Future<void> _unlockWithPassword() async {
    final session = ref.read(sessionProvider);
    final accountId = session.accountId;
    final password = _passwordController.text;
    // Clear master password controller immediately upon submission.
    _passwordController.clear();

    final l10n = AppLocalizations.of(context);
    if (accountId == null || accountId.isEmpty) {
      setState(() {
        _validationError = l10n.noActiveAccountToUnlockError;
      });
      return;
    }

    if (password.isEmpty) {
      setState(() {
        _validationError = l10n.enterMasterPasswordError;
      });
      return;
    }

    setState(() {
      _validationError = null;
    });

    try {
      await ref.read(sessionProvider.notifier).unlockWithPassword(
            accountId: accountId,
            password: password,
          );
    } on FreshWardenException {
      // Error surfaced via sessionProvider.error.
      if (mounted) {
        _passwordFocusNode.requestFocus();
      }
    }
  }

  Future<void> _unlockWithBiometrics() async {
    if (_systemAuthInFlight) return;
    final accountId = ref.read(sessionProvider).accountId;
    if (accountId == null || accountId.isEmpty) {
      return;
    }
    setState(() {
      _validationError = null;
    });
    _systemAuthInFlight = true;
    try {
      await ref
          .read(sessionProvider.notifier)
          .unlockWithBiometrics(accountId: accountId);
    } on FreshWardenException {
      // Error surfaced via sessionProvider.error.
    } finally {
      _systemAuthInFlight = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    ref.listen<SessionState>(sessionProvider, (prev, next) {
      if (next.systemAuthPromptSeq != _lastHandledPromptSeq) {
        _lastHandledPromptSeq = next.systemAuthPromptSeq;
        WidgetsBinding.instance.addPostFrameCallback((_) {
          _maybeAutoPromptSystemAuth(fromExplicitTrigger: true);
        });
      }
      if (!_initialAutoPromptAttempted &&
          prev?.biometricCapability?.enabledByUser != true &&
          next.biometricCapability?.enabledByUser == true) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          _maybeAutoPromptSystemAuth(fromExplicitTrigger: false);
        });
      }
    });
    ref.listen<bool>(
      settingsProvider.select((s) => s.autoPromptSystemAuthOnLock),
      (prev, next) {
        if (next && prev != true && !_initialAutoPromptAttempted) {
          WidgetsBinding.instance.addPostFrameCallback((_) {
            _maybeAutoPromptSystemAuth(fromExplicitTrigger: false);
          });
        }
      },
    );

    final l10n = AppLocalizations.of(context);
    final session = ref.watch(sessionProvider);
    final scheme = Theme.of(context).colorScheme;
    final bio = session.biometricCapability;
    final showBiometrics =
        bio != null && bio.available && bio.enabledByUser;
    final showSoftwareGatedNotice =
        showBiometrics && bio.assurance == BiometricAssurance.softwareGated;
    final errorMessage = _validationError ?? session.error?.message;

    return Scaffold(
      body: SafeArea(
        child: Column(
          children: [
            Expanded(
            child: Center(
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(24),
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 420),
                  child: Card(
                    child: Padding(
                      padding: const EdgeInsets.all(24),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Row(
                            children: [
                              Icon(
                                Icons.lock_outline,
                                color: scheme.primary,
                                size: 28,
                              ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Text(
                                  l10n.lockTitle,
                                  style:
                                      Theme.of(context).textTheme.headlineSmall,
                                ),
                              ),
                              const LanguageMenuButton(
                                key: Key('lock_language_button'),
                              ),
                            ],
                          ),
                          const SizedBox(height: 8),
                          Text(
                            session.email != null
                                ? l10n.lockedAccountPrefix(session.email!)
                                : l10n.lockTitle,
                            style: Theme.of(context).textTheme.bodyMedium,
                          ),
                          if (session.serverUrl != null) ...[
                            const SizedBox(height: 2),
                            Text(
                              session.serverUrl!,
                              style: Theme.of(context).textTheme.bodySmall,
                            ),
                          ],
                          if (session.pendingDesktopUnlockReason != null &&
                              session.pendingDesktopUnlockReason!
                                  .trim()
                                  .isNotEmpty) ...[
                            const SizedBox(height: 12),
                            Container(
                              key: const Key('lock_desktop_unlock_reason'),
                              padding: const EdgeInsets.all(10),
                              decoration: BoxDecoration(
                                color: scheme.secondaryContainer,
                                borderRadius: BorderRadius.circular(6),
                              ),
                              child: Row(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Icon(
                                    Icons.notifications_active_outlined,
                                    size: 18,
                                    color: scheme.onSecondaryContainer,
                                  ),
                                  const SizedBox(width: 8),
                                  Expanded(
                                    child: Text(
                                      l10n.unlockRequestedBanner(
                                        session.pendingDesktopUnlockReason!,
                                      ),
                                      style: Theme.of(context)
                                          .textTheme
                                          .bodySmall
                                          ?.copyWith(
                                            color: scheme.onSecondaryContainer,
                                          ),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ],
                          const SizedBox(height: 20),
                          TextField(
                            key: const Key('lock_password_field'),
                            controller: _passwordController,
                            focusNode: _passwordFocusNode,
                            autofocus: true,
                            enabled: !session.isBusy,
                            obscureText: _obscurePassword,
                            enableSuggestions: false,
                            autocorrect: false,
                            enableIMEPersonalizedLearning: false,
                            decoration: InputDecoration(
                              labelText: l10n.masterPassword,
                              suffixIcon: IconButton(
                                tooltip: _obscurePassword
                                    ? l10n.showPassword
                                    : l10n.hidePassword,
                                onPressed: () {
                                  setState(() {
                                    _obscurePassword = !_obscurePassword;
                                  });
                                },
                                icon: Icon(
                                  _obscurePassword
                                      ? Icons.visibility_outlined
                                      : Icons.visibility_off_outlined,
                                ),
                              ),
                            ),
                            onSubmitted: (_) => _unlockWithPassword(),
                          ),
                          if (errorMessage != null) ...[
                            const SizedBox(height: 12),
                            Container(
                              padding: const EdgeInsets.all(10),
                              decoration: BoxDecoration(
                                color: scheme.errorContainer,
                                borderRadius: BorderRadius.circular(6),
                              ),
                              child: Row(
                                children: [
                                  Icon(
                                    Icons.error_outline,
                                    size: 18,
                                    color: scheme.onErrorContainer,
                                  ),
                                  const SizedBox(width: 8),
                                  Expanded(
                                    child: Text(
                                      errorMessage,
                                      style: Theme.of(context)
                                          .textTheme
                                          .bodySmall
                                          ?.copyWith(
                                            color: scheme.onErrorContainer,
                                          ),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ],
                          const SizedBox(height: 16),
                          FilledButton(
                            key: const Key('lock_unlock_button'),
                            onPressed:
                                session.isBusy ? null : _unlockWithPassword,
                            child: session.isBusy
                                ? const SizedBox(
                                    width: 18,
                                    height: 18,
                                    child: CircularProgressIndicator(
                                      strokeWidth: 2,
                                    ),
                                  )
                                : Text(l10n.unlock),
                          ),
                          if (showBiometrics) ...[
                            const SizedBox(height: 10),
                            OutlinedButton.icon(
                              key: const Key('biometric_unlock_button'),
                              onPressed:
                                  session.isBusy ? null : _unlockWithBiometrics,
                              icon: const Icon(Icons.fingerprint),
                              label: Text(l10n.unlockWithSystemAuth),
                            ),
                          ],
                          if (showSoftwareGatedNotice) ...[
                            const SizedBox(height: 12),
                            Container(
                              key: const Key('biometric_software_gated_notice'),
                              padding: const EdgeInsets.all(10),
                              decoration: BoxDecoration(
                                color: scheme.tertiaryContainer,
                                borderRadius: BorderRadius.circular(6),
                              ),
                              child: Row(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Icon(
                                    Icons.info_outline,
                                    size: 18,
                                    color: scheme.onTertiaryContainer,
                                  ),
                                  const SizedBox(width: 8),
                                  Expanded(
                                    child: Text(
                                      l10n.lockSoftwareGatedNotice(bio.notice),
                                      style: Theme.of(context)
                                          .textTheme
                                          .bodySmall
                                          ?.copyWith(
                                            color: scheme.onTertiaryContainer,
                                          ),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ],
                          const SizedBox(height: 16),
                          const Divider(),
                          const SizedBox(height: 8),
                          TextButton(
                            key: const Key('lock_logout_button'),
                            onPressed: session.isBusy
                                ? null
                                : () => ref
                                    .read(sessionProvider.notifier)
                                    .logout(),
                            child: Text(l10n.logOut),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ],
      ),
      ),
    );
  }
}
