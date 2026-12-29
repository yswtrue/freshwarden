import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../../widgets/language_menu_button.dart';
import 'new_device_otp_dialog.dart';
import 'two_factor_dialog.dart';

enum _ServerPreset {
  us,
  eu,
  selfHosted,
}

enum _LoginAuthMethod {
  password,
  apiKey,
}

/// Login screen supporting Bitwarden US/EU, self-hosted Vaultwarden with custom CA PEM,
/// password or API key authentication, 2FA, and new-device email OTP challenges.
class LoginScreen extends ConsumerStatefulWidget {
  const LoginScreen({super.key});

  @override
  ConsumerState<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends ConsumerState<LoginScreen> {
  final _serverUrlController = TextEditingController();
  final _customCaController = TextEditingController();
  final _emailController = TextEditingController();
  final _passwordController = TextEditingController();
  final _clientIdController = TextEditingController();
  final _clientSecretController = TextEditingController();

  _ServerPreset _serverPreset = _ServerPreset.us;
  _LoginAuthMethod _authMethod = _LoginAuthMethod.password;
  bool _obscurePassword = true;
  bool _obscureApiSecret = true;
  String? _validationError;

  @override
  void dispose() {
    _serverUrlController.dispose();
    _customCaController.dispose();
    _emailController.dispose();
    _passwordController.dispose();
    _clientIdController.dispose();
    _clientSecretController.dispose();
    super.dispose();
  }

  String _resolvedServerUrl() {
    return switch (_serverPreset) {
      _ServerPreset.us => 'https://vault.bitwarden.com',
      _ServerPreset.eu => 'https://vault.bitwarden.eu',
      _ServerPreset.selfHosted => _serverUrlController.text.trim(),
    };
  }

  String? _resolvedCustomCaPem() {
    if (_serverPreset != _ServerPreset.selfHosted) {
      return null;
    }
    final pem = _customCaController.text.trim();
    return pem.isEmpty ? null : pem;
  }

  Future<void> _submit() async {
    final l10n = AppLocalizations.of(context);
    final serverUrl = _resolvedServerUrl();
    if (serverUrl.isEmpty) {
      setState(() {
        _validationError = l10n.enterServerUrlError;
      });
      return;
    }

    final customCaPem = _resolvedCustomCaPem();
    setState(() {
      _validationError = null;
    });

    if (_authMethod == _LoginAuthMethod.password) {
      await _submitPasswordLogin(
        serverUrl: serverUrl,
        customCaPem: customCaPem,
      );
    } else {
      await _submitApiKeyLogin(
        serverUrl: serverUrl,
        customCaPem: customCaPem,
      );
    }
  }

  Future<void> _submitPasswordLogin({
    required String serverUrl,
    required String? customCaPem,
  }) async {
    final email = _emailController.text.trim();
    final password = _passwordController.text;
    // Clear master password controller immediately upon submission.
    _passwordController.clear();

    if (email.isEmpty || password.isEmpty) {
      setState(() {
        _validationError =
            AppLocalizations.of(context).emailAndMasterPasswordRequiredError;
      });
      return;
    }

    final notifier = ref.read(sessionProvider.notifier);
    TwoFactorSubmission? twoFactor;
    String? newDeviceOtp;
    var lastTwoFactorProviders = const <TwoFactorProvider>[];
    var expectingTwoFactorResult = false;
    var expectingNewDeviceResult = false;

    while (true) {
      try {
        await notifier.loginPassword(
          serverUrl: serverUrl,
          customCaPem: customCaPem,
          email: email,
          password: password,
          twoFactor: twoFactor,
          newDeviceOtp: newDeviceOtp,
        );
        return;
      } on FreshWardenException catch (e) {
        if (!mounted) return;

        if (e.code == FreshWardenErrorCode.twoFactorRequired) {
          notifier.clearError();
          lastTwoFactorProviders = e.twoFactorProviders;
          final submission = await showTwoFactorDialog(
            context,
            providers: lastTwoFactorProviders,
          );
          if (!mounted) return;
          if (submission == null) {
            return;
          }
          twoFactor = submission;
          expectingTwoFactorResult = true;
          expectingNewDeviceResult = false;
          continue;
        }

        if (e.code == FreshWardenErrorCode.newDeviceVerificationRequired) {
          notifier.clearError();
          final otp = await showNewDeviceOtpDialog(
            context,
            email: email,
          );
          if (!mounted) return;
          if (otp == null) {
            return;
          }
          newDeviceOtp = otp;
          expectingNewDeviceResult = true;
          expectingTwoFactorResult = false;
          continue;
        }

        if (e.code == FreshWardenErrorCode.unauthorized &&
            expectingTwoFactorResult) {
          notifier.clearError();
          final submission = await showTwoFactorDialog(
            context,
            providers: lastTwoFactorProviders,
            initialError: e.message,
          );
          if (!mounted || submission == null) return;
          twoFactor = submission;
          continue;
        }

        if (e.code == FreshWardenErrorCode.unauthorized &&
            expectingNewDeviceResult) {
          notifier.clearError();
          final otp = await showNewDeviceOtpDialog(
            context,
            email: email,
            initialError: e.message,
          );
          if (!mounted || otp == null) return;
          newDeviceOtp = otp;
          continue;
        }

        return;
      }
    }
  }

  Future<void> _submitApiKeyLogin({
    required String serverUrl,
    required String? customCaPem,
  }) async {
    final clientId = _clientIdController.text.trim();
    final clientSecret = _clientSecretController.text;
    // Clear API client secret controller immediately upon submission.
    _clientSecretController.clear();

    if (clientId.isEmpty || clientSecret.isEmpty) {
      setState(() {
        _validationError =
            AppLocalizations.of(context).clientIdAndSecretRequiredError;
      });
      return;
    }

    try {
      await ref.read(sessionProvider.notifier).loginApiKey(
            serverUrl: serverUrl,
            customCaPem: customCaPem,
            clientId: clientId,
            clientSecret: clientSecret,
          );
    } on FreshWardenException {
      // Error surfaced via sessionProvider.error.
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final session = ref.watch(sessionProvider);
    final scheme = Theme.of(context).colorScheme;
    final errorMessage = _validationError ?? session.error?.message;

    return Scaffold(
      body: SafeArea(
        child: Column(
          children: [
            Expanded(
            child: Center(
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(16),
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 460),
                  child: Card(
                    child: Padding(
                      padding: const EdgeInsets.all(20),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Row(
                            children: [
                              Icon(
                                Icons.shield_outlined,
                                color: scheme.primary,
                                size: 26,
                              ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Text(
                                  l10n.signInTitle,
                                  style:
                                      Theme.of(context).textTheme.headlineSmall,
                                ),
                              ),
                              const LanguageMenuButton(
                                key: Key('login_language_button'),
                              ),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(
                            l10n.signInSubtitle,
                            style: Theme.of(context).textTheme.bodySmall,
                          ),
                          const SizedBox(height: 14),
                          Text(
                            l10n.serverLabel,
                            style: Theme.of(context).textTheme.labelLarge,
                          ),
                          const SizedBox(height: 6),
                          SegmentedButton<_ServerPreset>(
                            segments: [
                              ButtonSegment(
                                value: _ServerPreset.us,
                                label: Text(l10n.serverUs),
                              ),
                              ButtonSegment(
                                value: _ServerPreset.eu,
                                label: Text(l10n.serverEu),
                              ),
                              ButtonSegment(
                                value: _ServerPreset.selfHosted,
                                label: Text(l10n.serverSelfHosted),
                              ),
                            ],
                            selected: {_serverPreset},
                            onSelectionChanged: session.isBusy
                                ? null
                                : (selected) {
                                    ref
                                        .read(sessionProvider.notifier)
                                        .clearError();
                                    setState(() {
                                      _serverPreset = selected.first;
                                      _validationError = null;
                                    });
                                  },
                          ),
                          if (_serverPreset == _ServerPreset.selfHosted) ...[
                            const SizedBox(height: 10),
                            TextField(
                              key: const Key('login_server_url_field'),
                              controller: _serverUrlController,
                              enabled: !session.isBusy,
                              autocorrect: false,
                              enableSuggestions: false,
                              keyboardType: TextInputType.url,
                              decoration: InputDecoration(
                                labelText: l10n.serverUrlLabel,
                                hintText: 'https://vault.example.com',
                              ),
                            ),
                            const SizedBox(height: 10),
                            TextField(
                              key: const Key('login_custom_ca_field'),
                              controller: _customCaController,
                              enabled: !session.isBusy,
                              autocorrect: false,
                              enableSuggestions: false,
                              maxLines: 2,
                              minLines: 1,
                              decoration: InputDecoration(
                                labelText: l10n.customCaLabel,
                                hintText: '-----BEGIN CERTIFICATE-----',
                                suffixIcon: _customCaController.text.isEmpty
                                    ? null
                                    : IconButton(
                                        tooltip: l10n.clearCaPemTooltip,
                                        onPressed: () {
                                          setState(() {
                                            _customCaController.clear();
                                          });
                                        },
                                        icon: const Icon(Icons.clear),
                                      ),
                              ),
                              onChanged: (_) => setState(() {}),
                            ),
                          ],
                          const SizedBox(height: 12),
                          SegmentedButton<_LoginAuthMethod>(
                            segments: [
                              ButtonSegment(
                                value: _LoginAuthMethod.password,
                                label: Text(l10n.masterPassword),
                              ),
                              ButtonSegment(
                                value: _LoginAuthMethod.apiKey,
                                label: Text(l10n.authMethodApiKey),
                              ),
                            ],
                            selected: {_authMethod},
                            onSelectionChanged: session.isBusy
                                ? null
                                : (selected) {
                                    ref
                                        .read(sessionProvider.notifier)
                                        .clearError();
                                    setState(() {
                                      _authMethod = selected.first;
                                      _validationError = null;
                                    });
                                  },
                          ),
                          const SizedBox(height: 16),
                          if (_authMethod == _LoginAuthMethod.password) ...[
                            TextField(
                              key: const Key('login_email_field'),
                              controller: _emailController,
                              enabled: !session.isBusy,
                              autocorrect: false,
                              enableSuggestions: false,
                              keyboardType: TextInputType.emailAddress,
                              decoration: InputDecoration(
                                labelText: l10n.emailAddress,
                                hintText: 'alice@example.com',
                              ),
                            ),
                            const SizedBox(height: 12),
                            TextField(
                              key: const Key('login_password_field'),
                              controller: _passwordController,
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
                              onSubmitted: (_) => _submit(),
                            ),
                          ] else ...[
                            TextField(
                              key: const Key('login_client_id_field'),
                              controller: _clientIdController,
                              enabled: !session.isBusy,
                              autocorrect: false,
                              enableSuggestions: false,
                              decoration: InputDecoration(
                                labelText: l10n.clientIdLabel,
                                hintText: 'user.xxxxxxxx-xxxx-xxxx-xxxx',
                              ),
                            ),
                            const SizedBox(height: 12),
                            TextField(
                              key: const Key('login_client_secret_field'),
                              controller: _clientSecretController,
                              enabled: !session.isBusy,
                              obscureText: _obscureApiSecret,
                              enableSuggestions: false,
                              autocorrect: false,
                              enableIMEPersonalizedLearning: false,
                              decoration: InputDecoration(
                                labelText: l10n.clientSecretLabel,
                                suffixIcon: IconButton(
                                  tooltip: _obscureApiSecret
                                      ? l10n.showValue
                                      : l10n.hideValue,
                                  onPressed: () {
                                    setState(() {
                                      _obscureApiSecret = !_obscureApiSecret;
                                    });
                                  },
                                  icon: Icon(
                                    _obscureApiSecret
                                        ? Icons.visibility_outlined
                                        : Icons.visibility_off_outlined,
                                  ),
                                ),
                              ),
                              onSubmitted: (_) => _submit(),
                            ),
                          ],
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
                          const SizedBox(height: 20),
                          FilledButton(
                            key: const Key('login_submit_button'),
                            onPressed: session.isBusy ? null : _submit,
                            child: session.isBusy
                                ? const SizedBox(
                                    width: 18,
                                    height: 18,
                                    child: CircularProgressIndicator(
                                      strokeWidth: 2,
                                    ),
                                  )
                                : Text(l10n.signInButton),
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
