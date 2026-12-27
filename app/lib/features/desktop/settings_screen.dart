import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../mobile/mobile_platform_channel.dart';
import 'settings/settings_sections.dart';

/// Settings screen for lock/clipboard timeouts, restart-requires-password
/// policy, opt-in biometrics, and (on desktop) tray lifecycle, global hotkey,
/// Auto-Type status, SSH Agent, Native Messaging, Diagnostics, and Appearance.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({
    super.key,
    this.onHotkeyChanged,
    this.isMobile,
  });

  final ValueChanged<String>? onHotkeyChanged;
  final bool? isMobile;

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  String? _statusMessage;
  String? _errorMessage;

  void _setFeedback({String? status, String? error}) {
    if (!mounted) return;
    setState(() {
      _statusMessage = status;
      _errorMessage = error;
    });
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final showMobileLayout = widget.isMobile ?? isMobileViewport(context);

    return Scaffold(
      appBar: AppBar(
        title: Text(l10n.settingsTitle),
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 720),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (_errorMessage != null)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 12),
                    child: Text(
                      _errorMessage!,
                      style: TextStyle(color: scheme.error),
                    ),
                  ),
                if (_statusMessage != null)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 12),
                    child: Text(
                      _statusMessage!,
                      style: TextStyle(color: scheme.primary),
                    ),
                  ),
                SecurityTimeoutsSection(
                  showMobileLayout: showMobileLayout,
                  onFeedback: _setFeedback,
                ),
                const SizedBox(height: 16),
                BiometricSettingsSection(onFeedback: _setFeedback),
                if (!showMobileLayout) ...[
                  const SizedBox(height: 16),
                  DesktopSettingsSection(
                    onFeedback: _setFeedback,
                    onHotkeyChanged: widget.onHotkeyChanged,
                  ),
                  const SizedBox(height: 16),
                  SshAgentSection(onFeedback: _setFeedback),
                ],
                AccountActionsSection(onFeedback: _setFeedback),
                if (!showMobileLayout) ...[
                  const SizedBox(height: 16),
                  NativeMessagingSection(onFeedback: _setFeedback),
                ],
                const SizedBox(height: 16),
                DiagnosticsSection(onFeedback: _setFeedback),
                const SizedBox(height: 16),
                const AppearanceSection(),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
