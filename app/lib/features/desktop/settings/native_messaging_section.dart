import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../bridge/models.dart';
import '../../../l10n/app_localizations.dart';
import '../../../state/providers.dart';
import 'settings_common.dart';

/// Card 6: Browser extension Native Messaging host registration.
class NativeMessagingSection extends ConsumerStatefulWidget {
  const NativeMessagingSection({
    super.key,
    required this.onFeedback,
  });

  final SettingsFeedbackCallback onFeedback;

  @override
  ConsumerState<NativeMessagingSection> createState() =>
      _NativeMessagingSectionState();
}

/// Official fixed browser store Extension IDs for FreshWarden.
const String officialChromeExtensionId = 'mklhjhmjolnhbfimjnnicbgejncfgjjk';
const String officialEdgeExtensionId = 'hcjnikmmbnbbaocapgdkcclhmboccelp';
const String officialFirefoxExtensionId = 'freshwarden@yswtrue.github.io';

/// Returns the official store Extension ID matching [browser].
String officialExtensionIdForBrowser(String browser) => switch (browser) {
      'edge' => officialEdgeExtensionId,
      'firefox' => officialFirefoxExtensionId,
      _ => officialChromeExtensionId,
    };

bool _isOfficialExtensionId(String id) =>
    id == officialChromeExtensionId ||
    id == officialEdgeExtensionId ||
    id == officialFirefoxExtensionId;

class _NativeMessagingSectionState
    extends ConsumerState<NativeMessagingSection> {
  final TextEditingController _nmExtensionIdController =
      TextEditingController(text: officialChromeExtensionId);
  String _nmBrowser = 'chromium';
  NativeMessagingStatus? _nmStatus;
  String? _nmError;
  bool _nmBusy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_refreshNmStatus());
  }

  @override
  void dispose() {
    _nmExtensionIdController.dispose();
    super.dispose();
  }

  Future<void> _refreshNmStatus() async {
    try {
      final status = await ref.read(bridgeProvider).getNativeMessagingStatus();
      if (!mounted) return;
      setState(() {
        _nmStatus = status;
        _nmError = null;
      });
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() {
        _nmError = e.message;
      });
    }
  }

  Future<void> _installAllNmManifests() async {
    final l10n = AppLocalizations.of(context);
    setState(() => _nmBusy = true);
    widget.onFeedback();
    try {
      final updated =
          await ref.read(bridgeProvider).installNativeMessagingManifest(
                browser: 'all',
                extensionId: '',
              );
      if (!mounted) return;
      setState(() {
        _nmBusy = false;
        _nmStatus = updated;
        _nmError = null;
      });
      widget.onFeedback(status: l10n.nmInstalledAllSuccess);
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _nmBusy = false);
      widget.onFeedback(error: e.message);
    }
  }

  Future<void> _installNmManifest() async {
    final l10n = AppLocalizations.of(context);
    final rawExtId = _nmExtensionIdController.text.trim();
    final officialId = officialExtensionIdForBrowser(_nmBrowser);
    // Pass empty string when matching the official ID so Rust applies all official IDs
    // (including dual Edge Add-ons + Chrome Web Store origins for Edge).
    final extIdToSend =
        (rawExtId.isEmpty || rawExtId == officialId) ? '' : rawExtId;
    setState(() => _nmBusy = true);
    widget.onFeedback();
    try {
      final updated =
          await ref.read(bridgeProvider).installNativeMessagingManifest(
                browser: _nmBrowser,
                extensionId: extIdToSend,
              );
      if (!mounted) return;
      setState(() {
        _nmBusy = false;
        _nmStatus = updated;
        _nmError = null;
      });
      widget.onFeedback(status: l10n.nmInstalledSuccess(_nmBrowser));
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _nmBusy = false);
      widget.onFeedback(error: e.message);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);

    return Card(
      key: const Key('settings_nm_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              l10n.browserExtensionTitle,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 6),
            Text(
              l10n.browserExtensionSubtitle,
              style: Theme.of(context).textTheme.bodySmall,
            ),
            if (_nmError != null) ...[
              const SizedBox(height: 8),
              Text(
                l10n.nmStatusLoadError(_nmError!),
                key: const Key('nm_status_error_text'),
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: Theme.of(context).colorScheme.error,
                    ),
              ),
            ],
            if (_nmStatus != null) ...[
              const SizedBox(height: 8),
              Text(
                l10n.nmFwPathLabel(_nmStatus!.fwBinaryPath),
                style: Theme.of(context)
                    .textTheme
                    .bodySmall
                    ?.copyWith(fontFamily: 'monospace'),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                runSpacing: 6,
                children: _nmStatus!.browsers.map((b) {
                  final hasBrokenHost = b.installed && !b.hostExecutableExists;
                  final tipLines = <String>[
                    if (b.manifestPath.isNotEmpty) b.manifestPath,
                    if (b.allowedIds.isNotEmpty)
                      'ID: ${b.allowedIds.join(', ')}',
                  ];
                  final chip = Chip(
                    key: Key('nm_status_chip_${b.browser}'),
                    avatar: Icon(
                      hasBrokenHost
                          ? Icons.warning_amber_rounded
                          : (b.installed
                              ? Icons.check_circle_outline
                              : Icons.cancel_outlined),
                      size: 16,
                    ),
                    label: Text(
                      '${b.browser}: ${b.installed ? l10n.nmInstalledLabel : l10n.nmNotInstalledLabel}',
                    ),
                  );
                  if (tipLines.isEmpty) return chip;
                  return Tooltip(
                    message: tipLines.join('\n'),
                    child: chip,
                  );
                }).toList(growable: false),
              ),
            ],
            const SizedBox(height: 12),
            Align(
              alignment: Alignment.centerLeft,
              child: FilledButton.icon(
                key: const Key('nm_install_all_button'),
                onPressed: _nmBusy ? null : _installAllNmManifests,
                icon: const Icon(Icons.done_all_outlined),
                label: Text(l10n.nmInstallAllButton),
              ),
            ),
            const SizedBox(height: 12),
            DropdownButtonFormField<String>(
              key: const Key('nm_browser_dropdown'),
              initialValue: _nmBrowser,
              isExpanded: true,
              decoration: InputDecoration(labelText: l10n.nmBrowserLabel),
              items: const [
                DropdownMenuItem(value: 'chromium', child: Text('Chromium')),
                DropdownMenuItem(value: 'chrome', child: Text('Google Chrome')),
                DropdownMenuItem(value: 'brave', child: Text('Brave')),
                DropdownMenuItem(value: 'edge', child: Text('Microsoft Edge')),
                DropdownMenuItem(value: 'firefox', child: Text('Firefox')),
              ],
              onChanged: _nmBusy
                  ? null
                  : (value) {
                      if (value != null) {
                        final current = _nmExtensionIdController.text.trim();
                        if (current.isEmpty || _isOfficialExtensionId(current)) {
                          _nmExtensionIdController.text =
                              officialExtensionIdForBrowser(value);
                        }
                        setState(() => _nmBrowser = value);
                      }
                    },
            ),
            const SizedBox(height: 10),
            TextField(
              key: const Key('nm_extension_id_field'),
              controller: _nmExtensionIdController,
              enabled: !_nmBusy,
              autocorrect: false,
              enableSuggestions: false,
              decoration: InputDecoration(
                labelText: l10n.nmExtensionIdLabel,
                helperText: l10n.nmExtensionIdHelper,
              ),
            ),
            const SizedBox(height: 12),
            Align(
              alignment: Alignment.centerRight,
              child: FilledButton.tonalIcon(
                key: const Key('nm_install_button'),
                onPressed: _nmBusy ? null : _installNmManifest,
                icon: const Icon(Icons.extension_outlined),
                label: Text(l10n.nmInstallButton),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
