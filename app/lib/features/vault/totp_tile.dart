import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../../theme/desktop_theme.dart';
import '../common/copy_toast.dart';

/// Displays a live-updating TOTP verification code with countdown ring,
/// masked authenticator seed toggle, and guarded clipboard copy.
class TotpTile extends ConsumerStatefulWidget {
  const TotpTile({
    super.key,
    required this.totpSecretOrUri,
    this.onCopied,
  });

  final String totpSecretOrUri;
  final void Function(String code, Duration autoClearAfter)? onCopied;

  @override
  ConsumerState<TotpTile> createState() => _TotpTileState();
}

class _TotpTileState extends ConsumerState<TotpTile> {
  Timer? _timer;
  TotpCodeDto? _totp;
  DateTime? _expiresAt;
  int _remainingSecs = 0;
  int _period = 30;
  String? _error;
  bool _revealSecret = false;
  int _fetchEpoch = 0;
  int? _inFlightEpoch;

  @override
  void initState() {
    super.initState();
    _fetchTotp();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _onTick());
  }

  @override
  void didUpdateWidget(covariant TotpTile oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.totpSecretOrUri != widget.totpSecretOrUri) {
      _fetchEpoch++;
      _revealSecret = false;
      _totp = null;
      _expiresAt = null;
      _error = null;
      _fetchTotp();
    }
  }

  @override
  void dispose() {
    _fetchEpoch++;
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _fetchTotp() async {
    final epoch = _fetchEpoch;
    if (_inFlightEpoch == epoch) return;
    final secret = widget.totpSecretOrUri;
    _inFlightEpoch = epoch;
    try {
      final result = await ref.read(bridgeProvider).computeTotp(secret);
      if (!mounted ||
          epoch != _fetchEpoch ||
          secret != widget.totpSecretOrUri) {
        return;
      }
      final period = result.period > 0 ? result.period : 30;
      final remaining = result.remainingSecs.clamp(0, period);
      setState(() {
        _totp = result;
        _period = period;
        _remainingSecs = remaining;
        _expiresAt = DateTime.now().add(Duration(seconds: remaining));
        _error = null;
      });
    } on FreshWardenException catch (e) {
      if (!mounted ||
          epoch != _fetchEpoch ||
          secret != widget.totpSecretOrUri) {
        return;
      }
      setState(() {
        _error = e.message;
      });
    } finally {
      if (_inFlightEpoch == epoch) {
        _inFlightEpoch = null;
      }
    }
  }

  void _onTick() {
    if (!mounted || _error != null) return;
    final expiresAt = _expiresAt;
    if (_totp == null || expiresAt == null) {
      _fetchTotp();
      return;
    }
    final remainingMs = expiresAt.difference(DateTime.now()).inMilliseconds;
    if (remainingMs <= 0) {
      _fetchTotp();
      return;
    }
    final nextSecs = ((remainingMs + 999) ~/ 1000).clamp(1, _period);
    if (nextSecs != _remainingSecs) {
      setState(() {
        _remainingSecs = nextSecs;
      });
    }
  }

  String _formatCode(String code) {
    if (code.length == 6) {
      return '${code.substring(0, 3)} ${code.substring(3)}';
    }
    if (code.length == 8) {
      return '${code.substring(0, 4)} ${code.substring(4)}';
    }
    return code;
  }

  Future<void> _copyCode() async {
    final code = _totp?.code;
    if (code == null || code.isEmpty) return;

    final settings = ref.read(settingsProvider);
    final clearAfter = settings.clipboardClearDuration;
    try {
      await ref.read(bridgeProvider).copySensitive(
            code,
            autoClearAfter: clearAfter,
          );
      if (!mounted) return;
      if (widget.onCopied != null) {
        widget.onCopied!(code, clearAfter);
        return;
      }
      final l10n = AppLocalizations.of(context);
      showCopyToast(context, l10n.totpCopiedAutoClear(clearAfter.inSeconds));
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      showCopyToast(context, e.message, isError: true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final progress =
        _period > 0 ? (_remainingSecs.clamp(0, _period) / _period) : 0.0;
    final isLow = _remainingSecs <= 5;
    final ringColor = isLow ? scheme.error : scheme.primary;

    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    l10n.authenticatorTotp,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.labelMedium?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                  ),
                ),
                if (_totp != null) ...[
                  const SizedBox(width: 8),
                  SizedBox(
                    width: 22,
                    height: 22,
                    child: Stack(
                      alignment: Alignment.center,
                      children: [
                        CircularProgressIndicator(
                          value: progress,
                          strokeWidth: 2.5,
                          color: ringColor,
                          backgroundColor: scheme.surfaceContainerHighest,
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 6),
                  Text(
                    '${_remainingSecs}s',
                    key: const Key('totp_countdown_text'),
                    style: FreshWardenTheme.monospace(
                      context,
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: ringColor,
                    ),
                  ),
                ],
              ],
            ),
            const SizedBox(height: 8),
            if (_error != null)
              Text(
                _error!,
                style: Theme.of(context)
                    .textTheme
                    .bodySmall
                    ?.copyWith(color: scheme.error),
              )
            else
              Row(
                children: [
                  Expanded(
                    child: Text(
                      _totp == null ? '------' : _formatCode(_totp!.code),
                      key: const Key('totp_code_text'),
                      style: FreshWardenTheme.monospace(
                        context,
                        fontSize: 22,
                        fontWeight: FontWeight.w700,
                        letterSpacing: 1.5,
                      ),
                    ),
                  ),
                  IconButton(
                    key: const Key('copy_totp_button'),
                    tooltip: l10n.copyTotpCode,
                    onPressed: _totp == null ? null : _copyCode,
                    icon: const Icon(Icons.copy_outlined, size: 18),
                  ),
                ],
              ),
            const Divider(height: 16),
            Row(
              children: [
                Text(
                  l10n.secretSeed,
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: scheme.onSurfaceVariant,
                      ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    _revealSecret ? widget.totpSecretOrUri : '••••••••••••••••',
                    overflow: TextOverflow.ellipsis,
                    style: FreshWardenTheme.monospace(context, fontSize: 12),
                  ),
                ),
                IconButton(
                  key: const Key('reveal_totp_secret_button'),
                  tooltip: _revealSecret
                      ? l10n.hideTotpSeed
                      : l10n.revealTotpSeed,
                  constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
                  padding: const EdgeInsets.all(4),
                  onPressed: () {
                    setState(() {
                      _revealSecret = !_revealSecret;
                    });
                  },
                  icon: Icon(
                    _revealSecret
                        ? Icons.visibility_off_outlined
                        : Icons.visibility_outlined,
                    size: 18,
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
