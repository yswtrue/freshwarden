import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../../theme/desktop_theme.dart';
import '../common/copy_toast.dart';

enum _GeneratorMode {
  password,
  passphrase,
  username,
}

enum _UsernameStrategy {
  randomWord,
  plusAddressed,
  catchAll,
}

/// Modal dialog for generating passwords, passphrases, and usernames via `fw-agent`.
class GeneratorDialog extends StatelessWidget {
  const GeneratorDialog({super.key});

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return AlertDialog(
      title: Text(l10n.generatorTitle),
      content: const SizedBox(
        width: 480,
        child: SingleChildScrollView(
          child: GeneratorBody(),
        ),
      ),
      actions: [
        TextButton(
          key: const Key('generator_close_button'),
          onPressed: () => Navigator.of(context).pop(),
          child: Text(l10n.close),
        ),
      ],
    );
  }
}

/// Shared generator body used by both [GeneratorDialog] (desktop) and the
/// mobile generator tab (`MobileShell`).
class GeneratorBody extends ConsumerStatefulWidget {
  const GeneratorBody({
    super.key,
    this.isMobile = false,
    this.outputTextKey = const Key('generator_output_text'),
  });

  final bool isMobile;
  final Key outputTextKey;

  @override
  ConsumerState<GeneratorBody> createState() => _GeneratorBodyState();
}

class _GeneratorBodyState extends ConsumerState<GeneratorBody> {
  _GeneratorMode _mode = _GeneratorMode.password;

  // Password options
  int _pwLength = 20;
  bool _pwUpper = true;
  bool _pwLower = true;
  bool _pwNumbers = true;
  bool _pwSpecial = true;
  bool _pwAvoidAmbiguous = false;

  // Passphrase options
  int _ppWords = 4;
  String _ppSeparator = '-';
  bool _ppCapitalize = false;
  bool _ppIncludeNumber = false;

  // Username options
  _UsernameStrategy _usernameStrategy = _UsernameStrategy.randomWord;
  bool _usernameIncludeNumber = true;
  final _baseEmailController = TextEditingController();
  final _catchAllDomainController = TextEditingController(text: 'example.com');
  Timer? _debounceTimer;

  String _output = '';
  bool _isGenerating = false;
  int _genRequestId = 0;
  String? _statusMessage;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    final email = ref.read(sessionProvider).email;
    _baseEmailController.text =
        (email != null && email.contains('@')) ? email : 'alice@example.com';
    _regenerate();
  }

  @override
  void dispose() {
    _debounceTimer?.cancel();
    _baseEmailController.dispose();
    _catchAllDomainController.dispose();
    super.dispose();
  }

  void _scheduleDebouncedRegenerate() {
    _debounceTimer?.cancel();
    _debounceTimer = Timer(const Duration(milliseconds: 250), () {
      if (mounted) {
        unawaited(_regenerate());
      }
    });
  }

  Future<void> _regenerate() async {
    _debounceTimer?.cancel();
    final requestId = ++_genRequestId;
    setState(() {
      _isGenerating = true;
      _statusMessage = null;
      _statusIsError = false;
    });

    final bridge = ref.read(bridgeProvider);
    try {
      final result = switch (_mode) {
        _GeneratorMode.password => await bridge.generatePassword(
            PasswordGenOptions(
              length: _pwLength,
              uppercase: _pwUpper,
              lowercase: _pwLower,
              numbers: _pwNumbers,
              special: _pwSpecial,
              minNumbers: _pwNumbers ? 1 : 0,
              minSpecial: _pwSpecial ? 1 : 0,
              avoidAmbiguous: _pwAvoidAmbiguous,
            ),
          ),
        _GeneratorMode.passphrase => await bridge.generatePassphrase(
            PassphraseGenOptions(
              numWords: _ppWords,
              separator: _ppSeparator,
              capitalize: _ppCapitalize,
              includeNumber: _ppIncludeNumber,
            ),
          ),
        _GeneratorMode.username => await bridge.generateUsername(
            switch (_usernameStrategy) {
              _UsernameStrategy.randomWord => UsernameGenOptions.randomWord(
                  includeNumber: _usernameIncludeNumber,
                ),
              _UsernameStrategy.plusAddressed =>
                UsernameGenOptions.plusAddressedEmail(
                  baseEmail: _baseEmailController.text.trim().isEmpty
                      ? 'alice@example.com'
                      : _baseEmailController.text.trim(),
                ),
              _UsernameStrategy.catchAll => UsernameGenOptions.catchAllEmail(
                  domain: _catchAllDomainController.text.trim().isEmpty
                      ? 'example.com'
                      : _catchAllDomainController.text.trim(),
                ),
            },
          ),
      };
      if (!mounted || requestId != _genRequestId) return;
      setState(() {
        _output = result;
        _isGenerating = false;
      });
    } on FreshWardenException catch (e) {
      if (!mounted || requestId != _genRequestId) return;
      setState(() {
        _statusMessage = e.message;
        _statusIsError = true;
        _isGenerating = false;
      });
    }
  }

  Future<void> _copyOutput() async {
    if (_output.isEmpty) return;
    final res = await copySensitiveWithFeedback(
      context: context,
      ref: ref,
      value: _output,
      successMessage: (l10n, clearAfter) => widget.isMobile
          ? l10n.copiedAutoClear(clearAfter.inSeconds)
          : l10n.copiedToClipboardAutoClear(clearAfter.inSeconds),
    );
    if (!mounted) return;
    setState(() {
      _statusMessage = res.message;
      _statusIsError = !res.copied;
    });
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        SegmentedButton<_GeneratorMode>(
          segments: [
            ButtonSegment<_GeneratorMode>(
              value: _GeneratorMode.password,
              label: Text(
                l10n.generatorPasswordTab,
                key: const Key('gen_tab_password'),
              ),
              icon: widget.isMobile
                  ? null
                  : const Icon(Icons.password_outlined, size: 16),
            ),
            ButtonSegment<_GeneratorMode>(
              value: _GeneratorMode.passphrase,
              label: Text(
                l10n.generatorPassphraseTab,
                key: const Key('gen_tab_passphrase'),
              ),
              icon: widget.isMobile
                  ? null
                  : const Icon(Icons.short_text_outlined, size: 16),
            ),
            ButtonSegment<_GeneratorMode>(
              value: _GeneratorMode.username,
              label: Text(
                l10n.generatorUsernameTab,
                key: const Key('gen_tab_username'),
              ),
              icon: widget.isMobile
                  ? null
                  : const Icon(Icons.alternate_email, size: 16),
            ),
          ],
          selected: {_mode},
          onSelectionChanged: (selection) {
            setState(() {
              _mode = selection.first;
            });
            _regenerate();
          },
        ),
        const SizedBox(height: 16),
        if (widget.isMobile) ...[
          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: scheme.surfaceContainerHighest,
              borderRadius: BorderRadius.circular(10),
            ),
            child: SelectableText(
              _output,
              key: widget.outputTextKey,
              style: FreshWardenTheme.monospace(
                context,
                fontSize: 15,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: FilledButton.icon(
                  key: const Key('generator_regenerate_button'),
                  onPressed: _isGenerating ? null : _regenerate,
                  icon: const Icon(Icons.refresh, size: 18),
                  label: Text(l10n.regenerate),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: FilledButton.tonalIcon(
                  key: const Key('generator_copy_button'),
                  onPressed: _output.isEmpty ? null : _copyOutput,
                  icon: const Icon(Icons.copy, size: 18),
                  label: Text(l10n.copy),
                ),
              ),
            ],
          ),
          if (_statusMessage != null) ...[
            const SizedBox(height: 8),
            Text(
              _statusMessage!,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: _statusIsError ? scheme.error : scheme.primary,
                  ),
            ),
          ],
        ] else
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: scheme.surfaceContainerHighest.withValues(alpha: 0.55),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(
                color: scheme.outlineVariant.withValues(alpha: 0.7),
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: SelectableText(
                        _output.isEmpty ? '...' : _output,
                        key: widget.outputTextKey,
                        style: FreshWardenTheme.monospace(
                          context,
                          fontSize: 15,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                    IconButton(
                      key: const Key('generator_regenerate_button'),
                      tooltip: l10n.regenerate,
                      onPressed: _isGenerating ? null : _regenerate,
                      icon: const Icon(Icons.refresh),
                    ),
                    IconButton(
                      key: const Key('generator_copy_button'),
                      tooltip: l10n.copyGeneratedValue,
                      onPressed: _output.isEmpty ? null : _copyOutput,
                      icon: const Icon(Icons.copy_outlined),
                    ),
                  ],
                ),
                if (_statusMessage != null) ...[
                  const SizedBox(height: 6),
                  Text(
                    _statusMessage!,
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: _statusIsError ? scheme.error : scheme.primary,
                        ),
                  ),
                ],
              ],
            ),
          ),
        const SizedBox(height: 16),
        switch (_mode) {
          _GeneratorMode.password => _buildPasswordOptions(l10n),
          _GeneratorMode.passphrase => _buildPassphraseOptions(l10n),
          _GeneratorMode.username => _buildUsernameOptions(l10n),
        },
      ],
    );
  }

  Widget _buildPasswordOptions(AppLocalizations l10n) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(l10n.lengthTitle),
            Text(
              '$_pwLength',
              style: FreshWardenTheme.monospace(
                context,
                fontWeight: FontWeight.w600,
              ),
            ),
          ],
        ),
        Slider(
          key: const Key('gen_pw_length_slider'),
          min: 8,
          max: 64,
          divisions: 56,
          value: _pwLength.toDouble(),
          onChanged: (value) {
            setState(() => _pwLength = value.round());
          },
          onChangeEnd: (_) => _regenerate(),
        ),
        Wrap(
          spacing: 8,
          runSpacing: 4,
          children: [
            FilterChip(
              label: const Text('A-Z'),
              selected: _pwUpper,
              onSelected: (v) {
                setState(() => _pwUpper = v);
                _regenerate();
              },
            ),
            FilterChip(
              label: const Text('a-z'),
              selected: _pwLower,
              onSelected: (v) {
                setState(() => _pwLower = v);
                _regenerate();
              },
            ),
            FilterChip(
              label: const Text('0-9'),
              selected: _pwNumbers,
              onSelected: (v) {
                setState(() => _pwNumbers = v);
                _regenerate();
              },
            ),
            FilterChip(
              label: const Text('!@#\$%'),
              selected: _pwSpecial,
              onSelected: (v) {
                setState(() => _pwSpecial = v);
                _regenerate();
              },
            ),
            FilterChip(
              label: Text(l10n.avoidAmbiguousShort),
              selected: _pwAvoidAmbiguous,
              onSelected: (v) {
                setState(() => _pwAvoidAmbiguous = v);
                _regenerate();
              },
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildPassphraseOptions(AppLocalizations l10n) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(l10n.numberOfWords),
            Text(
              '$_ppWords',
              style: FreshWardenTheme.monospace(
                context,
                fontWeight: FontWeight.w600,
              ),
            ),
          ],
        ),
        Slider(
          key: const Key('gen_pp_words_slider'),
          min: 3,
          max: 12,
          divisions: 9,
          value: _ppWords.toDouble(),
          onChanged: (value) {
            setState(() => _ppWords = value.round());
          },
          onChangeEnd: (_) => _regenerate(),
        ),
        Row(
          children: [
            Text(l10n.separatorLabel),
            const SizedBox(width: 12),
            DropdownButton<String>(
              value: _ppSeparator,
              items: [
                DropdownMenuItem(value: '-', child: Text(l10n.separatorHyphen)),
                DropdownMenuItem(value: '.', child: Text(l10n.separatorDot)),
                DropdownMenuItem(
                  value: '_',
                  child: Text(l10n.separatorUnderscore),
                ),
                DropdownMenuItem(value: ' ', child: Text(l10n.separatorSpace)),
              ],
              onChanged: (value) {
                if (value == null) return;
                setState(() => _ppSeparator = value);
                _regenerate();
              },
            ),
          ],
        ),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(l10n.capitalizeWords),
          value: _ppCapitalize,
          onChanged: (v) {
            setState(() => _ppCapitalize = v);
            _regenerate();
          },
        ),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(l10n.includeNumberOption),
          value: _ppIncludeNumber,
          onChanged: (v) {
            setState(() => _ppIncludeNumber = v);
            _regenerate();
          },
        ),
      ],
    );
  }

  Widget _buildUsernameOptions(AppLocalizations l10n) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        SegmentedButton<_UsernameStrategy>(
          segments: [
            ButtonSegment(
              value: _UsernameStrategy.randomWord,
              label: Text(l10n.generatorWordTab),
            ),
            ButtonSegment(
              value: _UsernameStrategy.plusAddressed,
              label: Text(l10n.generatorPlusEmailTab),
            ),
            ButtonSegment(
              value: _UsernameStrategy.catchAll,
              label: Text(l10n.generatorCatchAllTab),
            ),
          ],
          selected: {_usernameStrategy},
          onSelectionChanged: (selection) {
            setState(() => _usernameStrategy = selection.first);
            _regenerate();
          },
        ),
        const SizedBox(height: 12),
        if (_usernameStrategy == _UsernameStrategy.randomWord)
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(l10n.includeTrailingNumber),
            value: _usernameIncludeNumber,
            onChanged: (v) {
              setState(() => _usernameIncludeNumber = v);
              _regenerate();
            },
          )
        else if (_usernameStrategy == _UsernameStrategy.plusAddressed)
          TextField(
            controller: _baseEmailController,
            decoration: InputDecoration(
              labelText: l10n.baseEmailLabel,
            ),
            onChanged: (_) => _scheduleDebouncedRegenerate(),
            onSubmitted: (_) => _regenerate(),
          )
        else
          TextField(
            controller: _catchAllDomainController,
            decoration: InputDecoration(
              labelText: l10n.catchAllDomainLabel,
            ),
            onChanged: (_) => _scheduleDebouncedRegenerate(),
            onSubmitted: (_) => _regenerate(),
          ),
      ],
    );
  }
}
