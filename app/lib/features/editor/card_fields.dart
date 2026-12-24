import 'package:material_ui/material_ui.dart';

import '../../theme/desktop_theme.dart';

/// Card-specific editor fields with masked toggles for number and security code.
class CardFields extends StatefulWidget {
  const CardFields({
    super.key,
    required this.cardholderNameController,
    required this.brandController,
    required this.numberController,
    required this.expMonthController,
    required this.expYearController,
    required this.codeController,
    required this.enabled,
  });

  final TextEditingController cardholderNameController;
  final TextEditingController brandController;
  final TextEditingController numberController;
  final TextEditingController expMonthController;
  final TextEditingController expYearController;
  final TextEditingController codeController;
  final bool enabled;

  @override
  State<CardFields> createState() => _CardFieldsState();
}

class _CardFieldsState extends State<CardFields> {
  bool _revealNumber = false;
  bool _revealCode = false;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TextField(
          key: const Key('editor_card_holder_field'),
          controller: widget.cardholderNameController,
          enabled: widget.enabled,
          decoration: const InputDecoration(
            labelText: 'Cardholder Name',
            prefixIcon: Icon(Icons.person_outline, size: 18),
          ),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_card_brand_field'),
          controller: widget.brandController,
          enabled: widget.enabled,
          decoration: const InputDecoration(
            labelText: 'Brand (Visa, Mastercard, Amex, ...)',
            prefixIcon: Icon(Icons.credit_card_outlined, size: 18),
          ),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_card_number_field'),
          controller: widget.numberController,
          enabled: widget.enabled,
          obscureText: !_revealNumber,
          enableSuggestions: false,
          autocorrect: false,
          style: FreshWardenTheme.monospace(context),
          decoration: InputDecoration(
            labelText: 'Card Number',
            suffixIcon: IconButton(
              key: const Key('editor_card_toggle_number'),
              tooltip: _revealNumber ? 'Hide card number' : 'Show card number',
              onPressed: () => setState(() => _revealNumber = !_revealNumber),
              icon: Icon(
                _revealNumber
                    ? Icons.visibility_off_outlined
                    : Icons.visibility_outlined,
                size: 18,
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_card_exp_month_field'),
                controller: widget.expMonthController,
                enabled: widget.enabled,
                decoration: const InputDecoration(
                  labelText: 'Exp. Month (MM)',
                ),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_card_exp_year_field'),
                controller: widget.expYearController,
                enabled: widget.enabled,
                decoration: const InputDecoration(
                  labelText: 'Exp. Year (YYYY)',
                ),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_card_code_field'),
                controller: widget.codeController,
                enabled: widget.enabled,
                obscureText: !_revealCode,
                enableSuggestions: false,
                autocorrect: false,
                style: FreshWardenTheme.monospace(context),
                decoration: InputDecoration(
                  labelText: 'Security Code',
                  suffixIcon: IconButton(
                    key: const Key('editor_card_toggle_code'),
                    tooltip: _revealCode ? 'Hide code' : 'Show code',
                    onPressed: () => setState(() => _revealCode = !_revealCode),
                    icon: Icon(
                      _revealCode
                          ? Icons.visibility_off_outlined
                          : Icons.visibility_outlined,
                      size: 18,
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }
}
