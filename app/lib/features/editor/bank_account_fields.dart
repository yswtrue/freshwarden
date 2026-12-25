import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../../theme/desktop_theme.dart';

/// Bank account editor fields with reveal toggles for sensitive values.
class BankAccountFields extends StatefulWidget {
  const BankAccountFields({
    super.key,
    required this.bankNameController,
    required this.nameOnAccountController,
    required this.accountTypeController,
    required this.accountNumberController,
    required this.routingNumberController,
    required this.branchNumberController,
    required this.pinController,
    required this.swiftCodeController,
    required this.ibanController,
    required this.bankContactPhoneController,
    required this.enabled,
  });

  final TextEditingController bankNameController;
  final TextEditingController nameOnAccountController;
  final TextEditingController accountTypeController;
  final TextEditingController accountNumberController;
  final TextEditingController routingNumberController;
  final TextEditingController branchNumberController;
  final TextEditingController pinController;
  final TextEditingController swiftCodeController;
  final TextEditingController ibanController;
  final TextEditingController bankContactPhoneController;
  final bool enabled;

  @override
  State<BankAccountFields> createState() => _BankAccountFieldsState();
}

class _BankAccountFieldsState extends State<BankAccountFields> {
  bool _revealAccountNumber = false;
  bool _revealRoutingNumber = false;
  bool _revealPin = false;
  bool _revealIban = false;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TextField(
          key: const Key('editor_bank_name_field'),
          controller: widget.bankNameController,
          enabled: widget.enabled,
          decoration: InputDecoration(
            labelText: l10n.bankName,
            prefixIcon: const Icon(Icons.account_balance_outlined, size: 18),
          ),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_bank_holder_field'),
          controller: widget.nameOnAccountController,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.nameOnAccount),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_bank_type_field'),
          controller: widget.accountTypeController,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.accountType),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_bank_account_number_field'),
          controller: widget.accountNumberController,
          enabled: widget.enabled,
          obscureText: !_revealAccountNumber,
          enableSuggestions: false,
          autocorrect: false,
          style: FreshWardenTheme.monospace(context),
          decoration: InputDecoration(
            labelText: l10n.accountNumber,
            suffixIcon: IconButton(
              onPressed: () =>
                  setState(() => _revealAccountNumber = !_revealAccountNumber),
              icon: Icon(
                _revealAccountNumber
                    ? Icons.visibility_off_outlined
                    : Icons.visibility_outlined,
                size: 18,
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_bank_routing_number_field'),
          controller: widget.routingNumberController,
          enabled: widget.enabled,
          obscureText: !_revealRoutingNumber,
          enableSuggestions: false,
          autocorrect: false,
          style: FreshWardenTheme.monospace(context),
          decoration: InputDecoration(
            labelText: l10n.routingNumber,
            suffixIcon: IconButton(
              onPressed: () =>
                  setState(() => _revealRoutingNumber = !_revealRoutingNumber),
              icon: Icon(
                _revealRoutingNumber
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
                key: const Key('editor_bank_branch_number_field'),
                controller: widget.branchNumberController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.branchNumber),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_bank_pin_field'),
                controller: widget.pinController,
                enabled: widget.enabled,
                obscureText: !_revealPin,
                enableSuggestions: false,
                autocorrect: false,
                style: FreshWardenTheme.monospace(context),
                decoration: InputDecoration(
                  labelText: l10n.pinLabel,
                  suffixIcon: IconButton(
                    onPressed: () => setState(() => _revealPin = !_revealPin),
                    icon: Icon(
                      _revealPin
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
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_bank_swift_field'),
          controller: widget.swiftCodeController,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.swiftCode),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_bank_iban_field'),
          controller: widget.ibanController,
          enabled: widget.enabled,
          obscureText: !_revealIban,
          enableSuggestions: false,
          autocorrect: false,
          style: FreshWardenTheme.monospace(context),
          decoration: InputDecoration(
            labelText: l10n.ibanLabel,
            suffixIcon: IconButton(
              onPressed: () => setState(() => _revealIban = !_revealIban),
              icon: Icon(
                _revealIban
                    ? Icons.visibility_off_outlined
                    : Icons.visibility_outlined,
                size: 18,
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_bank_phone_field'),
          controller: widget.bankContactPhoneController,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.bankContactPhone),
        ),
      ],
    );
  }
}
