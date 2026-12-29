import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../../theme/desktop_theme.dart';

/// Driver's license editor fields with reveal toggle for license number.
class DriversLicenseFields extends StatefulWidget {
  const DriversLicenseFields({
    super.key,
    required this.firstNameController,
    required this.middleNameController,
    required this.lastNameController,
    required this.dateOfBirthController,
    required this.licenseNumberController,
    required this.issuingCountryController,
    required this.issuingStateController,
    required this.issueDateController,
    required this.expirationDateController,
    required this.issuingAuthorityController,
    required this.licenseClassController,
    required this.enabled,
    this.hidePasswords = false,
  });

  final TextEditingController firstNameController;
  final TextEditingController middleNameController;
  final TextEditingController lastNameController;
  final TextEditingController dateOfBirthController;
  final TextEditingController licenseNumberController;
  final TextEditingController issuingCountryController;
  final TextEditingController issuingStateController;
  final TextEditingController issueDateController;
  final TextEditingController expirationDateController;
  final TextEditingController issuingAuthorityController;
  final TextEditingController licenseClassController;
  final bool enabled;
  final bool hidePasswords;

  @override
  State<DriversLicenseFields> createState() => _DriversLicenseFieldsState();
}

class _DriversLicenseFieldsState extends State<DriversLicenseFields> {
  bool _revealNumber = false;

  @override
  void didUpdateWidget(covariant DriversLicenseFields oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.hidePasswords && !oldWidget.hidePasswords) {
      _revealNumber = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final revealNumber = !widget.hidePasswords && _revealNumber;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_dl_first_name_field'),
                controller: widget.firstNameController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.firstNameLabel),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_dl_last_name_field'),
                controller: widget.lastNameController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.lastNameLabel),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_dl_middle_name_field'),
          controller: widget.middleNameController,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.middleNameLabel),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_dl_number_field'),
          controller: widget.licenseNumberController,
          enabled: widget.enabled,
          obscureText: widget.hidePasswords || !_revealNumber,
          enableSuggestions: false,
          autocorrect: false,
          enableIMEPersonalizedLearning: false,
          style: FreshWardenTheme.monospace(context),
          decoration: InputDecoration(
            labelText: l10n.licenseNumber,
            suffixIcon: IconButton(
              tooltip: revealNumber
                  ? l10n.hideLicenseNumber
                  : l10n.showLicenseNumber,
              onPressed: widget.hidePasswords
                  ? null
                  : () => setState(() => _revealNumber = !_revealNumber),
              icon: Icon(
                revealNumber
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
                key: const Key('editor_dl_dob_field'),
                controller: widget.dateOfBirthController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.dateOfBirth),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_dl_class_field'),
                controller: widget.licenseClassController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.licenseClass),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_dl_country_field'),
                controller: widget.issuingCountryController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.issuingCountry),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_dl_state_field'),
                controller: widget.issuingStateController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.issuingState),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_dl_issue_date_field'),
                controller: widget.issueDateController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.issueDate),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_dl_expiration_date_field'),
                controller: widget.expirationDateController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.expirationDate),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_dl_authority_field'),
          controller: widget.issuingAuthorityController,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.issuingAuthority),
        ),
      ],
    );
  }
}
