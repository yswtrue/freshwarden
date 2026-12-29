import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../../theme/desktop_theme.dart';

/// Passport editor fields with reveal toggles for passport and national ID numbers.
class PassportFields extends StatefulWidget {
  const PassportFields({
    super.key,
    required this.surnameController,
    required this.givenNameController,
    required this.dateOfBirthController,
    required this.sexController,
    required this.birthPlaceController,
    required this.nationalityController,
    required this.issuingCountryController,
    required this.passportNumberController,
    required this.passportTypeController,
    required this.nationalIdController,
    required this.issuingAuthorityController,
    required this.issueDateController,
    required this.expirationDateController,
    required this.enabled,
    this.hidePasswords = false,
  });

  final TextEditingController surnameController;
  final TextEditingController givenNameController;
  final TextEditingController dateOfBirthController;
  final TextEditingController sexController;
  final TextEditingController birthPlaceController;
  final TextEditingController nationalityController;
  final TextEditingController issuingCountryController;
  final TextEditingController passportNumberController;
  final TextEditingController passportTypeController;
  final TextEditingController nationalIdController;
  final TextEditingController issuingAuthorityController;
  final TextEditingController issueDateController;
  final TextEditingController expirationDateController;
  final bool enabled;
  final bool hidePasswords;

  @override
  State<PassportFields> createState() => _PassportFieldsState();
}

class _PassportFieldsState extends State<PassportFields> {
  bool _revealPassportNumber = false;
  bool _revealNationalId = false;

  @override
  void didUpdateWidget(covariant PassportFields oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.hidePasswords && !oldWidget.hidePasswords) {
      _revealPassportNumber = false;
      _revealNationalId = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final revealPassportNumber = !widget.hidePasswords && _revealPassportNumber;
    final revealNationalId = !widget.hidePasswords && _revealNationalId;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_passport_given_name_field'),
                controller: widget.givenNameController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.givenName),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_passport_surname_field'),
                controller: widget.surnameController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.surname),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_passport_number_field'),
          controller: widget.passportNumberController,
          enabled: widget.enabled,
          obscureText: widget.hidePasswords || !_revealPassportNumber,
          enableSuggestions: false,
          autocorrect: false,
          enableIMEPersonalizedLearning: false,
          style: FreshWardenTheme.monospace(context),
          decoration: InputDecoration(
            labelText: l10n.passportNumber,
            suffixIcon: IconButton(
              tooltip: revealPassportNumber
                  ? l10n.hidePassportNumber
                  : l10n.showPassportNumber,
              onPressed: widget.hidePasswords
                  ? null
                  : () => setState(
                        () => _revealPassportNumber = !_revealPassportNumber,
                      ),
              icon: Icon(
                revealPassportNumber
                    ? Icons.visibility_off_outlined
                    : Icons.visibility_outlined,
                size: 18,
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_passport_national_id_field'),
          controller: widget.nationalIdController,
          enabled: widget.enabled,
          obscureText: widget.hidePasswords || !_revealNationalId,
          enableSuggestions: false,
          autocorrect: false,
          enableIMEPersonalizedLearning: false,
          style: FreshWardenTheme.monospace(context),
          decoration: InputDecoration(
            labelText: l10n.nationalIdNumber,
            suffixIcon: IconButton(
              tooltip: revealNationalId
                  ? l10n.hideNationalIdNumber
                  : l10n.showNationalIdNumber,
              onPressed: widget.hidePasswords
                  ? null
                  : () => setState(
                        () => _revealNationalId = !_revealNationalId,
                      ),
              icon: Icon(
                revealNationalId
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
                key: const Key('editor_passport_dob_field'),
                controller: widget.dateOfBirthController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.dateOfBirth),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_passport_sex_field'),
                controller: widget.sexController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.sexLabel),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_passport_nationality_field'),
                controller: widget.nationalityController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.nationality),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_passport_type_field'),
                controller: widget.passportTypeController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.passportType),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_passport_birth_place_field'),
                controller: widget.birthPlaceController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.birthPlace),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_passport_country_field'),
                controller: widget.issuingCountryController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.issuingCountry),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_passport_issue_date_field'),
                controller: widget.issueDateController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.issueDate),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_passport_expiration_date_field'),
                controller: widget.expirationDateController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.expirationDate),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_passport_authority_field'),
          controller: widget.issuingAuthorityController,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.issuingAuthority),
        ),
      ],
    );
  }
}
