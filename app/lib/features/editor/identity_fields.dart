import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../../theme/desktop_theme.dart';

/// Identity-specific editor fields covering personal details, contact info,
/// address, and masked government identifiers (SSN, passport, license).
class IdentityFields extends StatefulWidget {
  const IdentityFields({
    super.key,
    required this.titleController,
    required this.firstNameController,
    required this.middleNameController,
    required this.lastNameController,
    required this.usernameController,
    required this.companyController,
    required this.emailController,
    required this.phoneController,
    required this.address1Controller,
    required this.address2Controller,
    required this.address3Controller,
    required this.cityController,
    required this.stateController,
    required this.postalCodeController,
    required this.countryController,
    required this.ssnController,
    required this.passportNumberController,
    required this.licenseNumberController,
    required this.enabled,
    this.hidePasswords = false,
  });

  final TextEditingController titleController;
  final TextEditingController firstNameController;
  final TextEditingController middleNameController;
  final TextEditingController lastNameController;
  final TextEditingController usernameController;
  final TextEditingController companyController;
  final TextEditingController emailController;
  final TextEditingController phoneController;
  final TextEditingController address1Controller;
  final TextEditingController address2Controller;
  final TextEditingController address3Controller;
  final TextEditingController cityController;
  final TextEditingController stateController;
  final TextEditingController postalCodeController;
  final TextEditingController countryController;
  final TextEditingController ssnController;
  final TextEditingController passportNumberController;
  final TextEditingController licenseNumberController;
  final bool enabled;
  final bool hidePasswords;

  @override
  State<IdentityFields> createState() => _IdentityFieldsState();
}

class _IdentityFieldsState extends State<IdentityFields> {
  bool _revealSsn = false;
  bool _revealPassport = false;
  bool _revealLicense = false;

  @override
  void didUpdateWidget(covariant IdentityFields oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.hidePasswords && !oldWidget.hidePasswords) {
      _revealSsn = false;
      _revealPassport = false;
      _revealLicense = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final revealSsn = !widget.hidePasswords && _revealSsn;
    final revealPassport = !widget.hidePasswords && _revealPassport;
    final revealLicense = !widget.hidePasswords && _revealLicense;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            SizedBox(
              width: 90,
              child: TextField(
                key: const Key('editor_identity_title_field'),
                controller: widget.titleController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.titleLabel),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_identity_first_name_field'),
                controller: widget.firstNameController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.firstNameLabel),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_identity_middle_name_field'),
                controller: widget.middleNameController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.middleNameLabel),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_identity_last_name_field'),
                controller: widget.lastNameController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.lastNameLabel),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_identity_username_field'),
                controller: widget.usernameController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.username),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_identity_company_field'),
          controller: widget.companyController,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.company),
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_identity_email_field'),
                controller: widget.emailController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.email),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_identity_phone_field'),
                controller: widget.phoneController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.phone),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_identity_address1_field'),
          controller: widget.address1Controller,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.address1Label),
        ),
        const SizedBox(height: 8),
        TextField(
          key: const Key('editor_identity_address2_field'),
          controller: widget.address2Controller,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.address2Label),
        ),
        const SizedBox(height: 8),
        TextField(
          key: const Key('editor_identity_address3_field'),
          controller: widget.address3Controller,
          enabled: widget.enabled,
          decoration: InputDecoration(labelText: l10n.address3Label),
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_identity_city_field'),
                controller: widget.cityController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.cityLabel),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_identity_state_field'),
                controller: widget.stateController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.stateRegionLabel),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('editor_identity_postal_code_field'),
                controller: widget.postalCodeController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.postalCodeLabel),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_identity_country_field'),
                controller: widget.countryController,
                enabled: widget.enabled,
                decoration: InputDecoration(labelText: l10n.countryLabel),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('editor_identity_ssn_field'),
          controller: widget.ssnController,
          enabled: widget.enabled,
          obscureText: widget.hidePasswords || !_revealSsn,
          enableSuggestions: false,
          autocorrect: false,
          enableIMEPersonalizedLearning: false,
          style: FreshWardenTheme.monospace(context),
          decoration: InputDecoration(
            labelText: l10n.ssnNationalIdLabel,
            suffixIcon: IconButton(
              key: const Key('editor_identity_toggle_ssn'),
              tooltip: revealSsn ? l10n.hideSsn : l10n.showSsn,
              onPressed: widget.hidePasswords
                  ? null
                  : () => setState(() => _revealSsn = !_revealSsn),
              icon: Icon(
                revealSsn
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
                key: const Key('editor_identity_passport_field'),
                controller: widget.passportNumberController,
                enabled: widget.enabled,
                obscureText: widget.hidePasswords || !_revealPassport,
                enableSuggestions: false,
                autocorrect: false,
                enableIMEPersonalizedLearning: false,
                style: FreshWardenTheme.monospace(context),
                decoration: InputDecoration(
                  labelText: l10n.passportNumberLabel,
                  suffixIcon: IconButton(
                    key: const Key('editor_identity_toggle_passport'),
                    tooltip: revealPassport
                        ? l10n.hidePassport
                        : l10n.showPassport,
                    onPressed: widget.hidePasswords
                        ? null
                        : () => setState(
                              () => _revealPassport = !_revealPassport,
                            ),
                    icon: Icon(
                      revealPassport
                          ? Icons.visibility_off_outlined
                          : Icons.visibility_outlined,
                      size: 18,
                    ),
                  ),
                ),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                key: const Key('editor_identity_license_field'),
                controller: widget.licenseNumberController,
                enabled: widget.enabled,
                obscureText: widget.hidePasswords || !_revealLicense,
                enableSuggestions: false,
                autocorrect: false,
                enableIMEPersonalizedLearning: false,
                style: FreshWardenTheme.monospace(context),
                decoration: InputDecoration(
                  labelText: l10n.licenseNumberLabel,
                  suffixIcon: IconButton(
                    key: const Key('editor_identity_toggle_license'),
                    tooltip: revealLicense
                        ? l10n.hideLicense
                        : l10n.showLicense,
                    onPressed: widget.hidePasswords
                        ? null
                        : () => setState(
                              () => _revealLicense = !_revealLicense,
                            ),
                    icon: Icon(
                      revealLicense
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
