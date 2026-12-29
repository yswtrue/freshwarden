import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import 'bank_account_fields.dart';
import 'card_fields.dart';
import 'drivers_license_fields.dart';
import 'identity_fields.dart';
import 'login_fields.dart';
import 'passport_fields.dart';
import 'ssh_key_fields.dart';

/// Stateless card dispatching to the type-specific editor field widget for
/// the selected [cipherType]. Controllers remain owned and disposed by
/// `ItemEditorPaneState`.
class ItemEditorTypeFieldsCard extends StatelessWidget {
  const ItemEditorTypeFieldsCard({
    super.key,
    required this.cipherType,
    required this.canEdit,
    required this.hidePasswords,
    // Login
    required this.loginUsernameController,
    required this.loginPasswordController,
    required this.loginTotpController,
    required this.uris,
    required this.isGeneratingPassword,
    required this.isScanningQr,
    required this.passkeyCount,
    required this.onAddUri,
    required this.onRemoveUri,
    required this.onUriMatchTypeChanged,
    required this.onGeneratePassword,
    required this.onScanQr,
    // Card
    required this.cardHolderController,
    required this.cardBrandController,
    required this.cardNumberController,
    required this.cardExpMonthController,
    required this.cardExpYearController,
    required this.cardCodeController,
    // Identity
    required this.idTitleController,
    required this.idFirstNameController,
    required this.idMiddleNameController,
    required this.idLastNameController,
    required this.idUsernameController,
    required this.idCompanyController,
    required this.idEmailController,
    required this.idPhoneController,
    required this.idAddress1Controller,
    required this.idAddress2Controller,
    required this.idAddress3Controller,
    required this.idCityController,
    required this.idStateController,
    required this.idPostalCodeController,
    required this.idCountryController,
    required this.idSsnController,
    required this.idPassportController,
    required this.idLicenseController,
    // SSH key
    required this.sshPublicKeyController,
    required this.sshPrivateKeyController,
    required this.sshFingerprintController,
    // Bank account
    required this.bankNameController,
    required this.bankHolderController,
    required this.bankTypeController,
    required this.bankAccountNumberController,
    required this.bankRoutingNumberController,
    required this.bankBranchNumberController,
    required this.bankPinController,
    required this.bankSwiftController,
    required this.bankIbanController,
    required this.bankPhoneController,
    // Driver's license
    required this.dlFirstNameController,
    required this.dlMiddleNameController,
    required this.dlLastNameController,
    required this.dlDobController,
    required this.dlNumberController,
    required this.dlCountryController,
    required this.dlStateController,
    required this.dlIssueDateController,
    required this.dlExpirationDateController,
    required this.dlAuthorityController,
    required this.dlClassController,
    // Passport
    required this.passportSurnameController,
    required this.passportGivenNameController,
    required this.passportDobController,
    required this.passportSexController,
    required this.passportBirthPlaceController,
    required this.passportNationalityController,
    required this.passportCountryController,
    required this.passportNumberController,
    required this.passportTypeController,
    required this.passportNationalIdController,
    required this.passportAuthorityController,
    required this.passportIssueDateController,
    required this.passportExpirationDateController,
  });

  final CipherType cipherType;
  final bool canEdit;
  final bool hidePasswords;

  // Login
  final TextEditingController loginUsernameController;
  final TextEditingController loginPasswordController;
  final TextEditingController loginTotpController;
  final List<LoginUriDraft> uris;
  final bool isGeneratingPassword;
  final bool isScanningQr;
  final int passkeyCount;
  final VoidCallback onAddUri;
  final ValueChanged<int> onRemoveUri;
  final void Function(int index, UriMatchType? matchType) onUriMatchTypeChanged;
  final VoidCallback onGeneratePassword;
  final VoidCallback onScanQr;

  // Card
  final TextEditingController cardHolderController;
  final TextEditingController cardBrandController;
  final TextEditingController cardNumberController;
  final TextEditingController cardExpMonthController;
  final TextEditingController cardExpYearController;
  final TextEditingController cardCodeController;

  // Identity
  final TextEditingController idTitleController;
  final TextEditingController idFirstNameController;
  final TextEditingController idMiddleNameController;
  final TextEditingController idLastNameController;
  final TextEditingController idUsernameController;
  final TextEditingController idCompanyController;
  final TextEditingController idEmailController;
  final TextEditingController idPhoneController;
  final TextEditingController idAddress1Controller;
  final TextEditingController idAddress2Controller;
  final TextEditingController idAddress3Controller;
  final TextEditingController idCityController;
  final TextEditingController idStateController;
  final TextEditingController idPostalCodeController;
  final TextEditingController idCountryController;
  final TextEditingController idSsnController;
  final TextEditingController idPassportController;
  final TextEditingController idLicenseController;

  // SSH key
  final TextEditingController sshPublicKeyController;
  final TextEditingController sshPrivateKeyController;
  final TextEditingController sshFingerprintController;

  // Bank account
  final TextEditingController bankNameController;
  final TextEditingController bankHolderController;
  final TextEditingController bankTypeController;
  final TextEditingController bankAccountNumberController;
  final TextEditingController bankRoutingNumberController;
  final TextEditingController bankBranchNumberController;
  final TextEditingController bankPinController;
  final TextEditingController bankSwiftController;
  final TextEditingController bankIbanController;
  final TextEditingController bankPhoneController;

  // Driver's license
  final TextEditingController dlFirstNameController;
  final TextEditingController dlMiddleNameController;
  final TextEditingController dlLastNameController;
  final TextEditingController dlDobController;
  final TextEditingController dlNumberController;
  final TextEditingController dlCountryController;
  final TextEditingController dlStateController;
  final TextEditingController dlIssueDateController;
  final TextEditingController dlExpirationDateController;
  final TextEditingController dlAuthorityController;
  final TextEditingController dlClassController;

  // Passport
  final TextEditingController passportSurnameController;
  final TextEditingController passportGivenNameController;
  final TextEditingController passportDobController;
  final TextEditingController passportSexController;
  final TextEditingController passportBirthPlaceController;
  final TextEditingController passportNationalityController;
  final TextEditingController passportCountryController;
  final TextEditingController passportNumberController;
  final TextEditingController passportTypeController;
  final TextEditingController passportNationalIdController;
  final TextEditingController passportAuthorityController;
  final TextEditingController passportIssueDateController;
  final TextEditingController passportExpirationDateController;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;

    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: switch (cipherType) {
          CipherType.login => LoginFields(
              usernameController: loginUsernameController,
              passwordController: loginPasswordController,
              totpController: loginTotpController,
              uris: uris,
              enabled: canEdit,
              hidePasswords: hidePasswords,
              isGeneratingPassword: isGeneratingPassword,
              isScanningQr: isScanningQr,
              passkeyCount: passkeyCount,
              onAddUri: onAddUri,
              onRemoveUri: onRemoveUri,
              onUriMatchTypeChanged: onUriMatchTypeChanged,
              onGeneratePassword: onGeneratePassword,
              onScanQr: onScanQr,
            ),
          CipherType.card => CardFields(
              cardholderNameController: cardHolderController,
              brandController: cardBrandController,
              numberController: cardNumberController,
              expMonthController: cardExpMonthController,
              expYearController: cardExpYearController,
              codeController: cardCodeController,
              enabled: canEdit,
              hidePasswords: hidePasswords,
            ),
          CipherType.identity => IdentityFields(
              titleController: idTitleController,
              firstNameController: idFirstNameController,
              middleNameController: idMiddleNameController,
              lastNameController: idLastNameController,
              usernameController: idUsernameController,
              companyController: idCompanyController,
              emailController: idEmailController,
              phoneController: idPhoneController,
              address1Controller: idAddress1Controller,
              address2Controller: idAddress2Controller,
              address3Controller: idAddress3Controller,
              cityController: idCityController,
              stateController: idStateController,
              postalCodeController: idPostalCodeController,
              countryController: idCountryController,
              ssnController: idSsnController,
              passportNumberController: idPassportController,
              licenseNumberController: idLicenseController,
              enabled: canEdit,
              hidePasswords: hidePasswords,
            ),
          CipherType.secureNote => Text(
              l10n.editorSecureNoteInfo,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
            ),
          CipherType.sshKey => SshKeyFields(
              publicKeyController: sshPublicKeyController,
              privateKeyController: sshPrivateKeyController,
              fingerprintController: sshFingerprintController,
              enabled: canEdit,
              hidePasswords: hidePasswords,
            ),
          CipherType.bankAccount => BankAccountFields(
              bankNameController: bankNameController,
              nameOnAccountController: bankHolderController,
              accountTypeController: bankTypeController,
              accountNumberController: bankAccountNumberController,
              routingNumberController: bankRoutingNumberController,
              branchNumberController: bankBranchNumberController,
              pinController: bankPinController,
              swiftCodeController: bankSwiftController,
              ibanController: bankIbanController,
              bankContactPhoneController: bankPhoneController,
              enabled: canEdit,
              hidePasswords: hidePasswords,
            ),
          CipherType.driversLicense => DriversLicenseFields(
              firstNameController: dlFirstNameController,
              middleNameController: dlMiddleNameController,
              lastNameController: dlLastNameController,
              dateOfBirthController: dlDobController,
              licenseNumberController: dlNumberController,
              issuingCountryController: dlCountryController,
              issuingStateController: dlStateController,
              issueDateController: dlIssueDateController,
              expirationDateController: dlExpirationDateController,
              issuingAuthorityController: dlAuthorityController,
              licenseClassController: dlClassController,
              enabled: canEdit,
              hidePasswords: hidePasswords,
            ),
          CipherType.passport => PassportFields(
              surnameController: passportSurnameController,
              givenNameController: passportGivenNameController,
              dateOfBirthController: passportDobController,
              sexController: passportSexController,
              birthPlaceController: passportBirthPlaceController,
              nationalityController: passportNationalityController,
              issuingCountryController: passportCountryController,
              passportNumberController: passportNumberController,
              passportTypeController: passportTypeController,
              nationalIdController: passportNationalIdController,
              issuingAuthorityController: passportAuthorityController,
              issueDateController: passportIssueDateController,
              expirationDateController: passportExpirationDateController,
              enabled: canEdit,
              hidePasswords: hidePasswords,
            ),
        },
      ),
    );
  }
}
