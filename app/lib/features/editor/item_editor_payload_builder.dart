import '../../bridge/models.dart';
import 'custom_fields_section.dart';
import 'item_editor_draft_helpers.dart';
import 'login_fields.dart';

/// Builds a [LoginData] payload from raw form values, filtering out blank URIs
/// and preserving existing [fido2Credentials].
LoginData buildLoginPayload({
  required String username,
  required String password,
  required String totp,
  required List<LoginUriDraft> uris,
  required List<Fido2Credential> fido2Credentials,
}) {
  return LoginData(
    username: editorNullIfBlank(username),
    password: editorNullIfEmpty(password),
    totp: editorNullIfBlank(totp),
    uris: uris
        .where((u) => u.controller.text.trim().isNotEmpty)
        .map(
          (u) => LoginUri(
            uri: u.controller.text.trim(),
            matchType: u.matchType,
          ),
        )
        .toList(growable: false),
    fido2Credentials: fido2Credentials,
  );
}

/// Builds a [CardData] payload from raw form values.
CardData buildCardPayload({
  required String cardholderName,
  required String brand,
  required String number,
  required String expMonth,
  required String expYear,
  required String code,
}) {
  return CardData(
    cardholderName: editorNullIfBlank(cardholderName),
    brand: editorNullIfBlank(brand),
    number: editorNullIfBlank(number),
    expMonth: editorNullIfBlank(expMonth),
    expYear: editorNullIfBlank(expYear),
    code: editorNullIfEmpty(code),
  );
}

/// Builds an [IdentityData] payload from raw form values.
IdentityData buildIdentityPayload({
  required String title,
  required String firstName,
  required String middleName,
  required String lastName,
  required String username,
  required String company,
  required String email,
  required String phone,
  required String address1,
  required String address2,
  required String address3,
  required String city,
  required String state,
  required String postalCode,
  required String country,
  required String ssn,
  required String passportNumber,
  required String licenseNumber,
}) {
  return IdentityData(
    title: editorNullIfBlank(title),
    firstName: editorNullIfBlank(firstName),
    middleName: editorNullIfBlank(middleName),
    lastName: editorNullIfBlank(lastName),
    username: editorNullIfBlank(username),
    company: editorNullIfBlank(company),
    email: editorNullIfBlank(email),
    phone: editorNullIfBlank(phone),
    address1: editorNullIfBlank(address1),
    address2: editorNullIfBlank(address2),
    address3: editorNullIfBlank(address3),
    city: editorNullIfBlank(city),
    state: editorNullIfBlank(state),
    postalCode: editorNullIfBlank(postalCode),
    country: editorNullIfBlank(country),
    ssn: editorNullIfBlank(ssn),
    passportNumber: editorNullIfBlank(passportNumber),
    licenseNumber: editorNullIfBlank(licenseNumber),
  );
}

/// Builds an [SshKeyData] payload from raw form values.
SshKeyData buildSshKeyPayload({
  required String publicKey,
  required String privateKey,
  required String keyFingerprint,
}) {
  return SshKeyData(
    publicKey: editorNullIfBlank(publicKey),
    privateKey: editorNullIfEmpty(privateKey),
    keyFingerprint: editorNullIfBlank(keyFingerprint),
  );
}

/// Builds a [BankAccountData] payload from raw form values.
BankAccountData buildBankAccountPayload({
  required String bankName,
  required String nameOnAccount,
  required String accountType,
  required String accountNumber,
  required String routingNumber,
  required String branchNumber,
  required String pin,
  required String swiftCode,
  required String iban,
  required String bankContactPhone,
}) {
  return BankAccountData(
    bankName: editorNullIfBlank(bankName),
    nameOnAccount: editorNullIfBlank(nameOnAccount),
    accountType: editorNullIfBlank(accountType),
    accountNumber: editorNullIfEmpty(accountNumber),
    routingNumber: editorNullIfEmpty(routingNumber),
    branchNumber: editorNullIfBlank(branchNumber),
    pin: editorNullIfEmpty(pin),
    swiftCode: editorNullIfBlank(swiftCode),
    iban: editorNullIfEmpty(iban),
    bankContactPhone: editorNullIfBlank(bankContactPhone),
  );
}

/// Builds a [DriversLicenseData] payload from raw form values.
DriversLicenseData buildDriversLicensePayload({
  required String firstName,
  required String middleName,
  required String lastName,
  required String dateOfBirth,
  required String licenseNumber,
  required String issuingCountry,
  required String issuingState,
  required String issueDate,
  required String expirationDate,
  required String issuingAuthority,
  required String licenseClass,
}) {
  return DriversLicenseData(
    firstName: editorNullIfBlank(firstName),
    middleName: editorNullIfBlank(middleName),
    lastName: editorNullIfBlank(lastName),
    dateOfBirth: editorNullIfBlank(dateOfBirth),
    licenseNumber: editorNullIfEmpty(licenseNumber),
    issuingCountry: editorNullIfBlank(issuingCountry),
    issuingState: editorNullIfBlank(issuingState),
    issueDate: editorNullIfBlank(issueDate),
    expirationDate: editorNullIfBlank(expirationDate),
    issuingAuthority: editorNullIfBlank(issuingAuthority),
    licenseClass: editorNullIfBlank(licenseClass),
  );
}

/// Builds a [PassportData] payload from raw form values.
PassportData buildPassportPayload({
  required String surname,
  required String givenName,
  required String dateOfBirth,
  required String sex,
  required String birthPlace,
  required String nationality,
  required String issuingCountry,
  required String passportNumber,
  required String passportType,
  required String nationalIdentificationNumber,
  required String issuingAuthority,
  required String issueDate,
  required String expirationDate,
}) {
  return PassportData(
    surname: editorNullIfBlank(surname),
    givenName: editorNullIfBlank(givenName),
    dateOfBirth: editorNullIfBlank(dateOfBirth),
    sex: editorNullIfBlank(sex),
    birthPlace: editorNullIfBlank(birthPlace),
    nationality: editorNullIfBlank(nationality),
    issuingCountry: editorNullIfBlank(issuingCountry),
    passportNumber: editorNullIfEmpty(passportNumber),
    passportType: editorNullIfBlank(passportType),
    nationalIdentificationNumber:
        editorNullIfEmpty(nationalIdentificationNumber),
    issuingAuthority: editorNullIfBlank(issuingAuthority),
    issueDate: editorNullIfBlank(issueDate),
    expirationDate: editorNullIfBlank(expirationDate),
  );
}

/// Validates and converts [customFields] drafts into an unmodifiable list of
/// [CustomField] payloads. Returns `null` if any linked field contains an
/// invalid unsigned 32-bit integer ID.
List<CustomField>? buildValidatedCustomFields(
  List<CustomFieldDraft> customFields,
) {
  final result = <CustomField>[];
  for (final f in customFields) {
    int? linkedId;
    if (f.fieldType == CustomFieldType.linked) {
      final raw = f.linkedIdController.text.trim();
      if (raw.isNotEmpty) {
        final parsed = int.tryParse(raw);
        if (parsed == null || parsed < 0 || parsed > 0xFFFFFFFF) {
          return null;
        }
        linkedId = parsed;
      }
    }
    result.add(
      CustomField(
        fieldType: f.fieldType,
        name: editorNullIfBlank(f.nameController.text),
        value: f.fieldType == CustomFieldType.linked
            ? null
            : editorNullIfEmpty(f.valueController.text),
        linkedId: linkedId,
      ),
    );
  }
  return List.unmodifiable(result);
}
