import '../../bridge/models.dart';
import 'desktop_edit_draft.dart';

/// Returns `null` when [value] contains only whitespace, otherwise its trimmed text.
String? editorNullIfBlank(String value) {
  final trimmed = value.trim();
  return trimmed.isEmpty ? null : trimmed;
}

/// Returns `null` when [value] is empty, otherwise [value] unchanged.
String? editorNullIfEmpty(String value) => value.isEmpty ? null : value;

String? _preferNonEmpty(String? patch, String? base) {
  if (patch != null && patch.isNotEmpty) return patch;
  return base;
}

String? _preferNonBlank(String? patch, String? base) {
  if (patch != null && patch.trim().isNotEmpty) return patch;
  return base;
}

/// Merges [draftFields] onto [existing] custom fields, replacing matching
/// `(fieldType, name)` entries in place and appending new ones.
List<CustomField> mergeDraftFields(
  List<CustomField> existing,
  List<CustomField> draftFields,
) {
  if (draftFields.isEmpty) return existing;
  if (existing.isEmpty) return draftFields;
  final merged = List<CustomField>.of(existing);
  for (final df in draftFields) {
    final idx = merged.indexWhere(
      (f) => f.fieldType == df.fieldType && f.name == df.name,
    );
    if (idx >= 0) {
      merged[idx] = df;
    } else {
      merged.add(df);
    }
  }
  return merged;
}

/// Overlays non-empty fields from [draft] onto [existing.data] when both share
/// the same [CipherType]; otherwise returns [existing.data] unchanged.
VaultItemData overlayDraftData(
  VaultItem existing,
  DesktopEditDraft? draft,
) {
  if (draft == null || draft.cipherType != existing.cipherType) {
    return existing.data;
  }
  return switch ((existing.data, draft.data)) {
    (LoginData base, LoginData patch) => LoginData(
        username: (patch.username != null && patch.username!.trim().isNotEmpty)
            ? patch.username
            : base.username,
        password: (patch.password != null && patch.password!.isNotEmpty)
            ? patch.password
            : base.password,
        totp: (patch.totp != null && patch.totp!.trim().isNotEmpty)
            ? patch.totp
            : base.totp,
        uris: [
          ...base.uris,
          for (final u in patch.uris)
            if (!base.uris.any((existingUri) => existingUri.uri == u.uri)) u,
        ],
        fido2Credentials: base.fido2Credentials,
      ),
    (CardData base, CardData patch) => CardData(
        cardholderName:
            _preferNonBlank(patch.cardholderName, base.cardholderName),
        brand: _preferNonBlank(patch.brand, base.brand),
        number: _preferNonBlank(patch.number, base.number),
        expMonth: _preferNonBlank(patch.expMonth, base.expMonth),
        expYear: _preferNonBlank(patch.expYear, base.expYear),
        code: _preferNonEmpty(patch.code, base.code),
      ),
    (IdentityData base, IdentityData patch) => IdentityData(
        title: _preferNonBlank(patch.title, base.title),
        firstName: _preferNonBlank(patch.firstName, base.firstName),
        middleName: _preferNonBlank(patch.middleName, base.middleName),
        lastName: _preferNonBlank(patch.lastName, base.lastName),
        address1: _preferNonBlank(patch.address1, base.address1),
        address2: _preferNonBlank(patch.address2, base.address2),
        address3: _preferNonBlank(patch.address3, base.address3),
        city: _preferNonBlank(patch.city, base.city),
        state: _preferNonBlank(patch.state, base.state),
        postalCode: _preferNonBlank(patch.postalCode, base.postalCode),
        country: _preferNonBlank(patch.country, base.country),
        company: _preferNonBlank(patch.company, base.company),
        email: _preferNonBlank(patch.email, base.email),
        phone: _preferNonBlank(patch.phone, base.phone),
        ssn: _preferNonBlank(patch.ssn, base.ssn),
        username: _preferNonBlank(patch.username, base.username),
        passportNumber:
            _preferNonBlank(patch.passportNumber, base.passportNumber),
        licenseNumber:
            _preferNonBlank(patch.licenseNumber, base.licenseNumber),
      ),
    (SshKeyData base, SshKeyData patch) => SshKeyData(
        publicKey: _preferNonBlank(patch.publicKey, base.publicKey),
        privateKey: _preferNonEmpty(patch.privateKey, base.privateKey),
        keyFingerprint:
            _preferNonBlank(patch.keyFingerprint, base.keyFingerprint),
      ),
    (BankAccountData base, BankAccountData patch) => BankAccountData(
        bankName: _preferNonBlank(patch.bankName, base.bankName),
        nameOnAccount: _preferNonBlank(patch.nameOnAccount, base.nameOnAccount),
        accountType: _preferNonBlank(patch.accountType, base.accountType),
        accountNumber: _preferNonEmpty(patch.accountNumber, base.accountNumber),
        routingNumber: _preferNonEmpty(patch.routingNumber, base.routingNumber),
        branchNumber: _preferNonBlank(patch.branchNumber, base.branchNumber),
        pin: _preferNonEmpty(patch.pin, base.pin),
        swiftCode: _preferNonBlank(patch.swiftCode, base.swiftCode),
        iban: _preferNonEmpty(patch.iban, base.iban),
        bankContactPhone:
            _preferNonBlank(patch.bankContactPhone, base.bankContactPhone),
      ),
    (DriversLicenseData base, DriversLicenseData patch) => DriversLicenseData(
        firstName: _preferNonBlank(patch.firstName, base.firstName),
        middleName: _preferNonBlank(patch.middleName, base.middleName),
        lastName: _preferNonBlank(patch.lastName, base.lastName),
        dateOfBirth: _preferNonBlank(patch.dateOfBirth, base.dateOfBirth),
        licenseNumber: _preferNonEmpty(patch.licenseNumber, base.licenseNumber),
        issuingCountry:
            _preferNonBlank(patch.issuingCountry, base.issuingCountry),
        issuingState: _preferNonBlank(patch.issuingState, base.issuingState),
        issueDate: _preferNonBlank(patch.issueDate, base.issueDate),
        expirationDate:
            _preferNonBlank(patch.expirationDate, base.expirationDate),
        issuingAuthority:
            _preferNonBlank(patch.issuingAuthority, base.issuingAuthority),
        licenseClass: _preferNonBlank(patch.licenseClass, base.licenseClass),
      ),
    (PassportData base, PassportData patch) => PassportData(
        surname: _preferNonBlank(patch.surname, base.surname),
        givenName: _preferNonBlank(patch.givenName, base.givenName),
        dateOfBirth: _preferNonBlank(patch.dateOfBirth, base.dateOfBirth),
        sex: _preferNonBlank(patch.sex, base.sex),
        birthPlace: _preferNonBlank(patch.birthPlace, base.birthPlace),
        nationality: _preferNonBlank(patch.nationality, base.nationality),
        issuingCountry:
            _preferNonBlank(patch.issuingCountry, base.issuingCountry),
        passportNumber:
            _preferNonEmpty(patch.passportNumber, base.passportNumber),
        passportType: _preferNonBlank(patch.passportType, base.passportType),
        nationalIdentificationNumber: _preferNonEmpty(
          patch.nationalIdentificationNumber,
          base.nationalIdentificationNumber,
        ),
        issuingAuthority:
            _preferNonBlank(patch.issuingAuthority, base.issuingAuthority),
        issueDate: _preferNonBlank(patch.issueDate, base.issueDate),
        expirationDate:
            _preferNonBlank(patch.expirationDate, base.expirationDate),
      ),
    _ => existing.data,
  };
}
