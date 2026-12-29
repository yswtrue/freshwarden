import 'package:flutter/foundation.dart';

import '../l10n/app_localizations.dart';

/// Encryption format profile detected for a payload, organization, or account.
enum EncryptionProfile {
  v1,
  v2,
  unknown;

  String get displayLabel => switch (this) {
        EncryptionProfile.v1 => 'v1',
        EncryptionProfile.v2 => 'v2',
        EncryptionProfile.unknown => 'unknown',
      };
}

/// Signature verification status for a decrypted payload.
enum SignatureStatus {
  verified,
  missing,
  invalid,
}

/// Bitwarden cipher type discriminator.
enum CipherType {
  login,
  secureNote,
  card,
  identity,
  sshKey,
  bankAccount,
  driversLicense,
  passport,
}

/// URI matching strategy mirroring Bitwarden's `UriMatchType` values.
enum UriMatchType {
  baseDomain,
  host,
  startsWith,
  exact,
  regex,
  never,
}

/// A single saved URI entry on a login cipher.
@immutable
class LoginUri {
  const LoginUri({
    required this.uri,
    this.matchType,
  });

  final String uri;
  final UriMatchType? matchType;

  LoginUri copyWith({
    String? uri,
    UriMatchType? matchType,
  }) {
    return LoginUri(
      uri: uri ?? this.uri,
      matchType: matchType ?? this.matchType,
    );
  }
}

/// Stored WebAuthn / FIDO2 passkey credential attached to a login cipher.
@immutable
class Fido2Credential {
  const Fido2Credential({
    required this.credentialId,
    required this.keyType,
    required this.keyAlgorithm,
    required this.keyCurve,
    required this.keyValue,
    required this.rpId,
    this.rpName,
    required this.userHandle,
    this.userName,
    this.userDisplayName,
    this.counter = 0,
    this.discoverable = true,
    required this.creationDate,
  });

  final String credentialId;
  final String keyType;
  final String keyAlgorithm;
  final String keyCurve;
  final String keyValue;
  final String rpId;
  final String? rpName;
  final String userHandle;
  final String? userName;
  final String? userDisplayName;
  final int counter;
  final bool discoverable;
  final String creationDate;
}

/// Custom field type constants matching Bitwarden's `field_type`.
abstract final class CustomFieldType {
  static const int text = 0;
  static const int hidden = 1;
  static const int boolean = 2;
  static const int linked = 3;
}

/// Decrypted custom field on a vault item.
@immutable
class CustomField {
  const CustomField({
    required this.fieldType,
    this.name,
    this.value,
    this.linkedId,
  });

  final int fieldType;
  final String? name;
  final String? value;
  final int? linkedId;

  bool get isHidden => fieldType == CustomFieldType.hidden;

  CustomField copyWith({
    int? fieldType,
    String? name,
    String? value,
    int? linkedId,
  }) {
    return CustomField(
      fieldType: fieldType ?? this.fieldType,
      name: name ?? this.name,
      value: value ?? this.value,
      linkedId: linkedId ?? this.linkedId,
    );
  }
}

/// Decrypted metadata for an encrypted attachment stored on a cipher.
@immutable
class AttachmentMeta {
  const AttachmentMeta({
    required this.id,
    required this.fileName,
    this.size,
    this.key,
    this.profile = EncryptionProfile.v1,
  });

  final String id;
  final String fileName;
  final int? size;
  final String? key;
  final EncryptionProfile profile;
}

/// Type-specific decrypted vault item payload.
@immutable
sealed class VaultItemData {
  const VaultItemData();

  CipherType get cipherType;
}

/// Decrypted login payload.
@immutable
final class LoginData extends VaultItemData {
  const LoginData({
    this.username,
    this.password,
    this.totp,
    this.uris = const [],
    this.fido2Credentials = const [],
  });

  final String? username;
  final String? password;
  final String? totp;
  final List<LoginUri> uris;
  final List<Fido2Credential> fido2Credentials;

  @override
  CipherType get cipherType => CipherType.login;

  LoginData copyWith({
    String? username,
    String? password,
    String? totp,
    List<LoginUri>? uris,
    List<Fido2Credential>? fido2Credentials,
  }) {
    return LoginData(
      username: username ?? this.username,
      password: password ?? this.password,
      totp: totp ?? this.totp,
      uris: uris ?? this.uris,
      fido2Credentials: fido2Credentials ?? this.fido2Credentials,
    );
  }
}

/// Decrypted secure note payload.
@immutable
final class SecureNoteData extends VaultItemData {
  const SecureNoteData({this.noteType = 0});

  final int noteType;

  @override
  CipherType get cipherType => CipherType.secureNote;
}

/// Decrypted payment card payload.
@immutable
final class CardData extends VaultItemData {
  const CardData({
    this.cardholderName,
    this.brand,
    this.number,
    this.expMonth,
    this.expYear,
    this.code,
  });

  final String? cardholderName;
  final String? brand;
  final String? number;
  final String? expMonth;
  final String? expYear;
  final String? code;

  @override
  CipherType get cipherType => CipherType.card;

  CardData copyWith({
    String? cardholderName,
    String? brand,
    String? number,
    String? expMonth,
    String? expYear,
    String? code,
  }) {
    return CardData(
      cardholderName: cardholderName ?? this.cardholderName,
      brand: brand ?? this.brand,
      number: number ?? this.number,
      expMonth: expMonth ?? this.expMonth,
      expYear: expYear ?? this.expYear,
      code: code ?? this.code,
    );
  }
}

/// Decrypted identity payload.
@immutable
final class IdentityData extends VaultItemData {
  const IdentityData({
    this.title,
    this.firstName,
    this.middleName,
    this.lastName,
    this.address1,
    this.address2,
    this.address3,
    this.city,
    this.state,
    this.postalCode,
    this.country,
    this.company,
    this.email,
    this.phone,
    this.ssn,
    this.username,
    this.passportNumber,
    this.licenseNumber,
  });

  final String? title;
  final String? firstName;
  final String? middleName;
  final String? lastName;
  final String? address1;
  final String? address2;
  final String? address3;
  final String? city;
  final String? state;
  final String? postalCode;
  final String? country;
  final String? company;
  final String? email;
  final String? phone;
  final String? ssn;
  final String? username;
  final String? passportNumber;
  final String? licenseNumber;

  @override
  CipherType get cipherType => CipherType.identity;

  IdentityData copyWith({
    String? title,
    String? firstName,
    String? middleName,
    String? lastName,
    String? address1,
    String? address2,
    String? address3,
    String? city,
    String? state,
    String? postalCode,
    String? country,
    String? company,
    String? email,
    String? phone,
    String? ssn,
    String? username,
    String? passportNumber,
    String? licenseNumber,
  }) {
    return IdentityData(
      title: title ?? this.title,
      firstName: firstName ?? this.firstName,
      middleName: middleName ?? this.middleName,
      lastName: lastName ?? this.lastName,
      address1: address1 ?? this.address1,
      address2: address2 ?? this.address2,
      address3: address3 ?? this.address3,
      city: city ?? this.city,
      state: state ?? this.state,
      postalCode: postalCode ?? this.postalCode,
      country: country ?? this.country,
      company: company ?? this.company,
      email: email ?? this.email,
      phone: phone ?? this.phone,
      ssn: ssn ?? this.ssn,
      username: username ?? this.username,
      passportNumber: passportNumber ?? this.passportNumber,
      licenseNumber: licenseNumber ?? this.licenseNumber,
    );
  }
}

/// Decrypted SSH key payload.
@immutable
final class SshKeyData extends VaultItemData {
  const SshKeyData({
    this.privateKey,
    this.publicKey,
    this.keyFingerprint,
  });

  final String? privateKey;
  final String? publicKey;
  final String? keyFingerprint;

  @override
  CipherType get cipherType => CipherType.sshKey;

  SshKeyData copyWith({
    String? privateKey,
    String? publicKey,
    String? keyFingerprint,
  }) {
    return SshKeyData(
      privateKey: privateKey ?? this.privateKey,
      publicKey: publicKey ?? this.publicKey,
      keyFingerprint: keyFingerprint ?? this.keyFingerprint,
    );
  }
}

/// Decrypted bank account payload (`CipherType = 6`).
@immutable
final class BankAccountData extends VaultItemData {
  const BankAccountData({
    this.bankName,
    this.nameOnAccount,
    this.accountType,
    this.accountNumber,
    this.routingNumber,
    this.branchNumber,
    this.pin,
    this.swiftCode,
    this.iban,
    this.bankContactPhone,
  });

  final String? bankName;
  final String? nameOnAccount;
  final String? accountType;
  final String? accountNumber;
  final String? routingNumber;
  final String? branchNumber;
  final String? pin;
  final String? swiftCode;
  final String? iban;
  final String? bankContactPhone;

  @override
  CipherType get cipherType => CipherType.bankAccount;
}

/// Decrypted driver's license payload (`CipherType = 7`).
@immutable
final class DriversLicenseData extends VaultItemData {
  const DriversLicenseData({
    this.firstName,
    this.middleName,
    this.lastName,
    this.dateOfBirth,
    this.licenseNumber,
    this.issuingCountry,
    this.issuingState,
    this.issueDate,
    this.expirationDate,
    this.issuingAuthority,
    this.licenseClass,
  });

  final String? firstName;
  final String? middleName;
  final String? lastName;
  final String? dateOfBirth;
  final String? licenseNumber;
  final String? issuingCountry;
  final String? issuingState;
  final String? issueDate;
  final String? expirationDate;
  final String? issuingAuthority;
  final String? licenseClass;

  @override
  CipherType get cipherType => CipherType.driversLicense;
}

/// Decrypted passport payload (`CipherType = 8`).
@immutable
final class PassportData extends VaultItemData {
  const PassportData({
    this.surname,
    this.givenName,
    this.dateOfBirth,
    this.sex,
    this.birthPlace,
    this.nationality,
    this.issuingCountry,
    this.passportNumber,
    this.passportType,
    this.nationalIdentificationNumber,
    this.issuingAuthority,
    this.issueDate,
    this.expirationDate,
  });

  final String? surname;
  final String? givenName;
  final String? dateOfBirth;
  final String? sex;
  final String? birthPlace;
  final String? nationality;
  final String? issuingCountry;
  final String? passportNumber;
  final String? passportType;
  final String? nationalIdentificationNumber;
  final String? issuingAuthority;
  final String? issueDate;
  final String? expirationDate;

  @override
  CipherType get cipherType => CipherType.passport;
}

/// Lightweight vault item projection for listing, search, and URI matching.
@immutable
class VaultItemSummary {
  const VaultItemSummary({
    required this.id,
    required this.cipherType,
    required this.name,
    this.subtitle,
    this.uris = const [],
    this.folderId,
    this.organizationId,
    this.collectionIds = const [],
    this.favorite = false,
    this.revisionDate,
    this.deletedDate,
    this.lastUsedUtc,
    this.hasTotp = false,
    this.hasPasskey = false,
    this.profile = EncryptionProfile.v1,
    this.signature = SignatureStatus.missing,
    this.readOnly = false,
  });

  final String id;
  final CipherType cipherType;
  final String name;
  final String? subtitle;
  final List<String> uris;
  final String? folderId;
  final String? organizationId;
  final List<String> collectionIds;
  final bool favorite;
  final String? revisionDate;
  final String? deletedDate;
  final int? lastUsedUtc;
  final bool hasTotp;
  final bool hasPasskey;
  final EncryptionProfile profile;
  final SignatureStatus signature;
  final bool readOnly;

  bool get isTrashed => deletedDate != null;

  VaultItemSummary copyWith({
    String? id,
    CipherType? cipherType,
    String? name,
    String? subtitle,
    List<String>? uris,
    String? folderId,
    String? organizationId,
    List<String>? collectionIds,
    bool? favorite,
    String? revisionDate,
    String? deletedDate,
    int? lastUsedUtc,
    bool? hasTotp,
    bool? hasPasskey,
    EncryptionProfile? profile,
    SignatureStatus? signature,
    bool? readOnly,
  }) {
    return VaultItemSummary(
      id: id ?? this.id,
      cipherType: cipherType ?? this.cipherType,
      name: name ?? this.name,
      subtitle: subtitle ?? this.subtitle,
      uris: uris ?? this.uris,
      folderId: folderId ?? this.folderId,
      organizationId: organizationId ?? this.organizationId,
      collectionIds: collectionIds ?? this.collectionIds,
      favorite: favorite ?? this.favorite,
      revisionDate: revisionDate ?? this.revisionDate,
      deletedDate: deletedDate ?? this.deletedDate,
      lastUsedUtc: lastUsedUtc ?? this.lastUsedUtc,
      hasTotp: hasTotp ?? this.hasTotp,
      hasPasskey: hasPasskey ?? this.hasPasskey,
      profile: profile ?? this.profile,
      signature: signature ?? this.signature,
      readOnly: readOnly ?? this.readOnly,
    );
  }
}

/// Full decrypted vault item representation returned by `FreshWardenBridge`.
@immutable
class VaultItem {
  const VaultItem({
    required this.id,
    required this.name,
    this.notes,
    this.folderId,
    this.organizationId,
    this.collectionIds = const [],
    this.favorite = false,
    this.reprompt = 0,
    this.revisionDate,
    this.deletedDate,
    this.fields = const [],
    this.attachments = const [],
    required this.data,
    this.profile = EncryptionProfile.v1,
    this.signature = SignatureStatus.missing,
    this.readOnly = false,
  });

  final String id;
  final String name;
  final String? notes;
  final String? folderId;
  final String? organizationId;
  final List<String> collectionIds;
  final bool favorite;
  final int reprompt;
  final String? revisionDate;
  final String? deletedDate;
  final List<CustomField> fields;
  final List<AttachmentMeta> attachments;
  final VaultItemData data;
  final EncryptionProfile profile;
  final SignatureStatus signature;
  final bool readOnly;

  CipherType get cipherType => data.cipherType;

  List<CustomField> get customFields => fields;

  List<Fido2Credential> get passkeys => switch (data) {
        LoginData(:final fido2Credentials) => fido2Credentials,
        _ => const [],
      };

  bool get isTrashed => deletedDate != null;

  bool get canEdit => !readOnly && signature != SignatureStatus.invalid;

  VaultItemSummary toSummary() {
    final (subtitle, uris, hasTotp, hasPasskey) = switch (data) {
      LoginData(:final username, :final uris, :final totp, :final fido2Credentials) => (
          username,
          uris.map((u) => u.uri).toList(growable: false),
          totp != null && totp.isNotEmpty,
          fido2Credentials.isNotEmpty,
        ),
      CardData(:final brand) => (brand, const <String>[], false, false),
      IdentityData(:final email, :final firstName, :final lastName) => (
          email ?? firstName ?? lastName,
          const <String>[],
          false,
          false,
        ),
      SecureNoteData() => (null, const <String>[], false, false),
      SshKeyData(:final keyFingerprint) => (
          keyFingerprint,
          const <String>[],
          false,
          false,
        ),
      BankAccountData(:final bankName, :final nameOnAccount) => (
          bankName ?? nameOnAccount,
          const <String>[],
          false,
          false,
        ),
      DriversLicenseData(
        :final firstName,
        :final lastName,
        :final issuingState,
        :final issuingCountry,
      ) => (
          [firstName, lastName]
                  .where((v) => v != null && v.isNotEmpty)
                  .join(' ')
                  .isNotEmpty
              ? [firstName, lastName]
                  .where((v) => v != null && v.isNotEmpty)
                  .join(' ')
              : (issuingState ?? issuingCountry),
          const <String>[],
          false,
          false,
        ),
      PassportData(
        :final givenName,
        :final surname,
        :final nationality,
        :final issuingCountry,
      ) => (
          [givenName, surname]
                  .where((v) => v != null && v.isNotEmpty)
                  .join(' ')
                  .isNotEmpty
              ? [givenName, surname]
                  .where((v) => v != null && v.isNotEmpty)
                  .join(' ')
              : (nationality ?? issuingCountry),
          const <String>[],
          false,
          false,
        ),
    };

    return VaultItemSummary(
      id: id,
      cipherType: cipherType,
      name: name,
      subtitle: subtitle,
      uris: uris,
      folderId: folderId,
      organizationId: organizationId,
      collectionIds: collectionIds,
      favorite: favorite,
      revisionDate: revisionDate,
      deletedDate: deletedDate,
      hasTotp: hasTotp,
      hasPasskey: hasPasskey,
      profile: profile,
      signature: signature,
      readOnly: readOnly,
    );
  }

  VaultItem copyWith({
    String? id,
    String? name,
    String? notes,
    String? folderId,
    String? organizationId,
    List<String>? collectionIds,
    bool? favorite,
    int? reprompt,
    String? revisionDate,
    String? deletedDate,
    List<CustomField>? fields,
    List<AttachmentMeta>? attachments,
    VaultItemData? data,
    EncryptionProfile? profile,
    SignatureStatus? signature,
    bool? readOnly,
  }) {
    return VaultItem(
      id: id ?? this.id,
      name: name ?? this.name,
      notes: notes ?? this.notes,
      folderId: folderId ?? this.folderId,
      organizationId: organizationId ?? this.organizationId,
      collectionIds: collectionIds ?? this.collectionIds,
      favorite: favorite ?? this.favorite,
      reprompt: reprompt ?? this.reprompt,
      revisionDate: revisionDate ?? this.revisionDate,
      deletedDate: deletedDate ?? this.deletedDate,
      fields: fields ?? this.fields,
      attachments: attachments ?? this.attachments,
      data: data ?? this.data,
      profile: profile ?? this.profile,
      signature: signature ?? this.signature,
      readOnly: readOnly ?? this.readOnly,
    );
  }
}

/// Payload used when creating or updating a vault item.
@immutable
class NewVaultItem {
  const NewVaultItem({
    required this.name,
    this.notes,
    this.folderId,
    this.organizationId,
    this.collectionIds = const [],
    this.favorite = false,
    this.reprompt = 0,
    this.revisionDate,
    this.fields = const [],
    required this.data,
  });

  final String name;
  final String? notes;
  final String? folderId;
  final String? organizationId;
  final List<String> collectionIds;
  final bool favorite;
  final int reprompt;
  final String? revisionDate;
  final List<CustomField> fields;
  final VaultItemData data;

  List<CustomField> get customFields => fields;
}

/// Vault folder metadata.
@immutable
class FolderDto {
  const FolderDto({
    required this.id,
    required this.name,
    this.revisionDate,
  });

  final String id;
  final String name;
  final String? revisionDate;

  FolderDto copyWith({
    String? id,
    String? name,
    String? revisionDate,
  }) {
    return FolderDto(
      id: id ?? this.id,
      name: name ?? this.name,
      revisionDate: revisionDate ?? this.revisionDate,
    );
  }
}

/// Organization collection metadata.
@immutable
class CollectionDto {
  const CollectionDto({
    required this.id,
    required this.organizationId,
    required this.name,
    this.readOnly = false,
    this.hidePasswords = false,
    this.manage = false,
    this.externalId,
  });

  final String id;
  final String organizationId;
  final String name;
  final bool readOnly;
  final bool hidePasswords;
  final bool manage;
  final String? externalId;
}

/// Fail-closed check whether an item's collections prevent editing.
///
/// Mirrors `fw-core::crud::check_collections_writable`: personal items are
/// writable; organization items require at least one assigned collection and
/// every assigned collection to exist in [collections], belong to
/// [organizationId], and not be `readOnly`.
bool isOrgItemReadOnly({
  required String? organizationId,
  required List<String> collectionIds,
  required List<CollectionDto> collections,
}) {
  if (organizationId == null || organizationId.isEmpty) {
    return false;
  }
  if (collectionIds.isEmpty) {
    return true;
  }
  for (final cid in collectionIds) {
    final col = collections
        .where((c) => c.id == cid && c.organizationId == organizationId)
        .firstOrNull;
    if (col == null || col.readOnly) {
      return true;
    }
  }
  return false;
}

/// Returns `true` when any assigned collection enforces `hidePasswords`
/// (unless the user has `manage` permission on that collection).
bool isItemPasswordsHidden({
  required String? organizationId,
  required List<String> collectionIds,
  required List<CollectionDto> collections,
}) {
  if (organizationId == null || organizationId.isEmpty) {
    return false;
  }
  if (collectionIds.isEmpty) {
    return false;
  }
  for (final cid in collectionIds) {
    final col = collections
        .where((c) => c.id == cid && c.organizationId == organizationId)
        .firstOrNull;
    if (col != null && col.hidePasswords && !col.manage) {
      return true;
    }
  }
  return false;
}

/// Evaluated editability and secret-visibility guards for a vault item.
@immutable
class VaultItemSafety {
  const VaultItemSafety({
    this.isInvalidSig = false,
    this.isReadOnly = false,
    this.isTrashed = false,
    this.isPasswordsHidden = false,
  });

  final bool isInvalidSig;
  final bool isReadOnly;
  final bool isTrashed;
  final bool isPasswordsHidden;

  /// Whether any guard blocks editing this item.
  bool get isBlocked =>
      isInvalidSig || isReadOnly || isTrashed || isPasswordsHidden;

  /// Whether non-trash mutations (restore/delete/edit when active) are permitted.
  bool get canMutate => !isInvalidSig && !isReadOnly && !isPasswordsHidden;

  /// Evaluates live safety guards for [item] against [collections], optionally
  /// combining with a live [summary] and/or [fallbackItem] snapshot.
  static VaultItemSafety evaluate(
    VaultItem item,
    List<CollectionDto> collections, {
    VaultItemSummary? summary,
    VaultItem? fallbackItem,
  }) {
    final isInvalidSig = item.signature == SignatureStatus.invalid ||
        summary?.signature == SignatureStatus.invalid ||
        fallbackItem?.signature == SignatureStatus.invalid;
    final isReadOnly = item.readOnly ||
        (summary?.readOnly ?? false) ||
        (fallbackItem?.readOnly ?? false) ||
        isOrgItemReadOnly(
          organizationId: item.organizationId,
          collectionIds: item.collectionIds,
          collections: collections,
        ) ||
        (summary != null &&
            isOrgItemReadOnly(
              organizationId: summary.organizationId,
              collectionIds: summary.collectionIds,
              collections: collections,
            )) ||
        (fallbackItem != null &&
            isOrgItemReadOnly(
              organizationId: fallbackItem.organizationId,
              collectionIds: fallbackItem.collectionIds,
              collections: collections,
            ));
    final isTrashed = item.isTrashed ||
        (summary?.isTrashed ?? false) ||
        (fallbackItem?.isTrashed ?? false);
    final isPasswordsHidden = isItemPasswordsHidden(
          organizationId: item.organizationId,
          collectionIds: item.collectionIds,
          collections: collections,
        ) ||
        (summary != null &&
            isItemPasswordsHidden(
              organizationId: summary.organizationId,
              collectionIds: summary.collectionIds,
              collections: collections,
            )) ||
        (fallbackItem != null &&
            isItemPasswordsHidden(
              organizationId: fallbackItem.organizationId,
              collectionIds: fallbackItem.collectionIds,
              collections: collections,
            ));
    return VaultItemSafety(
      isInvalidSig: isInvalidSig,
      isReadOnly: isReadOnly,
      isTrashed: isTrashed,
      isPasswordsHidden: isPasswordsHidden,
    );
  }

  /// Evaluates safety guards for a lightweight [VaultItemSummary].
  static VaultItemSafety evaluateSummary(
    VaultItemSummary summary,
    List<CollectionDto> collections,
  ) {
    final isInvalidSig = summary.signature == SignatureStatus.invalid;
    final isReadOnly = summary.readOnly ||
        isOrgItemReadOnly(
          organizationId: summary.organizationId,
          collectionIds: summary.collectionIds,
          collections: collections,
        );
    final isPasswordsHidden = isItemPasswordsHidden(
      organizationId: summary.organizationId,
      collectionIds: summary.collectionIds,
      collections: collections,
    );
    return VaultItemSafety(
      isInvalidSig: isInvalidSig,
      isReadOnly: isReadOnly,
      isTrashed: summary.isTrashed,
      isPasswordsHidden: isPasswordsHidden,
    );
  }

  /// Localized reason explaining why editing this item is blocked, or `null`
  /// when no guard blocks editing.
  String? blockReason(AppLocalizations l10n) {
    if (isTrashed) return l10n.cannotEditTrashedItem;
    if (isInvalidSig) return l10n.cannotEditSignatureInvalid;
    if (isPasswordsHidden) return l10n.editorHidePasswordsMsg;
    if (isReadOnly) return l10n.cannotEditReadOnlyCollection;
    return null;
  }
}

/// Organization metadata.
@immutable
class OrganizationDto {
  const OrganizationDto({
    required this.id,
    required this.name,
    this.profile = EncryptionProfile.v1,
    this.enabled = true,
  });

  final String id;
  final String name;
  final EncryptionProfile profile;
  final bool enabled;
}

/// Hash algorithm used for HOTP / TOTP generation.
enum OtpAlgorithm {
  sha1,
  sha256,
  sha512,
}

/// Parsed OTP provisioning specification from an `otpauth://` URI.
@immutable
class OtpAuthSpecDto {
  const OtpAuthSpecDto({
    required this.rawUri,
    this.issuer,
    this.accountName,
    this.algorithm = OtpAlgorithm.sha1,
    this.digits = 6,
    this.period = 30,
    this.isHotp = false,
    this.counter,
  });

  final String rawUri;
  final String? issuer;
  final String? accountName;
  final OtpAlgorithm algorithm;
  final int digits;
  final int period;
  final bool isHotp;
  final int? counter;
}

/// Computed TOTP code paired with its interval metadata.
@immutable
class TotpCodeDto {
  const TotpCodeDto({
    required this.code,
    required this.period,
    required this.remainingSecs,
  });

  final String code;
  final int period;
  final int remainingSecs;
}

/// Platform biometric assurance classification.
enum BiometricAssurance {
  hardwareBound,
  softwareGated,
  unavailable,
}

/// Desktop biometric unlock capability and user opt-in status.
@immutable
class BiometricCapabilityDto {
  const BiometricCapabilityDto({
    required this.available,
    required this.enabledByUser,
    required this.assurance,
    this.notice,
  });

  final bool available;
  final bool enabledByUser;
  final BiometricAssurance assurance;
  final String? notice;

  BiometricCapabilityDto copyWith({
    bool? available,
    bool? enabledByUser,
    BiometricAssurance? assurance,
    String? notice,
  }) {
    return BiometricCapabilityDto(
      available: available ?? this.available,
      enabledByUser: enabledByUser ?? this.enabledByUser,
      assurance: assurance ?? this.assurance,
      notice: notice ?? this.notice,
    );
  }
}

/// Structured Auto-Type error codes matching Rust `AutoTypeError`.
enum AutoTypeErrorCode {
  waylandRestricted,
  permissionDenied,
  unavailable,
}

/// Error returned when OS-level Auto-Type cannot execute.
@immutable
class AutoTypeError implements Exception {
  const AutoTypeError({
    required this.code,
    required this.message,
  });

  final AutoTypeErrorCode code;
  final String message;

  @override
  String toString() => 'AutoTypeError(${code.name}): $message';
}

/// Bitwarden / Vaultwarden two-factor authentication provider codes.
enum TwoFactorProvider {
  authenticator,
  email,
  duo,
  yubiKey,
  u2f,
  remember,
  organizationDuo,
  webAuthn,
}

/// Two-factor verification payload submitted on login retry.
@immutable
class TwoFactorSubmission {
  const TwoFactorSubmission({
    required this.provider,
    required this.token,
    this.remember = false,
  });

  final TwoFactorProvider provider;
  final String token;
  final bool remember;
}

/// Typed bridge error codes matching `fw-frb`'s `FrbError`.
abstract final class FreshWardenErrorCode {
  static const String locked = 'Locked';
  static const String networkRequired = 'NetworkRequired';
  static const String downgradeConfirmationRequired = 'DowngradeConfirmationRequired';
  static const String readOnlyCollection = 'ReadOnlyCollection';
  static const String signatureInvalid = 'SignatureInvalid';
  static const String twoFactorRequired = 'TwoFactorRequired';
  static const String newDeviceVerificationRequired = 'NewDeviceVerificationRequired';
  static const String versionMismatch = 'VersionMismatch';
  static const String platformUnavailable = 'PlatformUnavailable';
  static const String invalidInput = 'InvalidInput';
  static const String notFound = 'NotFound';
  static const String conflict = 'Conflict';
  static const String unauthorized = 'Unauthorized';
  static const String internal = 'Internal';
  static const String notWired = 'NOT_WIRED';
}

/// Typed exception surfaced across `FreshWardenBridge`.
@immutable
class FreshWardenException implements Exception {
  const FreshWardenException({
    required this.code,
    required this.message,
    this.twoFactorProviders = const [],
    this.downgradeFrom,
    this.downgradeTo,
  });

  final String code;
  final String message;
  final List<TwoFactorProvider> twoFactorProviders;
  final EncryptionProfile? downgradeFrom;
  final EncryptionProfile? downgradeTo;

  @override
  String toString() => 'FreshWardenException($code): $message';
}

/// Asynchronous events broadcast from `fw-agent` / `FreshWardenBridge` to the UI.
@immutable
sealed class VaultUiEvent {
  const VaultUiEvent();

  const factory VaultUiEvent.locked() = VaultLockedEvent;
  const factory VaultUiEvent.unlocked() = VaultUnlockedEvent;
  const factory VaultUiEvent.syncCompleted() = VaultSyncCompletedEvent;
  const factory VaultUiEvent.itemUsed({
    required String id,
    required int lastUsedUtc,
  }) = VaultItemUsedEvent;
  const factory VaultUiEvent.desktopEditRequested(String draftJson) =
      DesktopEditRequestedEvent;
  const factory VaultUiEvent.sshApprovalRequested({
    required String requestId,
    required String keyName,
    required String host,
  }) = SshApprovalRequestedEvent;
  const factory VaultUiEvent.passkeyUvRequested({
    required String requestId,
    required String rpId,
    required String origin,
    required String action,
    String? userName,
    String? persistMode,
    String? targetItemName,
    bool uvRequired,
  }) = PasskeyUvRequestedEvent;
  const factory VaultUiEvent.passkeyUvCancelled({
    required String requestId,
  }) = PasskeyUvCancelledEvent;
  const factory VaultUiEvent.desktopUnlockRequested({
    required String reason,
  }) = DesktopUnlockRequestedEvent;
  const factory VaultUiEvent.disconnected({String? reason}) = VaultDisconnectedEvent;
}

final class VaultLockedEvent extends VaultUiEvent {
  const VaultLockedEvent();
}

final class VaultUnlockedEvent extends VaultUiEvent {
  const VaultUnlockedEvent();
}

final class VaultSyncCompletedEvent extends VaultUiEvent {
  const VaultSyncCompletedEvent();
}

final class VaultItemUsedEvent extends VaultUiEvent {
  const VaultItemUsedEvent({
    required this.id,
    required this.lastUsedUtc,
  });

  final String id;
  final int lastUsedUtc;
}

final class DesktopEditRequestedEvent extends VaultUiEvent {
  const DesktopEditRequestedEvent(this.draftJson);

  final String draftJson;
}

final class SshApprovalRequestedEvent extends VaultUiEvent {
  const SshApprovalRequestedEvent({
    required this.requestId,
    required this.keyName,
    required this.host,
  });

  final String requestId;
  final String keyName;
  final String host;
}

final class PasskeyUvRequestedEvent extends VaultUiEvent {
  const PasskeyUvRequestedEvent({
    required this.requestId,
    required this.rpId,
    required this.origin,
    required this.action,
    this.userName,
    this.persistMode,
    this.targetItemName,
    this.uvRequired = true,
  });

  final String requestId;
  final String rpId;
  final String origin;
  final String action;
  final String? userName;
  final String? persistMode;
  final String? targetItemName;
  final bool uvRequired;
}

final class PasskeyUvCancelledEvent extends VaultUiEvent {
  const PasskeyUvCancelledEvent({
    required this.requestId,
  });

  final String requestId;
}

final class DesktopUnlockRequestedEvent extends VaultUiEvent {
  const DesktopUnlockRequestedEvent({
    required this.reason,
  });

  final String reason;
}

/// Runtime status of the built-in SSH Agent reported by `fw-agent`.
@immutable
class SshAgentStatusDto {
  const SshAgentStatusDto({
    required this.running,
    this.socketPath,
    this.usingFallback = false,
    this.keyCount = 0,
    this.notice,
  });

  final bool running;
  final String? socketPath;
  final bool usingFallback;
  final int keyCount;
  final String? notice;
}

final class VaultDisconnectedEvent extends VaultUiEvent {
  const VaultDisconnectedEvent({this.reason});

  final String? reason;
}

/// Options controlling random password generation.
@immutable
class PasswordGenOptions {
  const PasswordGenOptions({
    this.length = 20,
    this.uppercase = true,
    this.lowercase = true,
    this.numbers = true,
    this.special = true,
    this.minNumbers = 1,
    this.minSpecial = 1,
    this.avoidAmbiguous = false,
  });

  final int length;
  final bool uppercase;
  final bool lowercase;
  final bool numbers;
  final bool special;
  final int minNumbers;
  final int minSpecial;
  final bool avoidAmbiguous;
}

/// Options controlling Diceware-style passphrase generation.
@immutable
class PassphraseGenOptions {
  const PassphraseGenOptions({
    this.numWords = 4,
    this.separator = '-',
    this.capitalize = false,
    this.includeNumber = false,
  });

  final int numWords;
  final String separator;
  final bool capitalize;
  final bool includeNumber;
}

/// Strategy for offline username generation.
@immutable
sealed class UsernameGenOptions {
  const UsernameGenOptions();

  const factory UsernameGenOptions.plusAddressedEmail({
    required String baseEmail,
  }) = PlusAddressedEmailOptions;

  const factory UsernameGenOptions.catchAllEmail({
    required String domain,
  }) = CatchAllEmailOptions;

  const factory UsernameGenOptions.randomWord({
    bool includeNumber,
  }) = RandomWordOptions;
}

final class PlusAddressedEmailOptions extends UsernameGenOptions {
  const PlusAddressedEmailOptions({required this.baseEmail});

  final String baseEmail;
}

final class CatchAllEmailOptions extends UsernameGenOptions {
  const CatchAllEmailOptions({required this.domain});

  final String domain;
}

final class RandomWordOptions extends UsernameGenOptions {
  const RandomWordOptions({this.includeNumber = true});

  final bool includeNumber;
}

/// High-level session authentication lifecycle state.
enum SessionAuthState {
  loggedOut,
  locked,
  unlocked,
}

/// Snapshot of the current agent session status.
@immutable
class SessionStatus {
  const SessionStatus({
    required this.authState,
    this.accountId,
    this.email,
    this.serverUrl,
    this.online = true,
    this.biometricEnabled = false,
    this.lastSyncUtc,
    this.encryptionProfile = EncryptionProfile.v1,
  });

  final SessionAuthState authState;
  final String? accountId;
  final String? email;
  final String? serverUrl;
  final bool online;
  final bool biometricEnabled;
  final DateTime? lastSyncUtc;
  final EncryptionProfile encryptionProfile;

  bool get isUnlocked => authState == SessionAuthState.unlocked;
}

/// Supported vault export serialization formats.
enum ExportFormat {
  json,
  csv,
  encryptedJson;

  String get wireValue => switch (this) {
        ExportFormat.json => 'json',
        ExportFormat.csv => 'csv',
        ExportFormat.encryptedJson => 'encrypted_json',
      };
}

/// Exported vault payload returned by [FreshWardenBridge.exportVault].
@immutable
class ExportVaultResult {
  const ExportVaultResult({
    required this.format,
    required this.data,
  });

  final String format;
  final String data;

  @override
  String toString() => 'ExportVaultResult(format: $format, data: [REDACTED])';
}

/// Runtime diagnostic log snapshot from the backing agent/core.
@immutable
class DebugLogsInfo {
  const DebugLogsInfo({
    required this.debugMode,
    this.logFilePath,
    this.entries = const [],
  });

  final bool debugMode;
  final String? logFilePath;
  final List<String> entries;
}

/// Installation status for a single browser's Native Messaging host manifest.
@immutable
class NativeMessagingBrowserStatus {
  const NativeMessagingBrowserStatus({
    required this.browser,
    required this.installed,
    required this.manifestPath,
    this.hostPath,
    this.hostExecutableExists = false,
    this.allowedIds = const [],
  });

  final String browser;
  final bool installed;
  final String manifestPath;
  final String? hostPath;
  final bool hostExecutableExists;
  final List<String> allowedIds;
}

/// Overall desktop Native Messaging host status.
@immutable
class NativeMessagingStatus {
  const NativeMessagingStatus({
    this.fwBinaryPath,
    this.browsers = const [],
  });

  final String? fwBinaryPath;
  final List<NativeMessagingBrowserStatus> browsers;
}
