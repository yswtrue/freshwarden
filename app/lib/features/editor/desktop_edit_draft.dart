import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';

/// Parsed pre-fill payload produced by a browser `DesktopEditRequested` event.
@immutable
class DesktopEditDraft {
  const DesktopEditDraft({
    this.id,
    this.cipherType = CipherType.login,
    this.name = '',
    this.notes,
    this.folderId,
    this.favorite = false,
    this.reprompt = 0,
    this.fields = const [],
    this.data = const LoginData(),
  });

  final String? id;
  final CipherType cipherType;
  final String name;
  final String? notes;
  final String? folderId;
  final bool favorite;
  final int reprompt;
  final List<CustomField> fields;
  final VaultItemData data;
}

/// Outcome of resolving a browser `DesktopEditRequested` draft against live
/// vault state and safety guards.
@immutable
sealed class DesktopEditDraftResolution {
  const DesktopEditDraftResolution();
}

final class DesktopEditDraftReady extends DesktopEditDraftResolution {
  const DesktopEditDraftReady({
    required this.draft,
    this.editingItem,
  });

  final DesktopEditDraft draft;
  final VaultItem? editingItem;
}

final class DesktopEditDraftError extends DesktopEditDraftResolution {
  const DesktopEditDraftError(this.message);

  final String message;
}

final class DesktopEditDraftAborted extends DesktopEditDraftResolution {
  const DesktopEditDraftAborted();
}

/// Consumes and resolves a pending `DesktopEditRequested` JSON payload against
/// live vault safety guards (`isTrashed`, `isInvalidSig`, `isPasswordsHidden`,
/// `isReadOnly`) before opening the editor in either `DesktopShell` or `MobileShell`.
Future<DesktopEditDraftResolution> resolveDesktopEditDraft(
  WidgetRef ref,
  String draftJson,
  AppLocalizations l10n,
) async {
  ref.read(sessionProvider.notifier).consumePendingDesktopEdit();
  final draft = parseDesktopEditDraft(draftJson);
  if (draft == null) {
    return DesktopEditDraftError(l10n.invalidDesktopEditDraft);
  }

  VaultItem? targetItem;
  final draftId = draft.id;
  if (draftId != null && draftId.isNotEmpty) {
    final vault = ref.read(vaultProvider);
    final summary = vault.items.where((i) => i.id == draftId).firstOrNull;
    if (summary != null) {
      final summaryReason =
          VaultItemSafety.evaluateSummary(summary, vault.collections)
              .blockReason(l10n);
      if (summaryReason != null) {
        return DesktopEditDraftError(summaryReason);
      }
    }
    try {
      final fetched = await ref.read(bridgeProvider).getItem(draftId);
      if (!ref.context.mounted || !ref.read(sessionProvider).isUnlocked) {
        return const DesktopEditDraftAborted();
      }
      final liveCollections = ref.read(vaultProvider).collections;
      final fetchedReason =
          VaultItemSafety.evaluate(fetched, liveCollections).blockReason(l10n);
      if (fetchedReason != null) {
        return DesktopEditDraftError(fetchedReason);
      }
      targetItem = fetched;
    } on FreshWardenException catch (e) {
      if (!ref.context.mounted || !ref.read(sessionProvider).isUnlocked) {
        return const DesktopEditDraftAborted();
      }
      if (e.code != FreshWardenErrorCode.notFound) {
        return DesktopEditDraftError(e.message);
      }
      // Only treat missing/deleted draft ID as a new item pre-fill.
      targetItem = null;
    }
  }

  if (!ref.context.mounted || !ref.read(sessionProvider).isUnlocked) {
    return const DesktopEditDraftAborted();
  }
  return DesktopEditDraftReady(draft: draft, editingItem: targetItem);
}

/// Safely decodes a `DesktopEditRequested` JSON payload without logging secrets.
/// Returns `null` when the payload is malformed or not a JSON object.
DesktopEditDraft? parseDesktopEditDraft(String draftJson) {
  final Object? decoded;
  try {
    decoded = jsonDecode(draftJson);
  } on FormatException {
    return null;
  }
  if (decoded is! Map<String, dynamic>) {
    return null;
  }

  final cipherType = _parseCipherType(decoded['type'] ?? decoded['cipherType']);
  final fields = _parseCustomFields(
    decoded['fields'] ?? decoded['customFields'] ?? decoded['custom_fields'],
  );

  final data = switch (cipherType) {
    CipherType.login => _parseLoginData(decoded),
    CipherType.card => _parseCardData(decoded),
    CipherType.identity => _parseIdentityData(decoded),
    CipherType.secureNote => const SecureNoteData(),
    CipherType.sshKey => _parseSshKeyData(decoded),
    CipherType.bankAccount => _parseBankAccountData(decoded),
    CipherType.driversLicense => _parseDriversLicenseData(decoded),
    CipherType.passport => _parsePassportData(decoded),
  };

  return DesktopEditDraft(
    id: _asString(decoded['id']),
    cipherType: cipherType,
    name: _asString(decoded['name'] ?? decoded['title']) ?? '',
    notes: _asString(decoded['notes']),
    folderId: _asString(decoded['folderId'] ?? decoded['folder_id']),
    favorite: decoded['favorite'] == true,
    reprompt: (_asInt(decoded['reprompt']) ?? 0).clamp(0, 1),
    fields: fields,
    data: data,
  );
}

String? _asString(Object? value) {
  if (value is String) return value;
  return null;
}

int? _asInt(Object? value) {
  if (value is int) return value;
  if (value is String) return int.tryParse(value);
  return null;
}

Map<String, dynamic> _sectionOrRoot(
  Map<String, dynamic> root,
  List<String> keys,
) {
  for (final key in keys) {
    final nested = root[key];
    if (nested is Map<String, dynamic>) {
      return nested;
    }
  }
  return root;
}

CipherType _parseCipherType(Object? raw) {
  if (raw is int) {
    return switch (raw) {
      2 => CipherType.secureNote,
      3 => CipherType.card,
      4 => CipherType.identity,
      5 => CipherType.sshKey,
      6 => CipherType.bankAccount,
      7 => CipherType.driversLicense,
      8 => CipherType.passport,
      _ => CipherType.login,
    };
  }
  if (raw is String) {
    return switch (raw.toLowerCase().replaceAll('_', '')) {
      'securenote' || 'note' => CipherType.secureNote,
      'card' => CipherType.card,
      'identity' => CipherType.identity,
      'sshkey' || 'ssh' => CipherType.sshKey,
      'bankaccount' => CipherType.bankAccount,
      'driverslicense' => CipherType.driversLicense,
      'passport' => CipherType.passport,
      _ => CipherType.login,
    };
  }
  return CipherType.login;
}

UriMatchType? _parseUriMatchType(Object? raw) {
  if (raw is int) {
    return switch (raw) {
      0 => UriMatchType.baseDomain,
      1 => UriMatchType.host,
      2 => UriMatchType.startsWith,
      3 => UriMatchType.exact,
      4 => UriMatchType.regex,
      5 => UriMatchType.never,
      _ => null,
    };
  }
  if (raw is String) {
    return switch (raw.toLowerCase().replaceAll('_', '')) {
      'basedomain' || 'domain' => UriMatchType.baseDomain,
      'host' => UriMatchType.host,
      'startswith' => UriMatchType.startsWith,
      'exact' => UriMatchType.exact,
      'regex' => UriMatchType.regex,
      'never' => UriMatchType.never,
      _ => null,
    };
  }
  return null;
}

LoginData _parseLoginData(Map<String, dynamic> root) {
  final section = _sectionOrRoot(root, const ['login']);
  final uris = <LoginUri>[];
  final rawUris = section['uris'] ?? root['uris'];
  if (rawUris is List) {
    for (final entry in rawUris) {
      if (entry is String && entry.isNotEmpty) {
        uris.add(LoginUri(uri: entry));
      } else if (entry is Map<String, dynamic>) {
        final uri = _asString(entry['uri']);
        if (uri != null && uri.isNotEmpty) {
          uris.add(
            LoginUri(
              uri: uri,
              matchType:
                  _parseUriMatchType(entry['match'] ?? entry['matchType']),
            ),
          );
        }
      }
    }
  } else {
    final singleUri = _asString(
      section['uri'] ?? root['uri'] ?? section['url'] ?? root['url'],
    );
    if (singleUri != null && singleUri.isNotEmpty) {
      uris.add(LoginUri(uri: singleUri));
    }
  }

  return LoginData(
    username: _asString(section['username']),
    password: _asString(section['password']),
    totp: _asString(section['totp']),
    uris: uris,
  );
}

CardData _parseCardData(Map<String, dynamic> root) {
  final s = _sectionOrRoot(root, const ['card']);
  return CardData(
    cardholderName: _asString(s['cardholderName'] ?? s['cardholder_name']),
    brand: _asString(s['brand']),
    number: _asString(s['number']),
    expMonth: _asString(s['expMonth'] ?? s['exp_month']),
    expYear: _asString(s['expYear'] ?? s['exp_year']),
    code: _asString(s['code']),
  );
}

IdentityData _parseIdentityData(Map<String, dynamic> root) {
  final s = _sectionOrRoot(root, const ['identity']);
  return IdentityData(
    title: _asString(s['title']),
    firstName: _asString(s['firstName'] ?? s['first_name']),
    middleName: _asString(s['middleName'] ?? s['middle_name']),
    lastName: _asString(s['lastName'] ?? s['last_name']),
    address1: _asString(s['address1']),
    address2: _asString(s['address2']),
    address3: _asString(s['address3']),
    city: _asString(s['city']),
    state: _asString(s['state']),
    postalCode: _asString(s['postalCode'] ?? s['postal_code']),
    country: _asString(s['country']),
    company: _asString(s['company']),
    email: _asString(s['email']),
    phone: _asString(s['phone']),
    ssn: _asString(s['ssn']),
    username: _asString(s['username']),
    passportNumber: _asString(s['passportNumber'] ?? s['passport_number']),
    licenseNumber: _asString(s['licenseNumber'] ?? s['license_number']),
  );
}

SshKeyData _parseSshKeyData(Map<String, dynamic> root) {
  final s = _sectionOrRoot(root, const ['sshKey', 'ssh_key']);
  return SshKeyData(
    publicKey: _asString(s['publicKey'] ?? s['public_key']),
    privateKey: _asString(s['privateKey'] ?? s['private_key']),
    keyFingerprint: _asString(
      s['keyFingerprint'] ?? s['key_fingerprint'] ?? s['fingerprint'],
    ),
  );
}

BankAccountData _parseBankAccountData(Map<String, dynamic> root) {
  final s = _sectionOrRoot(root, const ['bankAccount', 'bank_account']);
  return BankAccountData(
    bankName: _asString(s['bankName'] ?? s['bank_name']),
    nameOnAccount: _asString(s['nameOnAccount'] ?? s['name_on_account']),
    accountType: _asString(s['accountType'] ?? s['account_type']),
    accountNumber: _asString(s['accountNumber'] ?? s['account_number']),
    routingNumber: _asString(s['routingNumber'] ?? s['routing_number']),
    branchNumber: _asString(s['branchNumber'] ?? s['branch_number']),
    pin: _asString(s['pin']),
    swiftCode: _asString(s['swiftCode'] ?? s['swift_code']),
    iban: _asString(s['iban']),
    bankContactPhone:
        _asString(s['bankContactPhone'] ?? s['bank_contact_phone']),
  );
}

DriversLicenseData _parseDriversLicenseData(Map<String, dynamic> root) {
  final s = _sectionOrRoot(root, const ['driversLicense', 'drivers_license']);
  return DriversLicenseData(
    firstName: _asString(s['firstName'] ?? s['first_name']),
    middleName: _asString(s['middleName'] ?? s['middle_name']),
    lastName: _asString(s['lastName'] ?? s['last_name']),
    dateOfBirth: _asString(s['dateOfBirth'] ?? s['date_of_birth']),
    licenseNumber: _asString(s['licenseNumber'] ?? s['license_number']),
    issuingCountry: _asString(s['issuingCountry'] ?? s['issuing_country']),
    issuingState: _asString(s['issuingState'] ?? s['issuing_state']),
    issueDate: _asString(s['issueDate'] ?? s['issue_date']),
    expirationDate: _asString(s['expirationDate'] ?? s['expiration_date']),
    issuingAuthority:
        _asString(s['issuingAuthority'] ?? s['issuing_authority']),
    licenseClass: _asString(s['licenseClass'] ?? s['license_class']),
  );
}

PassportData _parsePassportData(Map<String, dynamic> root) {
  final s = _sectionOrRoot(root, const ['passport']);
  return PassportData(
    surname: _asString(s['surname']),
    givenName: _asString(s['givenName'] ?? s['given_name']),
    dateOfBirth: _asString(s['dateOfBirth'] ?? s['date_of_birth']),
    sex: _asString(s['sex']),
    birthPlace: _asString(s['birthPlace'] ?? s['birth_place']),
    nationality: _asString(s['nationality']),
    issuingCountry: _asString(s['issuingCountry'] ?? s['issuing_country']),
    passportNumber: _asString(s['passportNumber'] ?? s['passport_number']),
    passportType: _asString(s['passportType'] ?? s['passport_type']),
    nationalIdentificationNumber: _asString(
      s['nationalIdentificationNumber'] ?? s['national_identification_number'],
    ),
    issuingAuthority:
        _asString(s['issuingAuthority'] ?? s['issuing_authority']),
    issueDate: _asString(s['issueDate'] ?? s['issue_date']),
    expirationDate: _asString(s['expirationDate'] ?? s['expiration_date']),
  );
}

List<CustomField> _parseCustomFields(Object? raw) {
  if (raw is! List) return const [];
  final result = <CustomField>[];
  for (final entry in raw) {
    if (entry is Map<String, dynamic>) {
      final type =
          _asInt(entry['fieldType'] ?? entry['type']) ?? CustomFieldType.text;
      result.add(
        CustomField(
          fieldType: type.clamp(CustomFieldType.text, CustomFieldType.linked),
          name: _asString(entry['name']),
          value: _asString(entry['value']),
          linkedId: _asInt(entry['linkedId'] ?? entry['linked_id']),
        ),
      );
    }
  }
  return result;
}
