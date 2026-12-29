import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show AnyhowException, FrbException;

import '../state/settings_notifier.dart' show AutoTypeStatusInfo;
import 'generated/dto.dart' as ffi_dto;
import 'generated/events.dart' as ffi_events;
import 'generated/ffi_types.dart' as ffi_types;
import 'generated/platform/autotype.dart' as ffi_autotype;
import 'generated/platform/biometrics.dart' as ffi_bio;
import 'models.dart';

DebugLogsInfo fromFfiDebugLogs(ffi_dto.DebugLogsDto dto) => DebugLogsInfo(
      debugMode: dto.debugMode,
      logFilePath: dto.logFilePath,
      entries: dto.entries,
    );

NativeMessagingStatus fromFfiNmStatus(ffi_dto.NativeMessagingStatusDto dto) =>
    NativeMessagingStatus(
      fwBinaryPath: dto.fwBinaryPath,
      browsers: dto.browsers
          .map(
            (b) => NativeMessagingBrowserStatus(
              browser: b.browser,
              installed: b.installed,
              manifestPath: b.manifestPath,
              hostPath: b.hostPath,
              hostExecutableExists: b.hostExecutableExists,
              allowedIds: b.allowedIds,
            ),
          )
          .toList(growable: false),
    );

VaultItemSummary fromFfiSummary(
  ffi_dto.VaultItemSummaryDto s, {
  required bool readOnly,
}) {
  return VaultItemSummary(
    id: s.id,
    cipherType: switch (s.cipherType) {
      ffi_dto.CipherTypeDto.login => CipherType.login,
      ffi_dto.CipherTypeDto.secureNote => CipherType.secureNote,
      ffi_dto.CipherTypeDto.card => CipherType.card,
      ffi_dto.CipherTypeDto.identity => CipherType.identity,
      ffi_dto.CipherTypeDto.sshKey => CipherType.sshKey,
      ffi_dto.CipherTypeDto.bankAccount => CipherType.bankAccount,
      ffi_dto.CipherTypeDto.driversLicense => CipherType.driversLicense,
      ffi_dto.CipherTypeDto.passport => CipherType.passport,
    },
    name: s.name,
    subtitle: s.subtitle,
    uris: s.uris,
    folderId: s.folderId,
    organizationId: s.organizationId,
    collectionIds: s.collectionIds,
    favorite: s.favorite,
    revisionDate: s.revisionDate,
    deletedDate: s.deletedDate,
    lastUsedUtc: s.lastUsedUtc?.toInt(),
    hasTotp: s.hasTotp,
    hasPasskey: s.hasPasskey,
    profile: fromFfiProfile(s.profile),
    signature: fromFfiSignature(s.signature),
    readOnly: readOnly,
  );
}

VaultItem fromFfiItem(
  ffi_types.VaultItemFfi item, {
  required bool readOnly,
}) {
  return VaultItem(
    id: item.id,
    name: item.name,
    notes: item.notes,
    folderId: item.folderId,
    organizationId: item.organizationId,
    collectionIds: item.collectionIds,
    favorite: item.favorite,
    reprompt: item.reprompt,
    revisionDate: item.revisionDate,
    deletedDate: item.deletedDate,
    fields: item.fields
        .map(
          (f) => CustomField(
            fieldType: f.fieldType,
            name: f.name,
            value: f.value,
            linkedId: f.linkedId,
          ),
        )
        .toList(growable: false),
    attachments:
        item.attachments.map(fromFfiAttachment).toList(growable: false),
    data: fromFfiItemData(item.data),
    profile: fromFfiProfile(item.profile),
    signature: fromFfiSignature(item.signature),
    readOnly: readOnly,
  );
}

AttachmentMeta fromFfiAttachment(ffi_types.AttachmentMetaFfi a) {
  return AttachmentMeta(
    id: a.id,
    fileName: a.fileName,
    size: a.size?.toInt(),
    key: a.key,
    profile: fromFfiProfile(a.profile),
  );
}

VaultItemData fromFfiItemData(ffi_types.VaultItemDataFfi data) =>
    switch (data) {
      ffi_types.VaultItemDataFfi_Login(:final field0) => LoginData(
          username: field0.username,
          password: field0.password,
          totp: field0.totp,
          uris: field0.uris
              .map(
                (u) => LoginUri(
                  uri: u.uri,
                  matchType: u.matchType == null
                      ? null
                      : fromFfiUriMatch(u.matchType!),
                ),
              )
              .toList(growable: false),
          fido2Credentials: field0.fido2Credentials
              .map(
                (c) => Fido2Credential(
                  credentialId: c.credentialId,
                  keyType: c.keyType,
                  keyAlgorithm: c.keyAlgorithm,
                  keyCurve: c.keyCurve,
                  keyValue: c.keyValue,
                  rpId: c.rpId,
                  rpName: c.rpName,
                  userHandle: c.userHandle,
                  userName: c.userName,
                  userDisplayName: c.userDisplayName,
                  counter: c.counter,
                  discoverable: c.discoverable,
                  creationDate: c.creationDate,
                ),
              )
              .toList(growable: false),
        ),
      ffi_types.VaultItemDataFfi_SecureNote(:final field0) =>
        SecureNoteData(noteType: field0.noteType),
      ffi_types.VaultItemDataFfi_Card(:final field0) => CardData(
          cardholderName: field0.cardholderName,
          brand: field0.brand,
          number: field0.number,
          expMonth: field0.expMonth,
          expYear: field0.expYear,
          code: field0.code,
        ),
      ffi_types.VaultItemDataFfi_Identity(:final field0) => IdentityData(
          title: field0.title,
          firstName: field0.firstName,
          middleName: field0.middleName,
          lastName: field0.lastName,
          address1: field0.address1,
          address2: field0.address2,
          address3: field0.address3,
          city: field0.city,
          state: field0.state,
          postalCode: field0.postalCode,
          country: field0.country,
          company: field0.company,
          email: field0.email,
          phone: field0.phone,
          ssn: field0.ssn,
          username: field0.username,
          passportNumber: field0.passportNumber,
          licenseNumber: field0.licenseNumber,
        ),
      ffi_types.VaultItemDataFfi_SshKey(:final field0) => SshKeyData(
          privateKey: field0.privateKey,
          publicKey: field0.publicKey,
          keyFingerprint: field0.keyFingerprint,
        ),
      ffi_types.VaultItemDataFfi_BankAccount(:final field0) => BankAccountData(
          bankName: field0.bankName,
          nameOnAccount: field0.nameOnAccount,
          accountType: field0.accountType,
          accountNumber: field0.accountNumber,
          routingNumber: field0.routingNumber,
          branchNumber: field0.branchNumber,
          pin: field0.pin,
          swiftCode: field0.swiftCode,
          iban: field0.iban,
          bankContactPhone: field0.bankContactPhone,
        ),
      ffi_types.VaultItemDataFfi_DriversLicense(:final field0) =>
        DriversLicenseData(
          firstName: field0.firstName,
          middleName: field0.middleName,
          lastName: field0.lastName,
          dateOfBirth: field0.dateOfBirth,
          licenseNumber: field0.licenseNumber,
          issuingCountry: field0.issuingCountry,
          issuingState: field0.issuingState,
          issueDate: field0.issueDate,
          expirationDate: field0.expirationDate,
          issuingAuthority: field0.issuingAuthority,
          licenseClass: field0.licenseClass,
        ),
      ffi_types.VaultItemDataFfi_Passport(:final field0) => PassportData(
          surname: field0.surname,
          givenName: field0.givenName,
          dateOfBirth: field0.dateOfBirth,
          sex: field0.sex,
          birthPlace: field0.birthPlace,
          nationality: field0.nationality,
          issuingCountry: field0.issuingCountry,
          passportNumber: field0.passportNumber,
          passportType: field0.passportType,
          nationalIdentificationNumber: field0.nationalIdentificationNumber,
          issuingAuthority: field0.issuingAuthority,
          issueDate: field0.issueDate,
          expirationDate: field0.expirationDate,
        ),
    };

ffi_types.NewVaultItemFfi toFfiNewItem(NewVaultItem item) {
  return ffi_types.NewVaultItemFfi(
    name: item.name,
    notes: item.notes,
    folderId: item.folderId,
    organizationId: item.organizationId,
    collectionIds: item.collectionIds,
    favorite: item.favorite,
    reprompt: item.reprompt,
    fields: item.fields.map(toFfiCustomField).toList(growable: false),
    data: toFfiItemData(item.data),
  );
}

ffi_types.CustomFieldFfi toFfiCustomField(CustomField f) {
  return ffi_types.CustomFieldFfi(
    fieldType: f.fieldType,
    name: f.name,
    value: f.value,
    linkedId: f.linkedId,
  );
}

ffi_types.VaultItemDataFfi toFfiItemData(VaultItemData data) => switch (data) {
      LoginData() => ffi_types.VaultItemDataFfi.login(
          ffi_types.LoginDataFfi(
            username: data.username,
            password: data.password,
            totp: data.totp,
            uris: data.uris
                .map(
                  (u) => ffi_dto.LoginUriDto(
                    uri: u.uri,
                    matchType: u.matchType == null
                        ? null
                        : toFfiUriMatch(u.matchType!),
                  ),
                )
                .toList(growable: false),
            fido2Credentials: data.fido2Credentials
                .map(
                  (c) => ffi_types.Fido2CredentialFfi(
                    credentialId: c.credentialId,
                    keyType: c.keyType,
                    keyAlgorithm: c.keyAlgorithm,
                    keyCurve: c.keyCurve,
                    keyValue: c.keyValue,
                    rpId: c.rpId,
                    rpName: c.rpName,
                    userHandle: c.userHandle,
                    userName: c.userName,
                    userDisplayName: c.userDisplayName,
                    counter: c.counter,
                    discoverable: c.discoverable,
                    creationDate: c.creationDate,
                  ),
                )
                .toList(growable: false),
          ),
        ),
      SecureNoteData() => ffi_types.VaultItemDataFfi.secureNote(
          ffi_dto.SecureNoteDataDto(noteType: data.noteType),
        ),
      CardData() => ffi_types.VaultItemDataFfi.card(
          ffi_types.CardDataFfi(
            cardholderName: data.cardholderName,
            brand: data.brand,
            number: data.number,
            expMonth: data.expMonth,
            expYear: data.expYear,
            code: data.code,
          ),
        ),
      IdentityData() => ffi_types.VaultItemDataFfi.identity(
          ffi_types.IdentityDataFfi(
            title: data.title,
            firstName: data.firstName,
            middleName: data.middleName,
            lastName: data.lastName,
            address1: data.address1,
            address2: data.address2,
            address3: data.address3,
            city: data.city,
            state: data.state,
            postalCode: data.postalCode,
            country: data.country,
            company: data.company,
            email: data.email,
            phone: data.phone,
            ssn: data.ssn,
            username: data.username,
            passportNumber: data.passportNumber,
            licenseNumber: data.licenseNumber,
          ),
        ),
      SshKeyData() => ffi_types.VaultItemDataFfi.sshKey(
          ffi_types.SshKeyDataFfi(
            privateKey: data.privateKey,
            publicKey: data.publicKey,
            keyFingerprint: data.keyFingerprint,
          ),
        ),
      BankAccountData() => ffi_types.VaultItemDataFfi.bankAccount(
          ffi_types.BankAccountDataFfi(
            bankName: data.bankName,
            nameOnAccount: data.nameOnAccount,
            accountType: data.accountType,
            accountNumber: data.accountNumber,
            routingNumber: data.routingNumber,
            branchNumber: data.branchNumber,
            pin: data.pin,
            swiftCode: data.swiftCode,
            iban: data.iban,
            bankContactPhone: data.bankContactPhone,
          ),
        ),
      DriversLicenseData() => ffi_types.VaultItemDataFfi.driversLicense(
          ffi_types.DriversLicenseDataFfi(
            firstName: data.firstName,
            middleName: data.middleName,
            lastName: data.lastName,
            dateOfBirth: data.dateOfBirth,
            licenseNumber: data.licenseNumber,
            issuingCountry: data.issuingCountry,
            issuingState: data.issuingState,
            issueDate: data.issueDate,
            expirationDate: data.expirationDate,
            issuingAuthority: data.issuingAuthority,
            licenseClass: data.licenseClass,
          ),
        ),
      PassportData() => ffi_types.VaultItemDataFfi.passport(
          ffi_types.PassportDataFfi(
            surname: data.surname,
            givenName: data.givenName,
            dateOfBirth: data.dateOfBirth,
            sex: data.sex,
            birthPlace: data.birthPlace,
            nationality: data.nationality,
            issuingCountry: data.issuingCountry,
            passportNumber: data.passportNumber,
            passportType: data.passportType,
            nationalIdentificationNumber: data.nationalIdentificationNumber,
            issuingAuthority: data.issuingAuthority,
            issueDate: data.issueDate,
            expirationDate: data.expirationDate,
          ),
        ),
    };

EncryptionProfile fromFfiProfile(ffi_dto.EncryptionProfileDto p) =>
    switch (p) {
      ffi_dto.EncryptionProfileDto_V1() => EncryptionProfile.v1,
      ffi_dto.EncryptionProfileDto_V2() => EncryptionProfile.v2,
      ffi_dto.EncryptionProfileDto_Unknown() => EncryptionProfile.unknown,
    };

SignatureStatus fromFfiSignature(ffi_dto.SignatureStatusDto s) => switch (s) {
      ffi_dto.SignatureStatusDto_Verified() => SignatureStatus.verified,
      ffi_dto.SignatureStatusDto_Missing() => SignatureStatus.missing,
      ffi_dto.SignatureStatusDto_Invalid() => SignatureStatus.invalid,
    };

UriMatchType fromFfiUriMatch(ffi_dto.UriMatchTypeDto m) => switch (m) {
      ffi_dto.UriMatchTypeDto.baseDomain => UriMatchType.baseDomain,
      ffi_dto.UriMatchTypeDto.host => UriMatchType.host,
      ffi_dto.UriMatchTypeDto.startsWith => UriMatchType.startsWith,
      ffi_dto.UriMatchTypeDto.exact => UriMatchType.exact,
      ffi_dto.UriMatchTypeDto.regex => UriMatchType.regex,
      ffi_dto.UriMatchTypeDto.never => UriMatchType.never,
    };

ffi_dto.UriMatchTypeDto toFfiUriMatch(UriMatchType m) => switch (m) {
      UriMatchType.baseDomain => ffi_dto.UriMatchTypeDto.baseDomain,
      UriMatchType.host => ffi_dto.UriMatchTypeDto.host,
      UriMatchType.startsWith => ffi_dto.UriMatchTypeDto.startsWith,
      UriMatchType.exact => ffi_dto.UriMatchTypeDto.exact,
      UriMatchType.regex => ffi_dto.UriMatchTypeDto.regex,
      UriMatchType.never => ffi_dto.UriMatchTypeDto.never,
    };

BiometricCapabilityDto fromFfiBiometricCapability(
  ffi_bio.BiometricCapability cap,
) =>
    BiometricCapabilityDto(
      available: cap.available,
      enabledByUser: cap.enabledByUser,
      assurance: switch (cap.assurance) {
        ffi_bio.BiometricAssurance.hardwareBound =>
          BiometricAssurance.hardwareBound,
        ffi_bio.BiometricAssurance.softwareGated =>
          BiometricAssurance.softwareGated,
        ffi_bio.BiometricAssurance.unavailable =>
          BiometricAssurance.unavailable,
      },
      notice: cap.notice,
    );

AutoTypeStatusInfo fromFfiAutoTypeStatus(
  ffi_autotype.AutoTypeStatus status,
) =>
    AutoTypeStatusInfo(
      available: status.available,
      session: status.session,
      notice: status.notice,
    );

VaultUiEvent fromFfiEvent(ffi_events.VaultUiEvent event) => switch (event) {
      ffi_events.VaultUiEvent_Locked() => const VaultUiEvent.locked(),
      ffi_events.VaultUiEvent_Unlocked() => const VaultUiEvent.unlocked(),
      ffi_events.VaultUiEvent_SyncCompleted() =>
        const VaultUiEvent.syncCompleted(),
      ffi_events.VaultUiEvent_ItemUsed(:final id, :final lastUsedUtc) =>
        VaultUiEvent.itemUsed(
          id: id,
          lastUsedUtc: lastUsedUtc.toInt(),
        ),
      ffi_events.VaultUiEvent_DesktopEditRequested(:final draftJson) =>
        VaultUiEvent.desktopEditRequested(draftJson),
      ffi_events.VaultUiEvent_SshApprovalRequested(
        :final requestId,
        :final keyName,
        :final host,
      ) =>
        VaultUiEvent.sshApprovalRequested(
          requestId: requestId,
          keyName: keyName,
          host: host,
        ),
      ffi_events.VaultUiEvent_PasskeyUvRequested(
        :final requestId,
        :final rpId,
        :final origin,
        :final action,
        :final userName,
        :final persistMode,
        :final targetItemName,
        :final uvRequired,
      ) =>
        VaultUiEvent.passkeyUvRequested(
          requestId: requestId,
          rpId: rpId,
          origin: origin,
          action: action,
          userName: userName,
          persistMode: persistMode,
          targetItemName: targetItemName,
          uvRequired: uvRequired,
        ),
      ffi_events.VaultUiEvent_PasskeyUvCancelled(:final requestId) =>
        VaultUiEvent.passkeyUvCancelled(requestId: requestId),
      ffi_events.VaultUiEvent_DesktopUnlockRequested(:final reason) =>
        VaultUiEvent.desktopUnlockRequested(reason: reason),
      ffi_events.VaultUiEvent_Disconnected() =>
        const VaultUiEvent.disconnected(),
    };

FreshWardenException mapFrbError(Object err) {
  if (err is FreshWardenException) return err;
  if (err is ffi_dto.FrbError) {
    return switch (err) {
      ffi_dto.FrbError_Locked(:final message) => FreshWardenException(
          code: FreshWardenErrorCode.locked,
          message: message,
        ),
      ffi_dto.FrbError_NetworkRequired(:final message) => FreshWardenException(
          code: FreshWardenErrorCode.networkRequired,
          message: message,
        ),
      ffi_dto.FrbError_DowngradeConfirmationRequired(
        :final message,
        :final downgradeFrom,
        :final downgradeTo,
      ) =>
        FreshWardenException(
          code: FreshWardenErrorCode.downgradeConfirmationRequired,
          message: message,
          downgradeFrom:
              downgradeFrom == null ? null : fromFfiProfile(downgradeFrom),
          downgradeTo: downgradeTo == null ? null : fromFfiProfile(downgradeTo),
        ),
      ffi_dto.FrbError_ReadOnlyCollection(:final message) =>
        FreshWardenException(
          code: FreshWardenErrorCode.readOnlyCollection,
          message: message,
        ),
      ffi_dto.FrbError_SignatureInvalid(:final message) => FreshWardenException(
          code: FreshWardenErrorCode.signatureInvalid,
          message: message,
        ),
      ffi_dto.FrbError_TwoFactorRequired(:final message) =>
        FreshWardenException(
          code: FreshWardenErrorCode.twoFactorRequired,
          message: message,
          twoFactorProviders: parseTwoFactorProvidersFromMessage(message),
        ),
      ffi_dto.FrbError_NewDeviceVerificationRequired(:final message) =>
        FreshWardenException(
          code: FreshWardenErrorCode.newDeviceVerificationRequired,
          message: message,
        ),
      ffi_dto.FrbError_Unauthorized(:final message) => FreshWardenException(
          code: FreshWardenErrorCode.unauthorized,
          message: message,
        ),
      ffi_dto.FrbError_VersionMismatch(:final message) => FreshWardenException(
          code: FreshWardenErrorCode.versionMismatch,
          message: message,
        ),
      ffi_dto.FrbError_PlatformUnavailable(:final message) =>
        FreshWardenException(
          code: FreshWardenErrorCode.platformUnavailable,
          message: message,
        ),
      ffi_dto.FrbError_InvalidInput(:final message) => FreshWardenException(
          code: FreshWardenErrorCode.invalidInput,
          message: message,
        ),
      ffi_dto.FrbError_NotFound(:final message) => FreshWardenException(
          code: FreshWardenErrorCode.notFound,
          message: message,
        ),
      ffi_dto.FrbError_Conflict(:final message) => FreshWardenException(
          code: FreshWardenErrorCode.conflict,
          message: message,
        ),
      ffi_dto.FrbError_Internal(:final message) => FreshWardenException(
          code: FreshWardenErrorCode.internal,
          message: message,
        ),
    };
  }
  if (err is AnyhowException) {
    return FreshWardenException(
      code: FreshWardenErrorCode.internal,
      message: err.message,
    );
  }
  if (err is FrbException) {
    return FreshWardenException(
      code: FreshWardenErrorCode.internal,
      message: err.toString(),
    );
  }
  return FreshWardenException(
    code: FreshWardenErrorCode.platformUnavailable,
    message: err.toString(),
  );
}

/// Parses Bitwarden 2FA provider identifiers from `fw-agent`/`fw-frb` error messages.
///
/// Expected formats include `providers: Authenticator (0), Email (1)` or bare provider names.
@visibleForTesting
List<TwoFactorProvider> parseTwoFactorProvidersFromMessage(String message) {
  final idx = message.toLowerCase().indexOf('providers:');
  if (idx == -1) return const [];
  final rawList = message.substring(idx + 'providers:'.length);
  final result = <TwoFactorProvider>[];
  for (final token in rawList.split(',')) {
    final trimmed = token.trim().toLowerCase();
    if (trimmed.isEmpty) continue;
    TwoFactorProvider? matched;
    if (trimmed.startsWith('authenticator') || trimmed.contains('(0)')) {
      matched = TwoFactorProvider.authenticator;
    } else if (trimmed.startsWith('email') || trimmed.contains('(1)')) {
      matched = TwoFactorProvider.email;
    } else if (trimmed.startsWith('organizationduo') ||
        trimmed.startsWith('organization_duo') ||
        trimmed.contains('(6)')) {
      matched = TwoFactorProvider.organizationDuo;
    } else if (trimmed.startsWith('duo') || trimmed.contains('(2)')) {
      matched = TwoFactorProvider.duo;
    } else if (trimmed.startsWith('yubikey') || trimmed.contains('(3)')) {
      matched = TwoFactorProvider.yubiKey;
    } else if (trimmed.startsWith('u2f') || trimmed.contains('(4)')) {
      matched = TwoFactorProvider.u2f;
    } else if (trimmed.startsWith('remember') || trimmed.contains('(5)')) {
      matched = TwoFactorProvider.remember;
    } else if (trimmed.startsWith('webauthn') || trimmed.contains('(7)')) {
      matched = TwoFactorProvider.webAuthn;
    }
    if (matched != null && !result.contains(matched)) {
      result.add(matched);
    }
  }
  return result;
}
