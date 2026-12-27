import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../theme/desktop_theme.dart';
import 'totp_tile.dart';

typedef CopyFieldCallback = void Function(String value, String label);
typedef RevealLookup = bool Function(String key);
typedef ToggleRevealCallback = void Function(String key);
typedef TotpCopiedCallback = void Function(Duration clearAfter);

/// Renders the type-specific detail section(s) for [item].
class VaultItemPayloadDetails extends StatelessWidget {
  const VaultItemPayloadDetails({
    super.key,
    required this.item,
    required this.hidePasswords,
    required this.isRevealed,
    required this.onToggleReveal,
    required this.onCopy,
    required this.onTotpCopied,
  });

  final VaultItem item;
  final bool hidePasswords;
  final RevealLookup isRevealed;
  final ToggleRevealCallback onToggleReveal;
  final CopyFieldCallback onCopy;
  final TotpCopiedCallback onTotpCopied;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return switch (item.data) {
      LoginData data => _buildLoginDetails(context, item.id, data),
      CardData data => _buildCardDetails(context, data),
      IdentityData data => _buildIdentityDetails(context, data),
      SecureNoteData() => DetailSectionCard(
          title: l10n.typeSecureNote,
          child: item.notes == null || item.notes!.isEmpty
              ? Text(
                  l10n.emptySecureNote,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                )
              : Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(
                      child: SelectableText(item.notes!),
                    ),
                    IconButton(
                      tooltip: l10n.copyNotes,
                      onPressed: () => onCopy(item.notes!, l10n.notes),
                      icon: const Icon(Icons.copy_outlined, size: 18),
                    ),
                  ],
                ),
        ),
      SshKeyData data => _buildSshKeyDetails(context, data),
      BankAccountData data => _buildBankAccountDetails(context, data),
      DriversLicenseData data => _buildDriversLicenseDetails(context, data),
      PassportData data => _buildPassportDetails(context, data),
    };
  }

  Widget _secretRow({
    required String revealKey,
    required String label,
    required String value,
    Key? revealButtonKey,
    Key? copyButtonKey,
  }) {
    return SecretFieldRow(
      label: label,
      value: value,
      revealed: !hidePasswords && isRevealed(revealKey),
      allowRevealAndCopy: !hidePasswords,
      revealButtonKey: revealButtonKey,
      copyButtonKey: copyButtonKey,
      onToggleReveal: () => onToggleReveal(revealKey),
      onCopy: () => onCopy(value, label),
    );
  }

  Widget _buildLoginDetails(
    BuildContext context,
    String itemId,
    LoginData data,
  ) {
    final l10n = AppLocalizations.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DetailSectionCard(
          title: l10n.loginCredentials,
          child: Column(
            children: [
              if (data.username != null && data.username!.isNotEmpty)
                CopyableFieldRow(
                  label: l10n.username,
                  value: data.username!,
                  onCopy: () => onCopy(data.username!, l10n.username),
                ),
              if (data.password != null && data.password!.isNotEmpty)
                _secretRow(
                  revealKey: 'password',
                  label: l10n.password,
                  value: data.password!,
                  revealButtonKey: const Key('reveal_password_button'),
                  copyButtonKey: const Key('copy_password_button'),
                ),
              if ((data.username == null || data.username!.isEmpty) &&
                  (data.password == null || data.password!.isEmpty))
                Align(
                  alignment: Alignment.centerLeft,
                  child: Text(l10n.noUsernameOrPassword),
                ),
            ],
          ),
        ),
        if (data.totp != null && data.totp!.isNotEmpty && !hidePasswords) ...[
          const SizedBox(height: 16),
          TotpTile(
            key: ValueKey(itemId),
            totpSecretOrUri: data.totp!,
            onCopied: (_, clearAfter) => onTotpCopied(clearAfter),
          ),
        ],
        if (data.uris.isNotEmpty) ...[
          const SizedBox(height: 16),
          DetailSectionCard(
            title: l10n.uris,
            child: Column(
              children: [
                for (final uri in data.uris)
                  CopyableFieldRow(
                    label: uri.matchType?.name ?? l10n.uri,
                    value: uri.uri,
                    onCopy: () => onCopy(uri.uri, l10n.uri),
                  ),
              ],
            ),
          ),
        ],
        if (data.fido2Credentials.isNotEmpty) ...[
          const SizedBox(height: 16),
          DetailSectionCard(
            title: l10n.passkeys,
            child: Column(
              children: [
                for (final cred in data.fido2Credentials)
                  ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    leading: const Icon(Icons.fingerprint, size: 18),
                    title: Text(cred.rpName ?? cred.rpId),
                    subtitle: Text(cred.userName ?? cred.userHandle),
                  ),
              ],
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildCardDetails(BuildContext context, CardData data) {
    final l10n = AppLocalizations.of(context);
    final exp = [data.expMonth, data.expYear]
        .where((v) => v != null && v.isNotEmpty)
        .join('/');

    return DetailSectionCard(
      title: l10n.cardDetails,
      child: Column(
        children: [
          if (data.cardholderName != null && data.cardholderName!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.cardholder,
              value: data.cardholderName!,
              onCopy: () => onCopy(data.cardholderName!, l10n.cardholder),
            ),
          if (data.brand != null && data.brand!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.cardBrand,
              value: data.brand!,
              onCopy: () => onCopy(data.brand!, l10n.cardBrand),
            ),
          if (data.number != null && data.number!.isNotEmpty)
            _secretRow(
              revealKey: 'card_number',
              label: l10n.cardNumber,
              value: data.number!,
            ),
          if (exp.isNotEmpty)
            CopyableFieldRow(
              label: l10n.expiration,
              value: exp,
              onCopy: () => onCopy(exp, l10n.expiration),
            ),
          if (data.code != null && data.code!.isNotEmpty)
            _secretRow(
              revealKey: 'card_code',
              label: l10n.securityCode,
              value: data.code!,
            ),
        ],
      ),
    );
  }

  Widget _buildIdentityDetails(BuildContext context, IdentityData data) {
    final l10n = AppLocalizations.of(context);
    final fullName = [data.title, data.firstName, data.middleName, data.lastName]
        .where((v) => v != null && v.isNotEmpty)
        .join(' ');
    final address = [
      data.address1,
      data.address2,
      data.address3,
      data.city,
      data.state,
      data.postalCode,
      data.country,
    ].where((v) => v != null && v.isNotEmpty).join(', ');

    return DetailSectionCard(
      title: l10n.identityDetails,
      child: Column(
        children: [
          if (fullName.isNotEmpty)
            CopyableFieldRow(
              label: l10n.fullName,
              value: fullName,
              onCopy: () => onCopy(fullName, l10n.fullName),
            ),
          if (data.email != null && data.email!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.email,
              value: data.email!,
              onCopy: () => onCopy(data.email!, l10n.email),
            ),
          if (data.phone != null && data.phone!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.phone,
              value: data.phone!,
              onCopy: () => onCopy(data.phone!, l10n.phone),
            ),
          if (data.company != null && data.company!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.company,
              value: data.company!,
              onCopy: () => onCopy(data.company!, l10n.company),
            ),
          if (data.username != null && data.username!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.username,
              value: data.username!,
              onCopy: () => onCopy(data.username!, l10n.username),
            ),
          if (address.isNotEmpty)
            CopyableFieldRow(
              label: l10n.address,
              value: address,
              onCopy: () => onCopy(address, l10n.address),
            ),
          if (data.ssn != null && data.ssn!.isNotEmpty)
            _secretRow(
              revealKey: 'id_ssn',
              label: l10n.ssn,
              value: data.ssn!,
            ),
          if (data.passportNumber != null && data.passportNumber!.isNotEmpty)
            _secretRow(
              revealKey: 'id_passport',
              label: l10n.passport,
              value: data.passportNumber!,
            ),
          if (data.licenseNumber != null && data.licenseNumber!.isNotEmpty)
            _secretRow(
              revealKey: 'id_license',
              label: l10n.license,
              value: data.licenseNumber!,
            ),
        ],
      ),
    );
  }

  Widget _buildSshKeyDetails(BuildContext context, SshKeyData data) {
    final l10n = AppLocalizations.of(context);
    return DetailSectionCard(
      title: l10n.sshKeyDetails,
      child: Column(
        children: [
          if (data.keyFingerprint != null && data.keyFingerprint!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.fingerprint,
              value: data.keyFingerprint!,
              monospace: true,
              onCopy: () => onCopy(data.keyFingerprint!, l10n.fingerprint),
            ),
          if (data.publicKey != null && data.publicKey!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.publicKey,
              value: data.publicKey!,
              monospace: true,
              onCopy: () => onCopy(data.publicKey!, l10n.publicKey),
            ),
          if (data.privateKey != null && data.privateKey!.isNotEmpty)
            _secretRow(
              revealKey: 'ssh_private_key',
              label: l10n.privateKey,
              value: data.privateKey!,
            ),
        ],
      ),
    );
  }

  Widget _buildBankAccountDetails(BuildContext context, BankAccountData data) {
    final l10n = AppLocalizations.of(context);
    return DetailSectionCard(
      title: l10n.bankAccountDetails,
      child: Column(
        children: [
          if (data.bankName != null && data.bankName!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.bankName,
              value: data.bankName!,
              onCopy: () => onCopy(data.bankName!, l10n.bankName),
            ),
          if (data.nameOnAccount != null && data.nameOnAccount!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.nameOnAccount,
              value: data.nameOnAccount!,
              onCopy: () => onCopy(data.nameOnAccount!, l10n.nameOnAccount),
            ),
          if (data.accountType != null && data.accountType!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.accountType,
              value: data.accountType!,
              onCopy: () => onCopy(data.accountType!, l10n.accountType),
            ),
          if (data.accountNumber != null && data.accountNumber!.isNotEmpty)
            _secretRow(
              revealKey: 'bank_account',
              label: l10n.accountNumber,
              value: data.accountNumber!,
            ),
          if (data.routingNumber != null && data.routingNumber!.isNotEmpty)
            _secretRow(
              revealKey: 'bank_routing',
              label: l10n.routingNumber,
              value: data.routingNumber!,
            ),
          if (data.branchNumber != null && data.branchNumber!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.branchNumber,
              value: data.branchNumber!,
              onCopy: () => onCopy(data.branchNumber!, l10n.branchNumber),
            ),
          if (data.pin != null && data.pin!.isNotEmpty)
            _secretRow(
              revealKey: 'bank_pin',
              label: l10n.pinLabel,
              value: data.pin!,
            ),
          if (data.swiftCode != null && data.swiftCode!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.swiftCode,
              value: data.swiftCode!,
              monospace: true,
              onCopy: () => onCopy(data.swiftCode!, l10n.swiftCode),
            ),
          if (data.iban != null && data.iban!.isNotEmpty)
            _secretRow(
              revealKey: 'bank_iban',
              label: l10n.ibanLabel,
              value: data.iban!,
            ),
          if (data.bankContactPhone != null &&
              data.bankContactPhone!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.bankContactPhone,
              value: data.bankContactPhone!,
              onCopy: () =>
                  onCopy(data.bankContactPhone!, l10n.bankContactPhone),
            ),
        ],
      ),
    );
  }

  Widget _buildDriversLicenseDetails(
    BuildContext context,
    DriversLicenseData data,
  ) {
    final l10n = AppLocalizations.of(context);
    final fullName = [data.firstName, data.middleName, data.lastName]
        .where((v) => v != null && v.isNotEmpty)
        .join(' ');
    return DetailSectionCard(
      title: l10n.driversLicenseDetails,
      child: Column(
        children: [
          if (fullName.isNotEmpty)
            CopyableFieldRow(
              label: l10n.fullName,
              value: fullName,
              onCopy: () => onCopy(fullName, l10n.fullName),
            ),
          if (data.licenseNumber != null && data.licenseNumber!.isNotEmpty)
            _secretRow(
              revealKey: 'dl_number',
              label: l10n.licenseNumber,
              value: data.licenseNumber!,
            ),
          if (data.dateOfBirth != null && data.dateOfBirth!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.dateOfBirth,
              value: data.dateOfBirth!,
              onCopy: () => onCopy(data.dateOfBirth!, l10n.dateOfBirth),
            ),
          if (data.licenseClass != null && data.licenseClass!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.licenseClass,
              value: data.licenseClass!,
              onCopy: () => onCopy(data.licenseClass!, l10n.licenseClass),
            ),
          if (data.issuingCountry != null && data.issuingCountry!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.issuingCountry,
              value: data.issuingCountry!,
              onCopy: () => onCopy(data.issuingCountry!, l10n.issuingCountry),
            ),
          if (data.issuingState != null && data.issuingState!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.issuingState,
              value: data.issuingState!,
              onCopy: () => onCopy(data.issuingState!, l10n.issuingState),
            ),
          if (data.issueDate != null && data.issueDate!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.issueDate,
              value: data.issueDate!,
              onCopy: () => onCopy(data.issueDate!, l10n.issueDate),
            ),
          if (data.expirationDate != null && data.expirationDate!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.expirationDate,
              value: data.expirationDate!,
              onCopy: () => onCopy(data.expirationDate!, l10n.expirationDate),
            ),
          if (data.issuingAuthority != null &&
              data.issuingAuthority!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.issuingAuthority,
              value: data.issuingAuthority!,
              onCopy: () =>
                  onCopy(data.issuingAuthority!, l10n.issuingAuthority),
            ),
        ],
      ),
    );
  }

  Widget _buildPassportDetails(BuildContext context, PassportData data) {
    final l10n = AppLocalizations.of(context);
    final fullName = [data.givenName, data.surname]
        .where((v) => v != null && v.isNotEmpty)
        .join(' ');
    return DetailSectionCard(
      title: l10n.passportDetails,
      child: Column(
        children: [
          if (fullName.isNotEmpty)
            CopyableFieldRow(
              label: l10n.fullName,
              value: fullName,
              onCopy: () => onCopy(fullName, l10n.fullName),
            ),
          if (data.passportNumber != null && data.passportNumber!.isNotEmpty)
            _secretRow(
              revealKey: 'passport_number',
              label: l10n.passportNumber,
              value: data.passportNumber!,
            ),
          if (data.nationalIdentificationNumber != null &&
              data.nationalIdentificationNumber!.isNotEmpty)
            _secretRow(
              revealKey: 'passport_national_id',
              label: l10n.nationalIdNumber,
              value: data.nationalIdentificationNumber!,
            ),
          if (data.dateOfBirth != null && data.dateOfBirth!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.dateOfBirth,
              value: data.dateOfBirth!,
              onCopy: () => onCopy(data.dateOfBirth!, l10n.dateOfBirth),
            ),
          if (data.sex != null && data.sex!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.sexLabel,
              value: data.sex!,
              onCopy: () => onCopy(data.sex!, l10n.sexLabel),
            ),
          if (data.birthPlace != null && data.birthPlace!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.birthPlace,
              value: data.birthPlace!,
              onCopy: () => onCopy(data.birthPlace!, l10n.birthPlace),
            ),
          if (data.nationality != null && data.nationality!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.nationality,
              value: data.nationality!,
              onCopy: () => onCopy(data.nationality!, l10n.nationality),
            ),
          if (data.issuingCountry != null && data.issuingCountry!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.issuingCountry,
              value: data.issuingCountry!,
              onCopy: () => onCopy(data.issuingCountry!, l10n.issuingCountry),
            ),
          if (data.passportType != null && data.passportType!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.passportType,
              value: data.passportType!,
              onCopy: () => onCopy(data.passportType!, l10n.passportType),
            ),
          if (data.issuingAuthority != null &&
              data.issuingAuthority!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.issuingAuthority,
              value: data.issuingAuthority!,
              onCopy: () =>
                  onCopy(data.issuingAuthority!, l10n.issuingAuthority),
            ),
          if (data.issueDate != null && data.issueDate!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.issueDate,
              value: data.issueDate!,
              onCopy: () => onCopy(data.issueDate!, l10n.issueDate),
            ),
          if (data.expirationDate != null && data.expirationDate!.isNotEmpty)
            CopyableFieldRow(
              label: l10n.expirationDate,
              value: data.expirationDate!,
              onCopy: () => onCopy(data.expirationDate!, l10n.expirationDate),
            ),
        ],
      ),
    );
  }
}

/// Titled card container used across `ItemDetailPane` sections.
class DetailSectionCard extends StatelessWidget {
  const DetailSectionCard({
    super.key,
    required this.title,
    required this.child,
  });

  final String title;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              title,
              style: Theme.of(context).textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
            ),
            const SizedBox(height: 10),
            child,
          ],
        ),
      ),
    );
  }
}

/// Non-secret detail field row with selectable text and localized copy button.
class CopyableFieldRow extends StatelessWidget {
  const CopyableFieldRow({
    super.key,
    required this.label,
    required this.value,
    required this.onCopy,
    this.monospace = false,
  });

  final String label;
  final String value;
  final VoidCallback onCopy;
  final bool monospace;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          SizedBox(
            width: 88,
            child: Text(
              label,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: Theme.of(context).textTheme.labelMedium?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
            ),
          ),
          const SizedBox(width: 6),
          Expanded(
            child: SelectableText(
              value,
              style: monospace ? FreshWardenTheme.monospace(context) : null,
            ),
          ),
          IconButton(
            tooltip: l10n.copyField(label),
            constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
            padding: const EdgeInsets.all(4),
            onPressed: onCopy,
            icon: const Icon(Icons.copy_outlined, size: 18),
          ),
        ],
      ),
    );
  }
}

/// Masked secret field row with gated reveal and copy actions.
class SecretFieldRow extends StatelessWidget {
  const SecretFieldRow({
    super.key,
    required this.label,
    required this.value,
    required this.revealed,
    required this.onToggleReveal,
    required this.onCopy,
    this.allowRevealAndCopy = true,
    this.revealButtonKey,
    this.copyButtonKey,
  });

  final String label;
  final String value;
  final bool revealed;
  final VoidCallback onToggleReveal;
  final VoidCallback onCopy;
  final bool allowRevealAndCopy;
  final Key? revealButtonKey;
  final Key? copyButtonKey;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          SizedBox(
            width: 88,
            child: Text(
              label,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: Theme.of(context).textTheme.labelMedium?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
            ),
          ),
          const SizedBox(width: 6),
          Expanded(
            child: Text(
              (allowRevealAndCopy && revealed) ? value : '••••••••••••',
              overflow: TextOverflow.ellipsis,
              maxLines: 3,
              style: FreshWardenTheme.monospace(context),
            ),
          ),
          IconButton(
            key: revealButtonKey,
            tooltip: revealed ? l10n.hideValue : l10n.showValue,
            constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
            padding: const EdgeInsets.all(4),
            onPressed: allowRevealAndCopy ? onToggleReveal : null,
            icon: Icon(
              revealed
                  ? Icons.visibility_off_outlined
                  : Icons.visibility_outlined,
              size: 18,
            ),
          ),
          IconButton(
            key: copyButtonKey,
            tooltip: l10n.copy,
            constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
            padding: const EdgeInsets.all(4),
            onPressed: allowRevealAndCopy ? onCopy : null,
            icon: const Icon(Icons.copy_outlined, size: 18),
          ),
        ],
      ),
    );
  }
}
