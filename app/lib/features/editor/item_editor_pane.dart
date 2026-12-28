import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../../state/vault_notifier.dart';
import '../mobile/mobile_platform_channel.dart';
import '../mobile/mobile_qr_scanner_sheet.dart';
import '../vault/sidebar_nav.dart';
import 'attachments_section.dart';
import 'bank_account_fields.dart';
import 'card_fields.dart';
import 'custom_fields_section.dart';
import 'desktop_edit_draft.dart';
import 'drivers_license_fields.dart';
import 'identity_fields.dart';
import 'login_fields.dart';
import 'move_to_org_dialog.dart';
import 'passport_fields.dart';
import 'ssh_key_fields.dart';

export 'desktop_edit_draft.dart'
    show
        DesktopEditDraft,
        DesktopEditDraftAborted,
        DesktopEditDraftError,
        DesktopEditDraftReady,
        DesktopEditDraftResolution,
        parseDesktopEditDraft,
        resolveDesktopEditDraft;

/// Full 8-type vault item editor enforcing offline, `readOnly`, `hidePasswords`,
/// and `SignatureInvalid` guards plus explicit `V2 → V1` downgrade confirmations.
class ItemEditorPane extends ConsumerStatefulWidget {
  const ItemEditorPane({
    super.key,
    this.editingItem,
    this.draft,
    this.isMobile = false,
    required this.onCancel,
    required this.onSaved,
    this.pickAttachmentFile,
    this.saveAttachmentFile,
  });

  final VaultItem? editingItem;
  final DesktopEditDraft? draft;
  final bool isMobile;
  final VoidCallback onCancel;
  final ValueChanged<VaultItem> onSaved;
  final PickAttachmentFile? pickAttachmentFile;
  final SaveAttachmentFile? saveAttachmentFile;

  @override
  ConsumerState<ItemEditorPane> createState() => ItemEditorPaneState();
}

class ItemEditorPaneState extends ConsumerState<ItemEditorPane> {
  late CipherType _cipherType;
  late final TextEditingController _nameController;
  late final TextEditingController _notesController;
  String? _folderId;
  bool _favorite = false;
  int _reprompt = 0;
  int _secureNoteType = 0;
  List<Fido2Credential> _preservedPasskeys = const [];

  // Login controllers
  late final TextEditingController _loginUsernameController;
  late final TextEditingController _loginPasswordController;
  late final TextEditingController _loginTotpController;
  final List<LoginUriDraft> _uris = [];

  // Card controllers
  late final TextEditingController _cardHolderController;
  late final TextEditingController _cardBrandController;
  late final TextEditingController _cardNumberController;
  late final TextEditingController _cardExpMonthController;
  late final TextEditingController _cardExpYearController;
  late final TextEditingController _cardCodeController;

  // Identity controllers
  late final TextEditingController _idTitleController;
  late final TextEditingController _idFirstNameController;
  late final TextEditingController _idMiddleNameController;
  late final TextEditingController _idLastNameController;
  late final TextEditingController _idUsernameController;
  late final TextEditingController _idCompanyController;
  late final TextEditingController _idEmailController;
  late final TextEditingController _idPhoneController;
  late final TextEditingController _idAddress1Controller;
  late final TextEditingController _idAddress2Controller;
  late final TextEditingController _idAddress3Controller;
  late final TextEditingController _idCityController;
  late final TextEditingController _idStateController;
  late final TextEditingController _idPostalCodeController;
  late final TextEditingController _idCountryController;
  late final TextEditingController _idSsnController;
  late final TextEditingController _idPassportController;
  late final TextEditingController _idLicenseController;

  // SSH key controllers
  late final TextEditingController _sshPublicKeyController;
  late final TextEditingController _sshPrivateKeyController;
  late final TextEditingController _sshFingerprintController;

  // Bank account controllers
  late final TextEditingController _bankNameController;
  late final TextEditingController _bankHolderController;
  late final TextEditingController _bankTypeController;
  late final TextEditingController _bankAccountNumberController;
  late final TextEditingController _bankRoutingNumberController;
  late final TextEditingController _bankBranchNumberController;
  late final TextEditingController _bankPinController;
  late final TextEditingController _bankSwiftController;
  late final TextEditingController _bankIbanController;
  late final TextEditingController _bankPhoneController;

  // Driver's license controllers
  late final TextEditingController _dlFirstNameController;
  late final TextEditingController _dlMiddleNameController;
  late final TextEditingController _dlLastNameController;
  late final TextEditingController _dlDobController;
  late final TextEditingController _dlNumberController;
  late final TextEditingController _dlCountryController;
  late final TextEditingController _dlStateController;
  late final TextEditingController _dlIssueDateController;
  late final TextEditingController _dlExpirationDateController;
  late final TextEditingController _dlAuthorityController;
  late final TextEditingController _dlClassController;

  // Passport controllers
  late final TextEditingController _passportSurnameController;
  late final TextEditingController _passportGivenNameController;
  late final TextEditingController _passportDobController;
  late final TextEditingController _passportSexController;
  late final TextEditingController _passportBirthPlaceController;
  late final TextEditingController _passportNationalityController;
  late final TextEditingController _passportCountryController;
  late final TextEditingController _passportNumberController;
  late final TextEditingController _passportTypeController;
  late final TextEditingController _passportNationalIdController;
  late final TextEditingController _passportAuthorityController;
  late final TextEditingController _passportIssueDateController;
  late final TextEditingController _passportExpirationDateController;

  final List<CustomFieldDraft> _customFields = [];

  bool _isSaving = false;
  bool _isDirty = false;
  bool _isGeneratingPassword = false;
  bool _isScanningQr = false;
  String? _error;

  late final List<TextEditingController> _trackedControllers;
  final Map<TextEditingController, String> _lastControllerTexts = {};
  final Map<TextEditingController, VoidCallback> _controllerListeners = {};

  bool get _isEditing => widget.editingItem != null;

  void _markDirty() {
    if (!_isDirty && mounted) {
      setState(() => _isDirty = true);
    } else {
      _isDirty = true;
    }
  }

  /// Tracks actual text changes on [controller], ignoring focus, cursor, and
  /// text-selection notifications from `TextEditingController`.
  void _trackController(TextEditingController controller) {
    _lastControllerTexts[controller] = controller.text;
    void onChanged() {
      final next = controller.text;
      if (_lastControllerTexts[controller] != next) {
        _lastControllerTexts[controller] = next;
        _markDirty();
      }
    }

    _controllerListeners[controller] = onChanged;
    controller.addListener(onChanged);
  }

  void _untrackController(TextEditingController controller) {
    final listener = _controllerListeners.remove(controller);
    if (listener != null) {
      controller.removeListener(listener);
    }
    _lastControllerTexts.remove(controller);
  }

  void _attachUriListeners(LoginUriDraft draft) {
    _trackController(draft.controller);
  }

  void _detachUriListeners(LoginUriDraft draft) {
    _untrackController(draft.controller);
  }

  void _attachCustomFieldListeners(CustomFieldDraft draft) {
    _trackController(draft.nameController);
    _trackController(draft.valueController);
    _trackController(draft.linkedIdController);
  }

  void _detachCustomFieldListeners(CustomFieldDraft draft) {
    _untrackController(draft.nameController);
    _untrackController(draft.valueController);
    _untrackController(draft.linkedIdController);
  }

  String? _preferNonEmpty(String? patch, String? base) {
    if (patch != null && patch.isNotEmpty) return patch;
    return base;
  }

  List<CustomField> _mergeDraftFields(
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

  VaultItemData _overlayDraftData(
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
          nameOnAccount:
              _preferNonBlank(patch.nameOnAccount, base.nameOnAccount),
          accountType: _preferNonBlank(patch.accountType, base.accountType),
          accountNumber:
              _preferNonEmpty(patch.accountNumber, base.accountNumber),
          routingNumber:
              _preferNonEmpty(patch.routingNumber, base.routingNumber),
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
          licenseNumber:
              _preferNonEmpty(patch.licenseNumber, base.licenseNumber),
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

  String? _preferNonBlank(String? patch, String? base) {
    if (patch != null && patch.trim().isNotEmpty) return patch;
    return base;
  }

  @override
  void initState() {
    super.initState();
    final item = widget.editingItem;
    final draft = widget.draft;

    _cipherType = item?.cipherType ?? draft?.cipherType ?? CipherType.login;
    _nameController = TextEditingController(
      text: (draft != null && draft.name.trim().isNotEmpty)
          ? draft.name
          : (item?.name ?? ''),
    );
    _notesController = TextEditingController(
      text: (draft != null && draft.notes != null && draft.notes!.isNotEmpty)
          ? draft.notes!
          : (item?.notes ?? ''),
    );
    _folderId = draft?.folderId ?? item?.folderId;
    _favorite = item != null
        ? (item.favorite || (draft?.favorite ?? false))
        : (draft?.favorite ?? false);
    _reprompt = (item?.reprompt ?? draft?.reprompt ?? 0).clamp(0, 1);

    final seedData =
        item != null ? _overlayDraftData(item, draft) : draft?.data;
    final login = seedData is LoginData ? seedData : const LoginData();
    final card = seedData is CardData ? seedData : const CardData();
    final identity = seedData is IdentityData ? seedData : const IdentityData();
    final ssh = seedData is SshKeyData ? seedData : const SshKeyData();
    final bank =
        seedData is BankAccountData ? seedData : const BankAccountData();
    final dl =
        seedData is DriversLicenseData ? seedData : const DriversLicenseData();
    final passport = seedData is PassportData ? seedData : const PassportData();
    if (seedData is SecureNoteData) {
      _secureNoteType = seedData.noteType;
    }

    _preservedPasskeys = login.fido2Credentials;

    _loginUsernameController =
        TextEditingController(text: login.username ?? '');
    _loginPasswordController =
        TextEditingController(text: login.password ?? '');
    _loginTotpController = TextEditingController(text: login.totp ?? '');
    for (final uri in login.uris) {
      _uris.add(LoginUriDraft(uri: uri.uri, matchType: uri.matchType));
    }

    _cardHolderController =
        TextEditingController(text: card.cardholderName ?? '');
    _cardBrandController = TextEditingController(text: card.brand ?? '');
    _cardNumberController = TextEditingController(text: card.number ?? '');
    _cardExpMonthController = TextEditingController(text: card.expMonth ?? '');
    _cardExpYearController = TextEditingController(text: card.expYear ?? '');
    _cardCodeController = TextEditingController(text: card.code ?? '');

    _idTitleController = TextEditingController(text: identity.title ?? '');
    _idFirstNameController =
        TextEditingController(text: identity.firstName ?? '');
    _idMiddleNameController =
        TextEditingController(text: identity.middleName ?? '');
    _idLastNameController =
        TextEditingController(text: identity.lastName ?? '');
    _idUsernameController =
        TextEditingController(text: identity.username ?? '');
    _idCompanyController = TextEditingController(text: identity.company ?? '');
    _idEmailController = TextEditingController(text: identity.email ?? '');
    _idPhoneController = TextEditingController(text: identity.phone ?? '');
    _idAddress1Controller =
        TextEditingController(text: identity.address1 ?? '');
    _idAddress2Controller =
        TextEditingController(text: identity.address2 ?? '');
    _idAddress3Controller =
        TextEditingController(text: identity.address3 ?? '');
    _idCityController = TextEditingController(text: identity.city ?? '');
    _idStateController = TextEditingController(text: identity.state ?? '');
    _idPostalCodeController =
        TextEditingController(text: identity.postalCode ?? '');
    _idCountryController = TextEditingController(text: identity.country ?? '');
    _idSsnController = TextEditingController(text: identity.ssn ?? '');
    _idPassportController =
        TextEditingController(text: identity.passportNumber ?? '');
    _idLicenseController =
        TextEditingController(text: identity.licenseNumber ?? '');

    _sshPublicKeyController =
        TextEditingController(text: ssh.publicKey ?? '');
    _sshPrivateKeyController =
        TextEditingController(text: ssh.privateKey ?? '');
    _sshFingerprintController =
        TextEditingController(text: ssh.keyFingerprint ?? '');

    _bankNameController = TextEditingController(text: bank.bankName ?? '');
    _bankHolderController =
        TextEditingController(text: bank.nameOnAccount ?? '');
    _bankTypeController = TextEditingController(text: bank.accountType ?? '');
    _bankAccountNumberController =
        TextEditingController(text: bank.accountNumber ?? '');
    _bankRoutingNumberController =
        TextEditingController(text: bank.routingNumber ?? '');
    _bankBranchNumberController =
        TextEditingController(text: bank.branchNumber ?? '');
    _bankPinController = TextEditingController(text: bank.pin ?? '');
    _bankSwiftController = TextEditingController(text: bank.swiftCode ?? '');
    _bankIbanController = TextEditingController(text: bank.iban ?? '');
    _bankPhoneController =
        TextEditingController(text: bank.bankContactPhone ?? '');

    _dlFirstNameController = TextEditingController(text: dl.firstName ?? '');
    _dlMiddleNameController = TextEditingController(text: dl.middleName ?? '');
    _dlLastNameController = TextEditingController(text: dl.lastName ?? '');
    _dlDobController = TextEditingController(text: dl.dateOfBirth ?? '');
    _dlNumberController = TextEditingController(text: dl.licenseNumber ?? '');
    _dlCountryController =
        TextEditingController(text: dl.issuingCountry ?? '');
    _dlStateController = TextEditingController(text: dl.issuingState ?? '');
    _dlIssueDateController = TextEditingController(text: dl.issueDate ?? '');
    _dlExpirationDateController =
        TextEditingController(text: dl.expirationDate ?? '');
    _dlAuthorityController =
        TextEditingController(text: dl.issuingAuthority ?? '');
    _dlClassController = TextEditingController(text: dl.licenseClass ?? '');

    _passportSurnameController =
        TextEditingController(text: passport.surname ?? '');
    _passportGivenNameController =
        TextEditingController(text: passport.givenName ?? '');
    _passportDobController =
        TextEditingController(text: passport.dateOfBirth ?? '');
    _passportSexController = TextEditingController(text: passport.sex ?? '');
    _passportBirthPlaceController =
        TextEditingController(text: passport.birthPlace ?? '');
    _passportNationalityController =
        TextEditingController(text: passport.nationality ?? '');
    _passportCountryController =
        TextEditingController(text: passport.issuingCountry ?? '');
    _passportNumberController =
        TextEditingController(text: passport.passportNumber ?? '');
    _passportTypeController =
        TextEditingController(text: passport.passportType ?? '');
    _passportNationalIdController = TextEditingController(
      text: passport.nationalIdentificationNumber ?? '',
    );
    _passportAuthorityController =
        TextEditingController(text: passport.issuingAuthority ?? '');
    _passportIssueDateController =
        TextEditingController(text: passport.issueDate ?? '');
    _passportExpirationDateController =
        TextEditingController(text: passport.expirationDate ?? '');

    final initialFields = item != null
        ? _mergeDraftFields(item.fields, draft?.fields ?? const [])
        : (draft?.fields ?? const []);
    for (final field in initialFields) {
      final fieldDraft = CustomFieldDraft(
        fieldType: field.fieldType,
        name: field.name ?? '',
        value: field.value ?? '',
        linkedId: field.linkedId,
      );
      _attachCustomFieldListeners(fieldDraft);
      _customFields.add(fieldDraft);
    }
    for (final uri in _uris) {
      _attachUriListeners(uri);
    }
    _trackedControllers = [
      _nameController,
      _notesController,
      _loginUsernameController,
      _loginPasswordController,
      _loginTotpController,
      _cardHolderController,
      _cardBrandController,
      _cardNumberController,
      _cardExpMonthController,
      _cardExpYearController,
      _cardCodeController,
      _idTitleController,
      _idFirstNameController,
      _idMiddleNameController,
      _idLastNameController,
      _idUsernameController,
      _idCompanyController,
      _idEmailController,
      _idPhoneController,
      _idAddress1Controller,
      _idAddress2Controller,
      _idAddress3Controller,
      _idCityController,
      _idStateController,
      _idPostalCodeController,
      _idCountryController,
      _idSsnController,
      _idPassportController,
      _idLicenseController,
      _sshPublicKeyController,
      _sshPrivateKeyController,
      _sshFingerprintController,
      _bankNameController,
      _bankHolderController,
      _bankTypeController,
      _bankAccountNumberController,
      _bankRoutingNumberController,
      _bankBranchNumberController,
      _bankPinController,
      _bankSwiftController,
      _bankIbanController,
      _bankPhoneController,
      _dlFirstNameController,
      _dlMiddleNameController,
      _dlLastNameController,
      _dlDobController,
      _dlNumberController,
      _dlCountryController,
      _dlStateController,
      _dlIssueDateController,
      _dlExpirationDateController,
      _dlAuthorityController,
      _dlClassController,
      _passportSurnameController,
      _passportGivenNameController,
      _passportDobController,
      _passportSexController,
      _passportBirthPlaceController,
      _passportNationalityController,
      _passportCountryController,
      _passportNumberController,
      _passportTypeController,
      _passportNationalIdController,
      _passportAuthorityController,
      _passportIssueDateController,
      _passportExpirationDateController,
    ];
    for (final ctrl in _trackedControllers) {
      _trackController(ctrl);
    }
  }

  @override
  void dispose() {
    for (final ctrl in _trackedControllers) {
      _untrackController(ctrl);
      ctrl.dispose();
    }
    for (final uri in _uris) {
      _detachUriListeners(uri);
      uri.dispose();
    }
    for (final field in _customFields) {
      _detachCustomFieldListeners(field);
      field.dispose();
    }
    super.dispose();
  }

  String? _nullIfBlank(String value) {
    final trimmed = value.trim();
    return trimmed.isEmpty ? null : trimmed;
  }

  String? _nullIfEmpty(String value) => value.isEmpty ? null : value;

  ({VaultItem? liveItem, VaultItemSafety safety}) _evaluateLiveSafety({
    required List<CollectionDto> collections,
    VaultItem? liveSelected,
    VaultItemSummary? liveSummary,
  }) {
    final existing = widget.editingItem;
    if (existing == null) {
      return (liveItem: null, safety: const VaultItemSafety());
    }
    final liveItem =
        liveSelected?.id == existing.id ? liveSelected! : existing;
    final safety = VaultItemSafety.evaluate(
      liveItem,
      collections,
      summary: liveSummary,
      fallbackItem: identical(liveItem, existing) ? null : existing,
    );
    return (liveItem: liveItem, safety: safety);
  }

  ({VaultItem? liveItem, VaultItemSafety safety}) _resolveLiveSafety(
    VaultState vault,
  ) {
    final existing = widget.editingItem;
    if (existing == null) {
      return (liveItem: null, safety: const VaultItemSafety());
    }
    final summary = vault.items.where((i) => i.id == existing.id).firstOrNull;
    return _evaluateLiveSafety(
      collections: vault.collections,
      liveSelected: vault.selectedItem,
      liveSummary: summary,
    );
  }

  Future<void> _generatePassword() async {
    if (_isGeneratingPassword) return;
    setState(() => _isGeneratingPassword = true);
    try {
      final generated = await ref
          .read(bridgeProvider)
          .generatePassword(const PasswordGenOptions());
      if (!mounted) return;
      _loginPasswordController.text = generated;
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _error = e.message);
    } finally {
      if (mounted) {
        setState(() => _isGeneratingPassword = false);
      }
    }
  }

  Future<void> _scanQr() async {
    if (_isScanningQr) return;
    final useMobileScanner = widget.isMobile || isMobilePlatform;
    if (useMobileScanner) {
      setState(() {
        _isScanningQr = true;
        _error = null;
      });
      try {
        final spec = await showMobileQrScannerSheet(context);
        if (!mounted || spec == null) return;
        _loginTotpController.text = spec.rawUri;
        final messenger = ScaffoldMessenger.maybeOf(context);
        messenger?.hideCurrentSnackBar();
        final l10n = AppLocalizations.of(context);
        messenger?.showSnackBar(
          SnackBar(
            content: Text(
              spec.issuer != null && spec.issuer!.isNotEmpty
                  ? l10n.scannedTotpQrForIssuer(spec.issuer!)
                  : l10n.scannedTotpQrGeneric,
            ),
          ),
        );
      } finally {
        if (mounted) {
          setState(() => _isScanningQr = false);
        }
      }
      return;
    }

    setState(() {
      _isScanningQr = true;
      _error = null;
    });
    try {
      final spec = await ref.read(bridgeProvider).scanQrFromScreen();
      if (!mounted) return;
      _loginTotpController.text = spec.rawUri;
      final l10n = AppLocalizations.of(context);
      final messenger = ScaffoldMessenger.maybeOf(context);
      messenger?.hideCurrentSnackBar();
      messenger?.showSnackBar(
        SnackBar(
          content: Text(
            spec.issuer != null && spec.issuer!.isNotEmpty
                ? l10n.scannedTotpQrForIssuer(spec.issuer!)
                : l10n.scannedTotpQrFromScreen,
          ),
        ),
      );
    } on FreshWardenException catch (e) {
      if (!mounted) return;
      setState(() => _error = e.message);
    } finally {
      if (mounted) {
        setState(() => _isScanningQr = false);
      }
    }
  }

  VaultItemData _buildPayload() {
    return switch (_cipherType) {
      CipherType.login => LoginData(
          username: _nullIfBlank(_loginUsernameController.text),
          password: _nullIfEmpty(_loginPasswordController.text),
          totp: _nullIfBlank(_loginTotpController.text),
          uris: _uris
              .where((u) => u.controller.text.trim().isNotEmpty)
              .map(
                (u) => LoginUri(
                  uri: u.controller.text.trim(),
                  matchType: u.matchType,
                ),
              )
              .toList(growable: false),
          fido2Credentials: _preservedPasskeys,
        ),
      CipherType.card => CardData(
          cardholderName: _nullIfBlank(_cardHolderController.text),
          brand: _nullIfBlank(_cardBrandController.text),
          number: _nullIfBlank(_cardNumberController.text),
          expMonth: _nullIfBlank(_cardExpMonthController.text),
          expYear: _nullIfBlank(_cardExpYearController.text),
          code: _nullIfEmpty(_cardCodeController.text),
        ),
      CipherType.identity => IdentityData(
          title: _nullIfBlank(_idTitleController.text),
          firstName: _nullIfBlank(_idFirstNameController.text),
          middleName: _nullIfBlank(_idMiddleNameController.text),
          lastName: _nullIfBlank(_idLastNameController.text),
          username: _nullIfBlank(_idUsernameController.text),
          company: _nullIfBlank(_idCompanyController.text),
          email: _nullIfBlank(_idEmailController.text),
          phone: _nullIfBlank(_idPhoneController.text),
          address1: _nullIfBlank(_idAddress1Controller.text),
          address2: _nullIfBlank(_idAddress2Controller.text),
          address3: _nullIfBlank(_idAddress3Controller.text),
          city: _nullIfBlank(_idCityController.text),
          state: _nullIfBlank(_idStateController.text),
          postalCode: _nullIfBlank(_idPostalCodeController.text),
          country: _nullIfBlank(_idCountryController.text),
          ssn: _nullIfBlank(_idSsnController.text),
          passportNumber: _nullIfBlank(_idPassportController.text),
          licenseNumber: _nullIfBlank(_idLicenseController.text),
        ),
      CipherType.secureNote => SecureNoteData(noteType: _secureNoteType),
      CipherType.sshKey => SshKeyData(
          publicKey: _nullIfBlank(_sshPublicKeyController.text),
          privateKey: _nullIfEmpty(_sshPrivateKeyController.text),
          keyFingerprint: _nullIfBlank(_sshFingerprintController.text),
        ),
      CipherType.bankAccount => BankAccountData(
          bankName: _nullIfBlank(_bankNameController.text),
          nameOnAccount: _nullIfBlank(_bankHolderController.text),
          accountType: _nullIfBlank(_bankTypeController.text),
          accountNumber: _nullIfEmpty(_bankAccountNumberController.text),
          routingNumber: _nullIfEmpty(_bankRoutingNumberController.text),
          branchNumber: _nullIfBlank(_bankBranchNumberController.text),
          pin: _nullIfEmpty(_bankPinController.text),
          swiftCode: _nullIfBlank(_bankSwiftController.text),
          iban: _nullIfEmpty(_bankIbanController.text),
          bankContactPhone: _nullIfBlank(_bankPhoneController.text),
        ),
      CipherType.driversLicense => DriversLicenseData(
          firstName: _nullIfBlank(_dlFirstNameController.text),
          middleName: _nullIfBlank(_dlMiddleNameController.text),
          lastName: _nullIfBlank(_dlLastNameController.text),
          dateOfBirth: _nullIfBlank(_dlDobController.text),
          licenseNumber: _nullIfEmpty(_dlNumberController.text),
          issuingCountry: _nullIfBlank(_dlCountryController.text),
          issuingState: _nullIfBlank(_dlStateController.text),
          issueDate: _nullIfBlank(_dlIssueDateController.text),
          expirationDate: _nullIfBlank(_dlExpirationDateController.text),
          issuingAuthority: _nullIfBlank(_dlAuthorityController.text),
          licenseClass: _nullIfBlank(_dlClassController.text),
        ),
      CipherType.passport => PassportData(
          surname: _nullIfBlank(_passportSurnameController.text),
          givenName: _nullIfBlank(_passportGivenNameController.text),
          dateOfBirth: _nullIfBlank(_passportDobController.text),
          sex: _nullIfBlank(_passportSexController.text),
          birthPlace: _nullIfBlank(_passportBirthPlaceController.text),
          nationality: _nullIfBlank(_passportNationalityController.text),
          issuingCountry: _nullIfBlank(_passportCountryController.text),
          passportNumber: _nullIfEmpty(_passportNumberController.text),
          passportType: _nullIfBlank(_passportTypeController.text),
          nationalIdentificationNumber:
              _nullIfEmpty(_passportNationalIdController.text),
          issuingAuthority: _nullIfBlank(_passportAuthorityController.text),
          issueDate: _nullIfBlank(_passportIssueDateController.text),
          expirationDate: _nullIfBlank(_passportExpirationDateController.text),
        ),
    };
  }

  List<CustomField>? _buildValidatedCustomFields() {
    final result = <CustomField>[];
    for (final f in _customFields) {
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
          name: _nullIfBlank(f.nameController.text),
          value: f.fieldType == CustomFieldType.linked
              ? null
              : _nullIfEmpty(f.valueController.text),
          linkedId: linkedId,
        ),
      );
    }
    return List.unmodifiable(result);
  }

  Future<VaultItem?> _saveItem() async {
    final session = ref.read(sessionProvider);
    final vault = ref.read(vaultProvider);
    if (!session.isUnlocked ||
        !session.online ||
        _resolveLiveSafety(vault).safety.isBlocked ||
        _isSaving) {
      return null;
    }

    final l10n = AppLocalizations.of(context);
    final name = _nameController.text.trim();
    if (name.isEmpty) {
      setState(() => _error = l10n.editorNameRequiredError);
      return null;
    }

    final fields = _buildValidatedCustomFields();
    if (fields == null) {
      setState(() => _error = l10n.linkedIdInvalidError);
      return null;
    }

    final validFolderId =
        vault.folders.any((f) => f.id == _folderId) ? _folderId : null;

    // Pin save payload metadata (including revisionDate for optimistic concurrency)
    // to the snapshot opened in the editor so background sync never refreshes it silently.
    // Safety checks above still fail closed using the live vault state.
    final baseItem = widget.editingItem;
    final payload = NewVaultItem(
      name: name,
      notes: _nullIfEmpty(_notesController.text),
      folderId: validFolderId,
      organizationId: baseItem?.organizationId,
      collectionIds: baseItem?.collectionIds ?? const [],
      favorite: _favorite,
      reprompt: _reprompt.clamp(0, 1),
      revisionDate: baseItem?.revisionDate,
      fields: fields,
      data: _buildPayload(),
    );

    setState(() {
      _isSaving = true;
      _error = null;
    });

    try {
      final notifier = ref.read(vaultProvider.notifier);
      final saved = baseItem == null
          ? await notifier.createItem(payload)
          : await notifier.updateItem(baseItem.id, payload);
      if (!mounted || !ref.read(sessionProvider).isUnlocked) return null;
      _isDirty = false;
      setState(() => _isSaving = false);
      return saved;
    } on FreshWardenException catch (e) {
      if (!mounted || !ref.read(sessionProvider).isUnlocked) return null;
      setState(() {
        _isSaving = false;
        _error = e.code == FreshWardenErrorCode.downgradeConfirmationRequired
            ? l10n.editorDowngradeConfirmError
            : e.message;
      });
      return null;
    }
  }

  Future<void> _handleSave() async {
    final saved = await _saveItem();
    if (saved != null && mounted) {
      widget.onSaved(saved);
    }
  }

  /// Prompts the user to discard unsaved edits if the editor is currently dirty.
  ///
  /// Returns `true` when there are no unsaved edits or the user confirmed
  /// discard, and `false` while saving or when the user chooses to keep editing.
  Future<bool> confirmDiscardChanges() async {
    if (_isSaving) return false;
    if (!_isDirty) return true;
    final l10n = AppLocalizations.of(context);
    final discard = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        key: const Key('editor_discard_confirm_dialog'),
        title: Text(l10n.discardChangesTitle),
        content: Text(l10n.discardChangesBody),
        actions: [
          TextButton(
            key: const Key('editor_discard_keep_button'),
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(l10n.keepEditingAction),
          ),
          FilledButton(
            key: const Key('editor_discard_confirm_button'),
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(dialogContext).colorScheme.error,
              foregroundColor: Theme.of(dialogContext).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(l10n.discardAction),
          ),
        ],
      ),
    );
    if (discard == true && mounted) {
      setState(() => _isDirty = false);
      return true;
    }
    return false;
  }

  Future<void> _confirmDiscardAndCancel() async {
    if (await confirmDiscardChanges() && mounted) {
      widget.onCancel();
    }
  }

  Future<void> _handleMoveToOrg(VaultItem existing) async {
    VaultItem target = existing;
    if (_isDirty) {
      final l10n = AppLocalizations.of(context);
      final choice = await showDialog<String>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          key: const Key('editor_unsaved_move_dialog'),
          title: Text(l10n.unsavedEditsMoveToOrgTitle),
          content: Text(l10n.unsavedEditsMoveToOrgBody),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop('cancel'),
              child: Text(l10n.cancel),
            ),
            OutlinedButton(
              key: const Key('editor_move_discard_button'),
              onPressed: () => Navigator.of(dialogContext).pop('discard'),
              child: Text(l10n.discardAndMoveAction),
            ),
            FilledButton(
              key: const Key('editor_move_save_button'),
              onPressed: () => Navigator.of(dialogContext).pop('save'),
              child: Text(l10n.saveAndMoveAction),
            ),
          ],
        ),
      );
      if (!mounted || choice == null || choice == 'cancel') return;
      if (choice == 'save') {
        final saved = await _saveItem();
        if (saved == null || !mounted) return;
        target = saved;
      }
      // When choice == 'discard', keep _isDirty true until MoveToOrgDialog
      // actually succeeds so cancelling the dialog preserves dirty protection.
    }
    if (!mounted) return;
    VaultItem? movedViaCallback;
    final moved = await showDialog<VaultItem>(
      context: context,
      builder: (_) => MoveToOrgDialog(
        item: target,
        onMoved: (result) => movedViaCallback = result,
      ),
    );
    final effectiveMoved = moved ?? movedViaCallback;
    if (effectiveMoved != null && mounted) {
      setState(() => _isDirty = false);
      widget.onSaved(effectiveMoved);
    }
  }

  void _moveCustomField(int from, int to) {
    if (to < 0 || to >= _customFields.length) return;
    setState(() {
      final moved = _customFields.removeAt(from);
      _customFields.insert(to, moved);
      _isDirty = true;
    });
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final online = ref.watch(sessionProvider.select((s) => s.online));
    final folders = ref.watch(vaultProvider.select((v) => v.folders));
    final collections = ref.watch(vaultProvider.select((v) => v.collections));
    final editingId = widget.editingItem?.id;
    final liveSelected = editingId == null
        ? null
        : ref.watch(
            vaultProvider.select(
              (v) => v.selectedItem?.id == editingId ? v.selectedItem : null,
            ),
          );
    final liveSummary = editingId == null
        ? null
        : ref.watch(
            vaultProvider.select(
              (v) => v.items.where((i) => i.id == editingId).firstOrNull,
            ),
          );
    final scheme = Theme.of(context).colorScheme;

    final resolved = _evaluateLiveSafety(
      collections: collections,
      liveSelected: liveSelected,
      liveSummary: liveSummary,
    );
    final existing = resolved.liveItem;
    final safety = resolved.safety;
    final isOffline = !online;
    final canEdit = !isOffline && !safety.isBlocked && !_isSaving;

    final validFolderId =
        folders.any((f) => f.id == _folderId) ? _folderId : null;

    return PopScope(
      canPop: !_isDirty && !_isSaving,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) {
          _confirmDiscardAndCancel();
        }
      },
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (safety.isInvalidSig)
              _GuardBanner(
                key: const Key('editor_signature_invalid_banner'),
                icon: Icons.gpp_bad_outlined,
                color: scheme.errorContainer,
                borderColor: scheme.error,
                foregroundColor: scheme.onErrorContainer,
                title: l10n.signatureInvalidBannerTitle,
                message: l10n.editorSigInvalidSaveMsg,
              ),
            if (safety.isReadOnly)
              _GuardBanner(
                key: const Key('editor_readonly_banner'),
                icon: Icons.lock_outline,
                color: scheme.secondaryContainer,
                borderColor: scheme.outlineVariant,
                foregroundColor: scheme.onSecondaryContainer,
                title: l10n.editorReadOnlyBannerTitle,
                message: l10n.editorReadOnlySaveMsg,
              ),
            if (safety.isTrashed)
              _GuardBanner(
                key: const Key('editor_trashed_banner'),
                icon: Icons.delete_outline,
                color: scheme.secondaryContainer,
                borderColor: scheme.outlineVariant,
                foregroundColor: scheme.onSecondaryContainer,
                title: l10n.editorTrashedBannerTitle,
                message: l10n.editorTrashedSaveMsg,
              ),
            if (safety.isPasswordsHidden)
              _GuardBanner(
                key: const Key('editor_hide_passwords_banner'),
                icon: Icons.visibility_off_outlined,
                color: scheme.tertiaryContainer,
                borderColor: scheme.outlineVariant,
                foregroundColor: scheme.onTertiaryContainer,
                title: l10n.editorHidePasswordsTitle,
                message: l10n.editorHidePasswordsMsg,
              ),
            if (isOffline)
              _GuardBanner(
                key: const Key('editor_offline_banner'),
                icon: Icons.cloud_off_outlined,
                color: scheme.tertiaryContainer,
                borderColor: scheme.outlineVariant,
                foregroundColor: scheme.onTertiaryContainer,
                title: l10n.offlineBannerTitle,
                message: l10n.editorOfflineSaveMsg,
              ),
            Row(
              children: [
                Icon(
                  cipherTypeIcon(_cipherType),
                  size: 24,
                  color: scheme.primary,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    _isEditing ? l10n.editItem : l10n.newItem,
                    style: Theme.of(context).textTheme.headlineSmall,
                  ),
                ),
                if (existing != null)
                  EncryptionProfileBadge(profile: existing.profile),
                if (existing != null &&
                    existing.organizationId == null &&
                    !existing.isTrashed) ...[
                  const SizedBox(width: 8),
                  OutlinedButton.icon(
                    key: const Key('editor_move_to_org_button'),
                    onPressed:
                        canEdit ? () => _handleMoveToOrg(existing) : null,
                    icon: const Icon(Icons.drive_file_move_outlined, size: 16),
                    label: Text(l10n.moveToOrg),
                  ),
                ],
              ],
            ),
            const SizedBox(height: 16),
            Card(
              margin: EdgeInsets.zero,
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      children: [
                        Expanded(
                          flex: 2,
                          child: InputDecorator(
                            decoration: InputDecoration(
                              labelText: l10n.itemType,
                              contentPadding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 2,
                              ),
                            ),
                            child: DropdownButtonHideUnderline(
                              child: DropdownButton<CipherType>(
                                key: const Key('editor_type_dropdown'),
                                isExpanded: true,
                                isDense: true,
                                value: _cipherType,
                                onChanged: !_isEditing && canEdit
                                    ? (value) {
                                        if (value != null) {
                                          setState(() {
                                            _cipherType = value;
                                            _isDirty = true;
                                          });
                                        }
                                      }
                                    : null,
                                items: [
                                  for (final type in CipherType.values)
                                    DropdownMenuItem<CipherType>(
                                      key: Key(
                                        'editor_type_option_${type.name}',
                                      ),
                                      value: type,
                                      child:
                                          Text(l10n.cipherTypeName(type.name)),
                                    ),
                                ],
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          flex: 3,
                          child: TextField(
                            key: const Key('editor_name_field'),
                            controller: _nameController,
                            enabled: canEdit,
                            decoration: InputDecoration(
                              labelText: l10n.nameRequired,
                            ),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 12),
                    Row(
                      children: [
                        Expanded(
                          child: InputDecorator(
                            decoration: InputDecoration(
                              labelText: l10n.folder,
                              contentPadding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 2,
                              ),
                            ),
                            child: DropdownButtonHideUnderline(
                              child: DropdownButton<String?>(
                                key: const Key('editor_folder_dropdown'),
                                isExpanded: true,
                                isDense: true,
                                value: validFolderId,
                                onChanged: canEdit
                                    ? (value) => setState(() {
                                          _folderId = value;
                                          _isDirty = true;
                                        })
                                    : null,
                                items: [
                                  DropdownMenuItem<String?>(
                                    key: const Key('editor_folder_option_none'),
                                    value: null,
                                    child: Text(l10n.noFolder),
                                  ),
                                  for (final folder in folders)
                                    DropdownMenuItem<String?>(
                                      key: Key(
                                        'editor_folder_option_${folder.id}',
                                      ),
                                      value: folder.id,
                                      child: Text(folder.name),
                                    ),
                                ],
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(width: 12),
                        Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Text(l10n.favorite),
                            Switch(
                              key: const Key('editor_favorite_switch'),
                              value: _favorite,
                              onChanged: canEdit
                                  ? (value) => setState(() {
                                        _favorite = value;
                                        _isDirty = true;
                                      })
                                  : null,
                            ),
                          ],
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 16),
            Card(
              margin: EdgeInsets.zero,
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: switch (_cipherType) {
                  CipherType.login => LoginFields(
                      usernameController: _loginUsernameController,
                      passwordController: _loginPasswordController,
                      totpController: _loginTotpController,
                      uris: _uris,
                      enabled: canEdit,
                      hidePasswords: safety.isPasswordsHidden,
                      isGeneratingPassword: _isGeneratingPassword,
                      isScanningQr: _isScanningQr,
                      passkeyCount: _preservedPasskeys.length,
                      onAddUri: () => setState(() {
                        final added = LoginUriDraft();
                        _attachUriListeners(added);
                        _uris.add(added);
                        _isDirty = true;
                      }),
                      onRemoveUri: (index) {
                        setState(() {
                          final removed = _uris.removeAt(index);
                          _detachUriListeners(removed);
                          _isDirty = true;
                          WidgetsBinding.instance.addPostFrameCallback(
                            (_) => removed.dispose(),
                          );
                        });
                      },
                      onUriMatchTypeChanged: (index, matchType) {
                        setState(() {
                          _uris[index].matchType = matchType;
                          _isDirty = true;
                        });
                      },
                      onGeneratePassword: _generatePassword,
                      onScanQr: _scanQr,
                    ),
                  CipherType.card => CardFields(
                      cardholderNameController: _cardHolderController,
                      brandController: _cardBrandController,
                      numberController: _cardNumberController,
                      expMonthController: _cardExpMonthController,
                      expYearController: _cardExpYearController,
                      codeController: _cardCodeController,
                      enabled: canEdit,
                      hidePasswords: safety.isPasswordsHidden,
                    ),
                  CipherType.identity => IdentityFields(
                      titleController: _idTitleController,
                      firstNameController: _idFirstNameController,
                      middleNameController: _idMiddleNameController,
                      lastNameController: _idLastNameController,
                      usernameController: _idUsernameController,
                      companyController: _idCompanyController,
                      emailController: _idEmailController,
                      phoneController: _idPhoneController,
                      address1Controller: _idAddress1Controller,
                      address2Controller: _idAddress2Controller,
                      address3Controller: _idAddress3Controller,
                      cityController: _idCityController,
                      stateController: _idStateController,
                      postalCodeController: _idPostalCodeController,
                      countryController: _idCountryController,
                      ssnController: _idSsnController,
                      passportNumberController: _idPassportController,
                      licenseNumberController: _idLicenseController,
                      enabled: canEdit,
                      hidePasswords: safety.isPasswordsHidden,
                    ),
                  CipherType.secureNote => Text(
                      l10n.editorSecureNoteInfo,
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: scheme.onSurfaceVariant,
                          ),
                    ),
                  CipherType.sshKey => SshKeyFields(
                      publicKeyController: _sshPublicKeyController,
                      privateKeyController: _sshPrivateKeyController,
                      fingerprintController: _sshFingerprintController,
                      enabled: canEdit,
                      hidePasswords: safety.isPasswordsHidden,
                    ),
                  CipherType.bankAccount => BankAccountFields(
                      bankNameController: _bankNameController,
                      nameOnAccountController: _bankHolderController,
                      accountTypeController: _bankTypeController,
                      accountNumberController: _bankAccountNumberController,
                      routingNumberController: _bankRoutingNumberController,
                      branchNumberController: _bankBranchNumberController,
                      pinController: _bankPinController,
                      swiftCodeController: _bankSwiftController,
                      ibanController: _bankIbanController,
                      bankContactPhoneController: _bankPhoneController,
                      enabled: canEdit,
                      hidePasswords: safety.isPasswordsHidden,
                    ),
                  CipherType.driversLicense => DriversLicenseFields(
                      firstNameController: _dlFirstNameController,
                      middleNameController: _dlMiddleNameController,
                      lastNameController: _dlLastNameController,
                      dateOfBirthController: _dlDobController,
                      licenseNumberController: _dlNumberController,
                      issuingCountryController: _dlCountryController,
                      issuingStateController: _dlStateController,
                      issueDateController: _dlIssueDateController,
                      expirationDateController: _dlExpirationDateController,
                      issuingAuthorityController: _dlAuthorityController,
                      licenseClassController: _dlClassController,
                      enabled: canEdit,
                      hidePasswords: safety.isPasswordsHidden,
                    ),
                  CipherType.passport => PassportFields(
                      surnameController: _passportSurnameController,
                      givenNameController: _passportGivenNameController,
                      dateOfBirthController: _passportDobController,
                      sexController: _passportSexController,
                      birthPlaceController: _passportBirthPlaceController,
                      nationalityController: _passportNationalityController,
                      issuingCountryController: _passportCountryController,
                      passportNumberController: _passportNumberController,
                      passportTypeController: _passportTypeController,
                      nationalIdController: _passportNationalIdController,
                      issuingAuthorityController: _passportAuthorityController,
                      issueDateController: _passportIssueDateController,
                      expirationDateController:
                          _passportExpirationDateController,
                      enabled: canEdit,
                      hidePasswords: safety.isPasswordsHidden,
                    ),
                },
              ),
            ),
            const SizedBox(height: 16),
            Card(
              margin: EdgeInsets.zero,
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: TextField(
                  key: const Key('editor_notes_field'),
                  controller: _notesController,
                  enabled: canEdit,
                  minLines: 3,
                  maxLines: 8,
                  decoration: InputDecoration(
                    labelText: l10n.notes,
                    alignLabelWithHint: true,
                  ),
                ),
              ),
            ),
            const SizedBox(height: 16),
            CustomFieldsSection(
              fields: _customFields,
              canEdit: canEdit,
              hidePasswords: safety.isPasswordsHidden,
              onAddField: () {
                setState(() {
                  final added = CustomFieldDraft(
                    fieldType: CustomFieldType.text,
                  );
                  _attachCustomFieldListeners(added);
                  _customFields.add(added);
                  _isDirty = true;
                });
              },
              onFieldTypeChanged: (index, value) {
                setState(() {
                  final field = _customFields[index];
                  field.fieldType = value;
                  if (value == CustomFieldType.boolean &&
                      field.valueController.text != 'true' &&
                      field.valueController.text != 'false') {
                    field.valueController.text = 'false';
                  }
                  _isDirty = true;
                });
              },
              onBooleanChanged: (index, value) {
                setState(() {
                  _customFields[index].valueController.text =
                      value ? 'true' : 'false';
                });
              },
              onToggleReveal: (index) {
                if (safety.isPasswordsHidden) return;
                setState(() {
                  _customFields[index].revealed =
                      !_customFields[index].revealed;
                });
              },
              onMoveField: _moveCustomField,
              onRemoveField: (index) {
                setState(() {
                  final removed = _customFields.removeAt(index);
                  _detachCustomFieldListeners(removed);
                  _isDirty = true;
                  WidgetsBinding.instance.addPostFrameCallback(
                    (_) => removed.dispose(),
                  );
                });
              },
            ),
            const SizedBox(height: 16),
            if (existing != null)
              AttachmentsSection(
                item: existing,
                canUpload: canEdit && !safety.isTrashed,
                pickAttachmentFile: widget.pickAttachmentFile,
                saveAttachmentFile: widget.saveAttachmentFile,
              )
            else
              Card(
                margin: EdgeInsets.zero,
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Text(
                    l10n.saveItemFirstForAttachments,
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                  ),
                ),
              ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              Text(
                _error!,
                key: const Key('editor_error_text'),
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: scheme.error,
                      fontWeight: FontWeight.w600,
                    ),
              ),
            ],
            const SizedBox(height: 20),
            Row(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                TextButton(
                  key: const Key('editor_cancel_button'),
                  onPressed: _isSaving ? null : _confirmDiscardAndCancel,
                  child: Text(l10n.cancel),
                ),
                const SizedBox(width: 8),
                FilledButton.icon(
                  key: const Key('editor_save_button'),
                  onPressed: canEdit ? _handleSave : null,
                  icon: const Icon(Icons.save_outlined, size: 16),
                  label: Text(_isEditing ? l10n.saveChanges : l10n.createItem),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _GuardBanner extends StatelessWidget {
  const _GuardBanner({
    super.key,
    required this.icon,
    required this.color,
    required this.borderColor,
    required this.foregroundColor,
    required this.title,
    required this.message,
  });

  final IconData icon;
  final Color color;
  final Color borderColor;
  final Color foregroundColor;
  final String title;
  final String message;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(12),
      margin: const EdgeInsets.only(bottom: 16),
      decoration: BoxDecoration(
        color: color,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: borderColor),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, color: foregroundColor, size: 22),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: Theme.of(context).textTheme.titleSmall?.copyWith(
                        color: foregroundColor,
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 4),
                Text(
                  message,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: foregroundColor,
                      ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
