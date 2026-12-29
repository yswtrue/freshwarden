import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../state/providers.dart';
import '../../state/vault_notifier.dart';
import '../mobile/mobile_platform_channel.dart';
import '../mobile/mobile_qr_scanner_sheet.dart';
import 'attachments_section.dart';
import 'custom_fields_section.dart';
import 'desktop_edit_draft.dart';
import 'item_editor_draft_helpers.dart';
import 'item_editor_metadata_section.dart';
import 'item_editor_payload_builder.dart';
import 'item_editor_type_fields_card.dart';
import 'login_fields.dart';
import 'move_to_org_dialog.dart';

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
        item != null ? overlayDraftData(item, draft) : draft?.data;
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
        ? mergeDraftFields(item.fields, draft?.fields ?? const [])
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
      CipherType.login => buildLoginPayload(
          username: _loginUsernameController.text,
          password: _loginPasswordController.text,
          totp: _loginTotpController.text,
          uris: _uris,
          fido2Credentials: _preservedPasskeys,
        ),
      CipherType.card => buildCardPayload(
          cardholderName: _cardHolderController.text,
          brand: _cardBrandController.text,
          number: _cardNumberController.text,
          expMonth: _cardExpMonthController.text,
          expYear: _cardExpYearController.text,
          code: _cardCodeController.text,
        ),
      CipherType.identity => buildIdentityPayload(
          title: _idTitleController.text,
          firstName: _idFirstNameController.text,
          middleName: _idMiddleNameController.text,
          lastName: _idLastNameController.text,
          username: _idUsernameController.text,
          company: _idCompanyController.text,
          email: _idEmailController.text,
          phone: _idPhoneController.text,
          address1: _idAddress1Controller.text,
          address2: _idAddress2Controller.text,
          address3: _idAddress3Controller.text,
          city: _idCityController.text,
          state: _idStateController.text,
          postalCode: _idPostalCodeController.text,
          country: _idCountryController.text,
          ssn: _idSsnController.text,
          passportNumber: _idPassportController.text,
          licenseNumber: _idLicenseController.text,
        ),
      CipherType.secureNote => SecureNoteData(noteType: _secureNoteType),
      CipherType.sshKey => buildSshKeyPayload(
          publicKey: _sshPublicKeyController.text,
          privateKey: _sshPrivateKeyController.text,
          keyFingerprint: _sshFingerprintController.text,
        ),
      CipherType.bankAccount => buildBankAccountPayload(
          bankName: _bankNameController.text,
          nameOnAccount: _bankHolderController.text,
          accountType: _bankTypeController.text,
          accountNumber: _bankAccountNumberController.text,
          routingNumber: _bankRoutingNumberController.text,
          branchNumber: _bankBranchNumberController.text,
          pin: _bankPinController.text,
          swiftCode: _bankSwiftController.text,
          iban: _bankIbanController.text,
          bankContactPhone: _bankPhoneController.text,
        ),
      CipherType.driversLicense => buildDriversLicensePayload(
          firstName: _dlFirstNameController.text,
          middleName: _dlMiddleNameController.text,
          lastName: _dlLastNameController.text,
          dateOfBirth: _dlDobController.text,
          licenseNumber: _dlNumberController.text,
          issuingCountry: _dlCountryController.text,
          issuingState: _dlStateController.text,
          issueDate: _dlIssueDateController.text,
          expirationDate: _dlExpirationDateController.text,
          issuingAuthority: _dlAuthorityController.text,
          licenseClass: _dlClassController.text,
        ),
      CipherType.passport => buildPassportPayload(
          surname: _passportSurnameController.text,
          givenName: _passportGivenNameController.text,
          dateOfBirth: _passportDobController.text,
          sex: _passportSexController.text,
          birthPlace: _passportBirthPlaceController.text,
          nationality: _passportNationalityController.text,
          issuingCountry: _passportCountryController.text,
          passportNumber: _passportNumberController.text,
          passportType: _passportTypeController.text,
          nationalIdentificationNumber: _passportNationalIdController.text,
          issuingAuthority: _passportAuthorityController.text,
          issueDate: _passportIssueDateController.text,
          expirationDate: _passportExpirationDateController.text,
        ),
    };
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

    final fields = buildValidatedCustomFields(_customFields);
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
      notes: editorNullIfEmpty(_notesController.text),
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
            ItemEditorGuardBanners(safety: safety, isOffline: isOffline),
            ItemEditorHeaderRow(
              cipherType: _cipherType,
              isEditing: _isEditing,
              existing: existing,
              canEdit: canEdit,
              onMoveToOrg: _handleMoveToOrg,
            ),
            const SizedBox(height: 16),
            ItemEditorMetadataCard(
              cipherType: _cipherType,
              isEditing: _isEditing,
              canEdit: canEdit,
              nameController: _nameController,
              folders: folders,
              validFolderId: validFolderId,
              favorite: _favorite,
              onCipherTypeChanged: (value) {
                setState(() {
                  _cipherType = value;
                  _isDirty = true;
                });
              },
              onFolderChanged: (value) => setState(() {
                _folderId = value;
                _isDirty = true;
              }),
              onFavoriteChanged: (value) => setState(() {
                _favorite = value;
                _isDirty = true;
              }),
            ),
            const SizedBox(height: 16),
            ItemEditorTypeFieldsCard(
              cipherType: _cipherType,
              canEdit: canEdit,
              hidePasswords: safety.isPasswordsHidden,
              loginUsernameController: _loginUsernameController,
              loginPasswordController: _loginPasswordController,
              loginTotpController: _loginTotpController,
              uris: _uris,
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
              cardHolderController: _cardHolderController,
              cardBrandController: _cardBrandController,
              cardNumberController: _cardNumberController,
              cardExpMonthController: _cardExpMonthController,
              cardExpYearController: _cardExpYearController,
              cardCodeController: _cardCodeController,
              idTitleController: _idTitleController,
              idFirstNameController: _idFirstNameController,
              idMiddleNameController: _idMiddleNameController,
              idLastNameController: _idLastNameController,
              idUsernameController: _idUsernameController,
              idCompanyController: _idCompanyController,
              idEmailController: _idEmailController,
              idPhoneController: _idPhoneController,
              idAddress1Controller: _idAddress1Controller,
              idAddress2Controller: _idAddress2Controller,
              idAddress3Controller: _idAddress3Controller,
              idCityController: _idCityController,
              idStateController: _idStateController,
              idPostalCodeController: _idPostalCodeController,
              idCountryController: _idCountryController,
              idSsnController: _idSsnController,
              idPassportController: _idPassportController,
              idLicenseController: _idLicenseController,
              sshPublicKeyController: _sshPublicKeyController,
              sshPrivateKeyController: _sshPrivateKeyController,
              sshFingerprintController: _sshFingerprintController,
              bankNameController: _bankNameController,
              bankHolderController: _bankHolderController,
              bankTypeController: _bankTypeController,
              bankAccountNumberController: _bankAccountNumberController,
              bankRoutingNumberController: _bankRoutingNumberController,
              bankBranchNumberController: _bankBranchNumberController,
              bankPinController: _bankPinController,
              bankSwiftController: _bankSwiftController,
              bankIbanController: _bankIbanController,
              bankPhoneController: _bankPhoneController,
              dlFirstNameController: _dlFirstNameController,
              dlMiddleNameController: _dlMiddleNameController,
              dlLastNameController: _dlLastNameController,
              dlDobController: _dlDobController,
              dlNumberController: _dlNumberController,
              dlCountryController: _dlCountryController,
              dlStateController: _dlStateController,
              dlIssueDateController: _dlIssueDateController,
              dlExpirationDateController: _dlExpirationDateController,
              dlAuthorityController: _dlAuthorityController,
              dlClassController: _dlClassController,
              passportSurnameController: _passportSurnameController,
              passportGivenNameController: _passportGivenNameController,
              passportDobController: _passportDobController,
              passportSexController: _passportSexController,
              passportBirthPlaceController: _passportBirthPlaceController,
              passportNationalityController: _passportNationalityController,
              passportCountryController: _passportCountryController,
              passportNumberController: _passportNumberController,
              passportTypeController: _passportTypeController,
              passportNationalIdController: _passportNationalIdController,
              passportAuthorityController: _passportAuthorityController,
              passportIssueDateController: _passportIssueDateController,
              passportExpirationDateController:
                  _passportExpirationDateController,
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
            ItemEditorAttachmentsOrPlaceholder(
              existing: existing,
              canUpload: canEdit && !safety.isTrashed,
              pickAttachmentFile: widget.pickAttachmentFile,
              saveAttachmentFile: widget.saveAttachmentFile,
            ),
            ItemEditorActionBar(
              error: _error,
              isSaving: _isSaving,
              canEdit: canEdit,
              isEditing: _isEditing,
              onCancel: _confirmDiscardAndCancel,
              onSave: _handleSave,
            ),
          ],
        ),
      ),
    );
  }
}
