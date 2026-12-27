import Foundation

/// Errors mapped directly from `FwFfiResult` in `freshwarden_ffi.h` and Swift boundary checks.
enum FwFfiError: Error, LocalizedError, Equatable {
    case locked
    case invalidArg(String? = nil)
    case notFound
    case signatureInvalid
    case storageError
    case internalError(String? = nil)
    case invalidUTF8
    case decodingFailed(String)

    init(status: FwFfiResult) {
        switch status {
        case FW_FFI_LOCKED:
            self = .locked
        case FW_FFI_INVALID_ARG:
            self = .invalidArg()
        case FW_FFI_NOT_FOUND:
            self = .notFound
        case FW_FFI_SIGNATURE_INVALID:
            self = .signatureInvalid
        case FW_FFI_STORAGE_ERROR:
            self = .storageError
        case FW_FFI_INTERNAL_ERROR:
            self = .internalError()
        default:
            self = .internalError("unexpected FwFfiResult rawValue=\(status.rawValue)")
        }
    }

    var errorDescription: String? {
        switch self {
        case .locked:
            return "Vault session is locked."
        case .invalidArg(let detail):
            return detail ?? "Invalid argument passed to fw-ffi."
        case .notFound:
            return "Requested vault record was not found."
        case .signatureInvalid:
            return "Item signature verification failed."
        case .storageError:
            return "Read-only vault storage error."
        case .internalError(let detail):
            return detail ?? "Internal fw-ffi error."
        case .invalidUTF8:
            return "fw-ffi returned invalid UTF-8 JSON."
        case .decodingFailed(let detail):
            return "Failed to decode fw-ffi JSON payload: \(detail)"
        }
    }
}

/// Mirrors `ProfileRef` in `core/crates/fw-ffi/src/lib.rs`.
enum FfiEncryptionProfile: Decodable, Equatable {
    case v1
    case v2
    case unknown(String)

    private enum CodingKeys: String, CodingKey {
        case unknown
    }

    init(from decoder: Decoder) throws {
        if let single = try? decoder.singleValueContainer(),
           let tag = try? single.decode(String.self) {
            switch tag {
            case "v1":
                self = .v1
            case "v2":
                self = .v2
            default:
                self = .unknown(tag)
            }
            return
        }
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self = .unknown(try container.decode(String.self, forKey: .unknown))
    }
}

/// Mirrors `SignatureRef` in `core/crates/fw-ffi/src/lib.rs`.
enum FfiSignatureStatus: Decodable, Equatable {
    case verified
    case missing
    case invalid(reason: String)

    private enum CodingKeys: String, CodingKey {
        case status
        case reason
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let status = try container.decode(String.self, forKey: .status)
        switch status {
        case "verified":
            self = .verified
        case "missing":
            self = .missing
        case "invalid":
            self = .invalid(reason: try container.decode(String.self, forKey: .reason))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .status,
                in: container,
                debugDescription: "Unknown signature status: \(status)"
            )
        }
    }

    var isInvalid: Bool {
        if case .invalid = self { return true }
        return false
    }
}

/// Mirrors `SessionStatusPayload` in `core/crates/fw-ffi/src/lib.rs`.
struct FfiSessionStatus: Decodable, Equatable {
    let unlocked: Bool
    let readOnly: Bool
    let accountId: String?
    let itemCount: Int
    let profile: FfiEncryptionProfile?

    enum CodingKeys: String, CodingKey {
        case unlocked
        case readOnly = "read_only"
        case accountId = "account_id"
        case itemCount = "item_count"
        case profile
    }
}

/// Mirrors `SummaryPayload` in `core/crates/fw-ffi/src/lib.rs`.
struct FfiItemSummary: Decodable, Equatable {
    let id: String
    let cipherType: UInt8
    let name: String
    let subtitle: String?
    let uris: [String]
    let folderId: String?
    let organizationId: String?
    let collectionIds: [String]
    let favorite: Bool
    let revisionDate: String?
    let deletedDate: String?
    let lastUsedUtc: Int64?
    let hasTotp: Bool
    let hasPasskey: Bool
    let profile: FfiEncryptionProfile
    let signature: FfiSignatureStatus

    enum CodingKeys: String, CodingKey {
        case id
        case cipherType = "cipher_type"
        case name
        case subtitle
        case uris
        case folderId = "folder_id"
        case organizationId = "organization_id"
        case collectionIds = "collection_ids"
        case favorite
        case revisionDate = "revision_date"
        case deletedDate = "deleted_date"
        case lastUsedUtc = "last_used_utc"
        case hasTotp = "has_totp"
        case hasPasskey = "has_passkey"
        case profile
        case signature
    }
}

/// Mirrors `LoginUriPayload` in `core/crates/fw-ffi/src/lib.rs`.
struct FfiLoginUri: Decodable, Equatable {
    let uri: String
    let matchType: UInt8?

    enum CodingKeys: String, CodingKey {
        case uri
        case matchType = "match_type"
    }
}

/// Public passkey metadata; mirrors `Fido2MetadataPayload` (no private key).
struct FfiFido2Metadata: Decodable, Equatable {
    let credentialId: String
    let keyType: String
    let keyAlgorithm: String
    let keyCurve: String
    let rpId: String
    let rpName: String?
    let userHandle: String
    let userName: String?
    let userDisplayName: String?
    let counter: UInt32
    let discoverable: Bool
    let creationDate: String

    enum CodingKeys: String, CodingKey {
        case credentialId = "credential_id"
        case keyType = "key_type"
        case keyAlgorithm = "key_algorithm"
        case keyCurve = "key_curve"
        case rpId = "rp_id"
        case rpName = "rp_name"
        case userHandle = "user_handle"
        case userName = "user_name"
        case userDisplayName = "user_display_name"
        case counter
        case discoverable
        case creationDate = "creation_date"
    }
}

/// Mirrors `PasskeySummaryPayload` in `core/crates/fw-ffi/src/lib.rs`.
struct FfiPasskeySummary: Decodable, Equatable {
    let credentialId: String
    let rpId: String
    let rpName: String?
    let userName: String?
    let userDisplayName: String?
    let itemId: String?
    let itemName: String?
    let creationDate: String

    enum CodingKeys: String, CodingKey {
        case credentialId = "credential_id"
        case rpId = "rp_id"
        case rpName = "rp_name"
        case userName = "user_name"
        case userDisplayName = "user_display_name"
        case itemId = "item_id"
        case itemName = "item_name"
        case creationDate = "creation_date"
    }

    var credentialIdBytes: Data? { Data(base64URLEncoded: credentialId) }
}

/// Mirrors `CustomFieldPayload` in `core/crates/fw-ffi/src/lib.rs`.
struct FfiCustomField: Decodable, Equatable {
    let fieldType: UInt8
    let name: String?
    let value: String?
    let linkedId: UInt32?

    enum CodingKeys: String, CodingKey {
        case fieldType = "field_type"
        case name
        case value
        case linkedId = "linked_id"
    }
}

/// Attachment metadata; mirrors `AttachmentPayload` (no decryption key).
struct FfiAttachment: Decodable, Equatable {
    let id: String
    let fileName: String
    let size: UInt64?
    let profile: FfiEncryptionProfile

    enum CodingKeys: String, CodingKey {
        case id
        case fileName = "file_name"
        case size
        case profile
    }
}

/// Mirrors `CredentialDataPayload` in `core/crates/fw-ffi/src/lib.rs`.
enum FfiCredentialData: Decodable, Equatable {
    case login(
        username: String?,
        password: String?,
        totp: String?,
        uris: [FfiLoginUri],
        fido2Credentials: [FfiFido2Metadata]
    )
    case secureNote(noteType: UInt8)
    case card(
        cardholderName: String?,
        brand: String?,
        number: String?,
        expMonth: String?,
        expYear: String?,
        code: String?
    )
    case identity(
        title: String?,
        firstName: String?,
        middleName: String?,
        lastName: String?,
        address1: String?,
        address2: String?,
        address3: String?,
        city: String?,
        state: String?,
        postalCode: String?,
        country: String?,
        company: String?,
        email: String?,
        phone: String?,
        ssn: String?,
        username: String?,
        passportNumber: String?,
        licenseNumber: String?
    )
    case sshKey(publicKey: String?, keyFingerprint: String?)
    case bankAccount(
        bankName: String?,
        nameOnAccount: String?,
        accountType: String?,
        accountNumber: String?,
        routingNumber: String?,
        branchNumber: String?,
        pin: String?,
        swiftCode: String?,
        iban: String?,
        bankContactPhone: String?
    )
    case driversLicense(
        firstName: String?,
        middleName: String?,
        lastName: String?,
        dateOfBirth: String?,
        licenseNumber: String?,
        issuingCountry: String?,
        issuingState: String?,
        issueDate: String?,
        expirationDate: String?,
        issuingAuthority: String?,
        licenseClass: String?
    )
    case passport(
        surname: String?,
        givenName: String?,
        dateOfBirth: String?,
        sex: String?,
        birthPlace: String?,
        nationality: String?,
        issuingCountry: String?,
        passportNumber: String?,
        passportType: String?,
        nationalIdentificationNumber: String?,
        issuingAuthority: String?,
        issueDate: String?,
        expirationDate: String?
    )
    case unsupported(String)

    private enum CodingKeys: String, CodingKey {
        case type
        case username
        case password
        case totp
        case uris
        case fido2Credentials = "fido2_credentials"
        case noteType = "note_type"
        case cardholderName = "cardholder_name"
        case brand
        case number
        case expMonth = "exp_month"
        case expYear = "exp_year"
        case code
        case title
        case firstName = "first_name"
        case middleName = "middle_name"
        case lastName = "last_name"
        case address1
        case address2
        case address3
        case city
        case state
        case postalCode = "postal_code"
        case country
        case company
        case email
        case phone
        case ssn
        case passportNumber = "passport_number"
        case licenseNumber = "license_number"
        case publicKey = "public_key"
        case keyFingerprint = "key_fingerprint"
        case bankName = "bank_name"
        case nameOnAccount = "name_on_account"
        case accountType = "account_type"
        case accountNumber = "account_number"
        case routingNumber = "routing_number"
        case branchNumber = "branch_number"
        case pin
        case swiftCode = "swift_code"
        case iban
        case bankContactPhone = "bank_contact_phone"
        case dateOfBirth = "date_of_birth"
        case issuingCountry = "issuing_country"
        case issuingState = "issuing_state"
        case issueDate = "issue_date"
        case expirationDate = "expiration_date"
        case issuingAuthority = "issuing_authority"
        case licenseClass = "license_class"
        case surname
        case givenName = "given_name"
        case sex
        case birthPlace = "birth_place"
        case nationality
        case passportType = "passport_type"
        case nationalIdentificationNumber = "national_identification_number"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .type)
        switch kind {
        case "login":
            self = .login(
                username: try c.decodeIfPresent(String.self, forKey: .username),
                password: try c.decodeIfPresent(String.self, forKey: .password),
                totp: try c.decodeIfPresent(String.self, forKey: .totp),
                uris: try c.decode([FfiLoginUri].self, forKey: .uris),
                fido2Credentials: try c.decode([FfiFido2Metadata].self, forKey: .fido2Credentials)
            )
        case "secure_note":
            self = .secureNote(noteType: try c.decode(UInt8.self, forKey: .noteType))
        case "card":
            self = .card(
                cardholderName: try c.decodeIfPresent(String.self, forKey: .cardholderName),
                brand: try c.decodeIfPresent(String.self, forKey: .brand),
                number: try c.decodeIfPresent(String.self, forKey: .number),
                expMonth: try c.decodeIfPresent(String.self, forKey: .expMonth),
                expYear: try c.decodeIfPresent(String.self, forKey: .expYear),
                code: try c.decodeIfPresent(String.self, forKey: .code)
            )
        case "identity":
            self = .identity(
                title: try c.decodeIfPresent(String.self, forKey: .title),
                firstName: try c.decodeIfPresent(String.self, forKey: .firstName),
                middleName: try c.decodeIfPresent(String.self, forKey: .middleName),
                lastName: try c.decodeIfPresent(String.self, forKey: .lastName),
                address1: try c.decodeIfPresent(String.self, forKey: .address1),
                address2: try c.decodeIfPresent(String.self, forKey: .address2),
                address3: try c.decodeIfPresent(String.self, forKey: .address3),
                city: try c.decodeIfPresent(String.self, forKey: .city),
                state: try c.decodeIfPresent(String.self, forKey: .state),
                postalCode: try c.decodeIfPresent(String.self, forKey: .postalCode),
                country: try c.decodeIfPresent(String.self, forKey: .country),
                company: try c.decodeIfPresent(String.self, forKey: .company),
                email: try c.decodeIfPresent(String.self, forKey: .email),
                phone: try c.decodeIfPresent(String.self, forKey: .phone),
                ssn: try c.decodeIfPresent(String.self, forKey: .ssn),
                username: try c.decodeIfPresent(String.self, forKey: .username),
                passportNumber: try c.decodeIfPresent(String.self, forKey: .passportNumber),
                licenseNumber: try c.decodeIfPresent(String.self, forKey: .licenseNumber)
            )
        case "ssh_key":
            self = .sshKey(
                publicKey: try c.decodeIfPresent(String.self, forKey: .publicKey),
                keyFingerprint: try c.decodeIfPresent(String.self, forKey: .keyFingerprint)
            )
        case "bank_account":
            self = .bankAccount(
                bankName: try c.decodeIfPresent(String.self, forKey: .bankName),
                nameOnAccount: try c.decodeIfPresent(String.self, forKey: .nameOnAccount),
                accountType: try c.decodeIfPresent(String.self, forKey: .accountType),
                accountNumber: try c.decodeIfPresent(String.self, forKey: .accountNumber),
                routingNumber: try c.decodeIfPresent(String.self, forKey: .routingNumber),
                branchNumber: try c.decodeIfPresent(String.self, forKey: .branchNumber),
                pin: try c.decodeIfPresent(String.self, forKey: .pin),
                swiftCode: try c.decodeIfPresent(String.self, forKey: .swiftCode),
                iban: try c.decodeIfPresent(String.self, forKey: .iban),
                bankContactPhone: try c.decodeIfPresent(String.self, forKey: .bankContactPhone)
            )
        case "drivers_license":
            self = .driversLicense(
                firstName: try c.decodeIfPresent(String.self, forKey: .firstName),
                middleName: try c.decodeIfPresent(String.self, forKey: .middleName),
                lastName: try c.decodeIfPresent(String.self, forKey: .lastName),
                dateOfBirth: try c.decodeIfPresent(String.self, forKey: .dateOfBirth),
                licenseNumber: try c.decodeIfPresent(String.self, forKey: .licenseNumber),
                issuingCountry: try c.decodeIfPresent(String.self, forKey: .issuingCountry),
                issuingState: try c.decodeIfPresent(String.self, forKey: .issuingState),
                issueDate: try c.decodeIfPresent(String.self, forKey: .issueDate),
                expirationDate: try c.decodeIfPresent(String.self, forKey: .expirationDate),
                issuingAuthority: try c.decodeIfPresent(String.self, forKey: .issuingAuthority),
                licenseClass: try c.decodeIfPresent(String.self, forKey: .licenseClass)
            )
        case "passport":
            self = .passport(
                surname: try c.decodeIfPresent(String.self, forKey: .surname),
                givenName: try c.decodeIfPresent(String.self, forKey: .givenName),
                dateOfBirth: try c.decodeIfPresent(String.self, forKey: .dateOfBirth),
                sex: try c.decodeIfPresent(String.self, forKey: .sex),
                birthPlace: try c.decodeIfPresent(String.self, forKey: .birthPlace),
                nationality: try c.decodeIfPresent(String.self, forKey: .nationality),
                issuingCountry: try c.decodeIfPresent(String.self, forKey: .issuingCountry),
                passportNumber: try c.decodeIfPresent(String.self, forKey: .passportNumber),
                passportType: try c.decodeIfPresent(String.self, forKey: .passportType),
                nationalIdentificationNumber: try c.decodeIfPresent(String.self, forKey: .nationalIdentificationNumber),
                issuingAuthority: try c.decodeIfPresent(String.self, forKey: .issuingAuthority),
                issueDate: try c.decodeIfPresent(String.self, forKey: .issueDate),
                expirationDate: try c.decodeIfPresent(String.self, forKey: .expirationDate)
            )
        default:
            self = .unsupported(kind)
        }
    }
}

/// Mirrors `CredentialPayload` in `core/crates/fw-ffi/src/lib.rs`.
struct FfiCredential: Decodable, Equatable {
    let id: String
    let cipherType: UInt8
    let name: String
    let notes: String?
    let folderId: String?
    let organizationId: String?
    let collectionIds: [String]
    let favorite: Bool
    let reprompt: UInt8
    let revisionDate: String?
    let deletedDate: String?
    let fields: [FfiCustomField]
    let attachments: [FfiAttachment]
    let data: FfiCredentialData
    let profile: FfiEncryptionProfile
    let signature: FfiSignatureStatus

    enum CodingKeys: String, CodingKey {
        case id
        case cipherType = "cipher_type"
        case name
        case notes
        case folderId = "folder_id"
        case organizationId = "organization_id"
        case collectionIds = "collection_ids"
        case favorite
        case reprompt
        case revisionDate = "revision_date"
        case deletedDate = "deleted_date"
        case fields
        case attachments
        case data
        case profile
        case signature
    }
}

/// User verification level accepted by `fw_ffi_passkey_assert*`.
enum FfiUserVerification: String, Encodable {
    case required
    case preferred
    case discouraged
}

/// Mirrors `PasskeyAssertionRequestDto` (`#[serde(deny_unknown_fields)]`) in `fw-ffi/src/lib.rs`.
struct FfiPasskeyAssertionRequest: Encodable {
    let rpId: String
    /// Base64url-encoded challenge without padding (`URL_SAFE_NO_PAD`).
    let challenge: String
    let origin: String
    let credentialId: String?
    let userVerification: FfiUserVerification?
    let uvVerified: Bool

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case challenge
        case origin
        case credentialId = "credential_id"
        case userVerification = "user_verification"
        case uvVerified = "uv_verified"
    }

    init(
        rpId: String,
        challenge: Data,
        origin: String,
        credentialId: String? = nil,
        userVerification: FfiUserVerification? = nil,
        uvVerified: Bool
    ) {
        self.rpId = rpId
        self.challenge = challenge.base64URLEncodedString()
        self.origin = origin
        self.credentialId = credentialId
        self.userVerification = userVerification
        self.uvVerified = uvVerified
    }
}

/// Mirrors `PasskeyAssertionHashRequestDto` (`#[serde(deny_unknown_fields)]`) in `fw-ffi/src/lib.rs`.
struct FfiPasskeyAssertionHashRequest: Encodable {
    let rpId: String
    /// Base64url-encoded 32-byte SHA-256 `clientDataHash` without padding (`URL_SAFE_NO_PAD`).
    let clientDataHash: String
    let credentialId: String?
    let userVerification: FfiUserVerification?
    let uvVerified: Bool

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case clientDataHash = "client_data_hash"
        case credentialId = "credential_id"
        case userVerification = "user_verification"
        case uvVerified = "uv_verified"
    }

    init(
        rpId: String,
        clientDataHash: Data,
        credentialId: String? = nil,
        userVerification: FfiUserVerification? = nil,
        uvVerified: Bool
    ) {
        self.rpId = rpId
        self.clientDataHash = clientDataHash.base64URLEncodedString()
        self.credentialId = credentialId
        self.userVerification = userVerification
        self.uvVerified = uvVerified
    }
}

/// Mirrors `PasskeyAssertionPayload` in `core/crates/fw-ffi/src/lib.rs`.
/// All binary fields are base64url-encoded without padding (`URL_SAFE_NO_PAD`).
struct FfiPasskeyAssertionResponse: Decodable, Equatable {
    let credentialId: String
    let userHandle: String
    let authenticatorData: String
    let clientDataJson: String
    let signature: String
    let publicKeySec1: String

    enum CodingKeys: String, CodingKey {
        case credentialId = "credential_id"
        case userHandle = "user_handle"
        case authenticatorData = "authenticator_data"
        case clientDataJson = "client_data_json"
        case signature
        case publicKeySec1 = "public_key_sec1"
    }

    var credentialIdBytes: Data? { Data(base64URLEncoded: credentialId) }
    var userHandleData: Data? { Data(base64URLEncoded: userHandle) }
    var authenticatorDataBytes: Data? { Data(base64URLEncoded: authenticatorData) }
    var clientDataJSONBytes: Data? { Data(base64URLEncoded: clientDataJson) }
    var signatureBytes: Data? { Data(base64URLEncoded: signature) }
    var publicKeySEC1Bytes: Data? { Data(base64URLEncoded: publicKeySec1) }
}

extension Data {
    /// Encodes bytes using RFC 4648 base64url without `=` padding (`URL_SAFE_NO_PAD`).
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes RFC 4648 base64url without `=` padding (`URL_SAFE_NO_PAD`).
    init?(base64URLEncoded value: String) {
        var normalized = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = normalized.count % 4
        if remainder == 1 {
            return nil
        }
        if remainder > 0 {
            normalized.append(String(repeating: "=", count: 4 - remainder))
        }
        self.init(base64Encoded: normalized)
    }
}

/// Thread-safe Swift wrapper around `freshwarden_ffi.h`.
///
/// Guarantees:
/// - Opens the shared WAL SQLite mirror strictly read-only (`fw_ffi_open_readonly`).
/// - Unlocks solely from a Keychain-wrapped `UserKey` (zero Argon2id, zero network, zero writes).
/// - Always releases C strings returned by Rust with `fw_ffi_string_free`.
/// - Zeroizes transient mutable `Data` buffers it allocates (`resetBytes`).
/// - Serializes handle access via `NSLock` so `fw_ffi_lock_and_free` never races another call.
final class FwFfiBridge {
    private let lockQueue = NSLock()
    private var handle: OpaquePointer?
    private let decoder = JSONDecoder()

    /// Opens an existing WAL-mode SQLite mirror strictly in read-only mode.
    init(databasePath: String) throws {
        var rawHandle: OpaquePointer?
        let status = databasePath.withCString { pathPtr in
            fw_ffi_open_readonly(pathPtr, &rawHandle)
        }
        guard status == FW_FFI_OK, let openedHandle = rawHandle else {
            if let leakedHandle = rawHandle {
                fw_ffi_lock_and_free(leakedHandle)
            }
            throw FwFfiError(status: status)
        }
        self.handle = openedHandle
    }

    deinit {
        lockAndFree()
    }

    /// Unlocks the read-only session from a pre-unwrapped `UserKey`.
    /// Zeroizes the caller-copied temporary key buffer before returning.
    func unlock(accountId: String, userKey: Data) throws {
        var keyCopy = Data(userKey)
        defer {
            if !keyCopy.isEmpty {
                keyCopy.resetBytes(in: 0..<keyCopy.count)
            }
        }
        try unlock(accountId: accountId, mutableUserKey: &keyCopy)
    }

    /// Unlocks the read-only session and wipes `mutableUserKey` in place before returning.
    func unlock(accountId: String, mutableUserKey: inout Data) throws {
        defer {
            if !mutableUserKey.isEmpty {
                mutableUserKey.resetBytes(in: 0..<mutableUserKey.count)
            }
        }

        lockQueue.lock()
        defer { lockQueue.unlock() }
        guard let activeHandle = handle else {
            throw FwFfiError.locked
        }
        guard !accountId.isEmpty, !mutableUserKey.isEmpty else {
            throw FwFfiError.invalidArg("accountId and userKey must be non-empty.")
        }

        let status: FwFfiResult = accountId.withCString { accountPtr in
            mutableUserKey.withUnsafeBytes { rawBuf in
                let keyPtr = rawBuf.bindMemory(to: UInt8.self).baseAddress
                return fw_ffi_unlock_with_wrapped_key(
                    activeHandle,
                    accountPtr,
                    keyPtr,
                    rawBuf.count
                )
            }
        }
        guard status == FW_FFI_OK else {
            throw FwFfiError(status: status)
        }
    }

    /// Queries the current read-only session status.
    func sessionStatus() throws -> FfiSessionStatus {
        try withDecodedJSON(FfiSessionStatus.self) { activeHandle, outPtr in
            fw_ffi_session_status(activeHandle, outPtr)
        }
    }

    /// Matches active login items for `url` using Bitwarden URI match rules.
    func matchDomain(url: String) throws -> [FfiItemSummary] {
        try withDecodedJSON([FfiItemSummary].self) { activeHandle, outPtr in
            url.withCString { urlPtr in
                fw_ffi_match_domain(activeHandle, urlPtr, outPtr)
            }
        }
    }

    /// Decrypts a single active vault item (redacted of passkey/SSH private keys and attachment keys).
    func getCredential(cipherId: String) throws -> FfiCredential {
        guard !cipherId.isEmpty else {
            throw FwFfiError.invalidArg("cipherId must be non-empty.")
        }
        return try withDecodedJSON(FfiCredential.self) { activeHandle, outPtr in
            cipherId.withCString { idPtr in
                fw_ffi_get_credential(activeHandle, idPtr, outPtr)
            }
        }
    }

    /// Lists non-secret metadata for active passkeys matching `rpId` directly via `fido2_credentials[].rp_id`.
    func listPasskeys(rpId: String) throws -> [FfiPasskeySummary] {
        guard !rpId.isEmpty else {
            throw FwFfiError.invalidArg("rpId must be non-empty.")
        }
        return try withDecodedJSON([FfiPasskeySummary].self) { activeHandle, outPtr in
            rpId.withCString { rpPtr in
                fw_ffi_list_passkeys(activeHandle, rpPtr, outPtr)
            }
        }
    }

    /// Signs a WebAuthn ES256 assertion using the current `fw_ffi_passkey_assert` ABI.
    ///
    /// Security invariant: rejects `userVerification == .required` when `uvVerified == false`
    /// before crossing the FFI boundary; callers must only pass `uvVerified: true` after
    /// `LAContext.evaluatePolicy` actually succeeded.
    func passkeyAssert(request: FfiPasskeyAssertionRequest) throws -> FfiPasskeyAssertionResponse {
        if request.userVerification == .required && !request.uvVerified {
            throw FwFfiError.invalidArg("User verification required but LAContext did not verify user.")
        }

        let encoder = JSONEncoder()
        var encodedBytes = try encoder.encode(request)
        defer {
            if !encodedBytes.isEmpty {
                encodedBytes.resetBytes(in: 0..<encodedBytes.count)
            }
        }
        encodedBytes.append(0)

        return try withDecodedJSON(FfiPasskeyAssertionResponse.self) { activeHandle, outPtr in
            encodedBytes.withUnsafeBytes { rawBuf in
                let cStrPtr = rawBuf.bindMemory(to: CChar.self).baseAddress
                return fw_ffi_passkey_assert(activeHandle, cStrPtr, outPtr)
            }
        }
    }

    /// Signs a WebAuthn ES256 assertion over a host-provided 32-byte `clientDataHash`
    /// using `fw_ffi_passkey_assert_client_data_hash`.
    ///
    /// Security invariant: rejects `userVerification == .required` when `uvVerified == false`
    /// and validates that `clientDataHash` decodes to exactly 32 bytes before crossing FFI.
    func passkeyAssertClientDataHash(
        request: FfiPasskeyAssertionHashRequest
    ) throws -> FfiPasskeyAssertionResponse {
        if request.userVerification == .required && !request.uvVerified {
            throw FwFfiError.invalidArg("User verification required but LAContext did not verify user.")
        }
        guard let decodedHash = Data(base64URLEncoded: request.clientDataHash),
              decodedHash.count == 32 else {
            throw FwFfiError.invalidArg("clientDataHash must decode to exactly 32 bytes.")
        }

        let encoder = JSONEncoder()
        var encodedBytes = try encoder.encode(request)
        defer {
            if !encodedBytes.isEmpty {
                encodedBytes.resetBytes(in: 0..<encodedBytes.count)
            }
        }
        encodedBytes.append(0)

        return try withDecodedJSON(FfiPasskeyAssertionResponse.self) { activeHandle, outPtr in
            encodedBytes.withUnsafeBytes { rawBuf in
                let cStrPtr = rawBuf.bindMemory(to: CChar.self).baseAddress
                return fw_ffi_passkey_assert_client_data_hash(activeHandle, cStrPtr, outPtr)
            }
        }
    }

    /// Locks (zeroizing all in-memory keys and decrypted secrets in Rust) and frees the handle.
    func lockAndFree() {
        lockQueue.lock()
        let activeHandle = handle
        handle = nil
        lockQueue.unlock()

        if let activeHandle {
            fw_ffi_lock_and_free(activeHandle)
        }
    }

    private func withDecodedJSON<T: Decodable>(
        _ type: T.Type,
        _ invoke: (OpaquePointer, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> FwFfiResult
    ) throws -> T {
        lockQueue.lock()
        defer { lockQueue.unlock() }
        guard let activeHandle = handle else {
            throw FwFfiError.locked
        }

        var outPtr: UnsafeMutablePointer<CChar>?
        let status = invoke(activeHandle, &outPtr)
        defer {
            if let outPtr {
                fw_ffi_string_free(outPtr)
            }
        }

        guard status == FW_FFI_OK else {
            throw FwFfiError(status: status)
        }
        guard let jsonPtr = outPtr else {
            throw FwFfiError.internalError("fw-ffi returned FW_FFI_OK with NULL output pointer.")
        }

        let length = strlen(jsonPtr)
        var jsonBytes = Data(bytes: jsonPtr, count: length)
        defer {
            if !jsonBytes.isEmpty {
                jsonBytes.resetBytes(in: 0..<jsonBytes.count)
            }
        }

        do {
            return try decoder.decode(T.self, from: jsonBytes)
        } catch {
            throw FwFfiError.decodingFailed(error.localizedDescription)
        }
    }
}
