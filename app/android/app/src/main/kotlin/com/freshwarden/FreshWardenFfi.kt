package com.freshwarden

import android.util.Base64
import androidx.annotation.Keep
import org.json.JSONArray
import org.json.JSONObject
import java.io.Closeable
import java.nio.charset.StandardCharsets

/** Matches `FwFfiResult` in `core/crates/fw-ffi/include/freshwarden_ffi.h`. */
enum class FwFfiResult(val code: Int) {
    OK(0),
    LOCKED(1),
    INVALID_ARG(2),
    NOT_FOUND(3),
    SIGNATURE_INVALID(4),
    STORAGE_ERROR(5),
    INTERNAL_ERROR(6);

    companion object {
        fun fromCode(code: Int): FwFfiResult =
            entries.firstOrNull { it.code == code } ?: INTERNAL_ERROR
    }
}

class FwFfiException(
    val result: FwFfiResult,
    message: String,
) : Exception(message)

sealed class FfiSignatureStatus {
    data object Verified : FfiSignatureStatus()
    data object Missing : FfiSignatureStatus()
    data class Invalid(val reason: String) : FfiSignatureStatus()

    val isInvalid: Boolean
        get() = this is Invalid
}

data class FfiSessionStatus(
    val unlocked: Boolean,
    val readOnly: Boolean,
    val accountId: String?,
    val itemCount: Int,
    val profile: String?,
)

data class FfiItemSummary(
    val id: String,
    val cipherType: Int,
    val name: String,
    val subtitle: String?,
    val uris: List<String>,
    val folderId: String?,
    val organizationId: String?,
    val collectionIds: List<String>,
    val favorite: Boolean,
    val revisionDate: String? = null,
    val deletedDate: String?,
    val lastUsedUtc: Long? = null,
    val hasTotp: Boolean,
    val hasPasskey: Boolean,
    val profile: String,
    val signature: FfiSignatureStatus,
)

data class FfiLoginUri(
    val uri: String,
    val matchType: Int?,
)

/** Public passkey metadata (private `key_value` is never exposed by `fw-ffi`). */
data class FfiFido2Metadata(
    val credentialId: String,
    val keyType: String,
    val keyAlgorithm: String,
    val keyCurve: String,
    val rpId: String,
    val rpName: String?,
    val userHandle: String,
    val userName: String?,
    val userDisplayName: String?,
    val counter: Long,
    val discoverable: Boolean,
    val creationDate: String,
)

data class FfiCredential(
    val id: String,
    val cipherType: Int,
    val name: String,
    val notes: String?,
    val folderId: String?,
    val organizationId: String?,
    val collectionIds: List<String>,
    val favorite: Boolean,
    val reprompt: Int,
    val dataType: String,
    val username: String?,
    val password: String?,
    val totp: String?,
    val uris: List<FfiLoginUri>,
    val fido2Credentials: List<FfiFido2Metadata>,
    val profile: String,
    val signature: FfiSignatureStatus,
)

/** Non-secret passkey summary returned by `fw_ffi_list_passkeys`. */
data class FfiPasskeySummary(
    val credentialId: String,
    val rpId: String,
    val rpName: String?,
    val userName: String?,
    val userDisplayName: String?,
    val itemId: String?,
    val itemName: String?,
    val creationDate: String,
)

data class FfiPasskeyAssertionResponse(
    val credentialId: String,
    val userHandle: String,
    val authenticatorData: String,
    val clientDataJson: String,
    val signature: String,
    val publicKeySec1: String,
)

/**
 * Thread-safe Kotlin wrapper over the JNI bridge (`fw_ffi_jni.c` + `libfw_ffi.a`).
 *
 * Security invariants:
 * - Opens `vault.db` strictly read-only with zero Argon2id derivation and zero writes.
 * - Zeroizes copied `ByteArray` user-key buffers in `finally`.
 * - Rejects `user_verification == "required"` unless `uvVerified == true`.
 * - Excludes tampered-signature items in `matchDomain` and rejects them in `getCredential`.
 * - Never logs credentials, keys, tokens, or JSON payloads.
 */
@Keep
class FreshWardenFfi private constructor(
    private var handle: Long,
) : Closeable {
    private val lock = Any()

    private external fun nativeOpenReadonly(dbPathUtf8: ByteArray, outHandle: LongArray): Int
    private external fun nativeUnlockWithWrappedKey(
        handle: Long,
        accountIdUtf8: ByteArray,
        userKey: ByteArray,
    ): Int
    private external fun nativeSessionStatus(handle: Long, outJson: Array<ByteArray?>): Int
    private external fun nativeMatchDomain(
        handle: Long,
        urlUtf8: ByteArray,
        outJson: Array<ByteArray?>,
    ): Int
    private external fun nativeGetCredential(
        handle: Long,
        cipherIdUtf8: ByteArray,
        outJson: Array<ByteArray?>,
    ): Int
    private external fun nativeListPasskeys(
        handle: Long,
        rpIdUtf8: ByteArray,
        outJson: Array<ByteArray?>,
    ): Int
    private external fun nativePasskeyAssert(
        handle: Long,
        reqJsonUtf8: ByteArray,
        outJson: Array<ByteArray?>,
    ): Int
    private external fun nativePasskeyAssertClientDataHash(
        handle: Long,
        reqJsonUtf8: ByteArray,
        outJson: Array<ByteArray?>,
    ): Int
    private external fun nativeLockAndFree(handle: Long)

    fun unlockWithWrappedKey(accountId: String, userKey: ByteArray) {
        if (accountId.isEmpty() || userKey.isEmpty()) {
            throw FwFfiException(FwFfiResult.INVALID_ARG, "accountId and userKey must be non-empty.")
        }
        val keyCopy = userKey.copyOf()
        try {
            withUtf8(accountId) { accountBytes ->
                synchronized(lock) {
                    val active = requireActiveHandle()
                    val status = FwFfiResult.fromCode(
                        nativeUnlockWithWrappedKey(active, accountBytes, keyCopy),
                    )
                    if (status != FwFfiResult.OK) {
                        throw FwFfiException(status, "fw_ffi_unlock_with_wrapped_key failed: $status")
                    }
                }
            }
        } finally {
            keyCopy.fill(0)
        }
    }

    fun sessionStatus(): FfiSessionStatus {
        val raw = callForJson { active, out -> nativeSessionStatus(active, out) }
        val obj = JSONObject(raw)
        return FfiSessionStatus(
            unlocked = obj.optBoolean("unlocked", false),
            readOnly = obj.optBoolean("read_only", true),
            accountId = obj.optNullableString("account_id"),
            itemCount = obj.optInt("item_count", 0),
            profile = obj.optProfile("profile"),
        )
    }

    fun matchDomain(url: String): List<FfiItemSummary> {
        val raw = withUtf8(url) { urlBytes ->
            callForJson { active, out -> nativeMatchDomain(active, urlBytes, out) }
        }
        val arr = JSONArray(raw)
        val results = ArrayList<FfiItemSummary>(arr.length())
        for (i in 0 until arr.length()) {
            val item = parseSummary(arr.getJSONObject(i))
            if (!item.signature.isInvalid) {
                results.add(item)
            }
        }
        return results
    }

    fun getCredential(cipherId: String): FfiCredential {
        if (cipherId.isEmpty()) {
            throw FwFfiException(FwFfiResult.INVALID_ARG, "cipherId must be non-empty.")
        }
        val raw = withUtf8(cipherId) { idBytes ->
            callForJson { active, out -> nativeGetCredential(active, idBytes, out) }
        }
        val credential = parseCredential(JSONObject(raw))
        if (credential.signature.isInvalid) {
            throw FwFfiException(
                FwFfiResult.SIGNATURE_INVALID,
                "Item signature verification failed.",
            )
        }
        return credential
    }

    fun listPasskeys(rpId: String): List<FfiPasskeySummary> {
        if (rpId.isEmpty()) {
            throw FwFfiException(FwFfiResult.INVALID_ARG, "rpId must be non-empty.")
        }
        val raw = withUtf8(rpId) { rpBytes ->
            callForJson { active, out -> nativeListPasskeys(active, rpBytes, out) }
        }
        val arr = JSONArray(raw)
        val results = ArrayList<FfiPasskeySummary>(arr.length())
        for (i in 0 until arr.length()) {
            results.add(parsePasskeySummary(arr.getJSONObject(i)))
        }
        return results
    }

    fun passkeyAssert(
        rpId: String,
        challengeBase64Url: String,
        origin: String,
        credentialId: String? = null,
        userVerification: String? = null,
        uvVerified: Boolean = false,
    ): FfiPasskeyAssertionResponse {
        validateUvPolicy(userVerification, uvVerified)
        val payload = JSONObject().apply {
            put("rp_id", rpId)
            put("challenge", challengeBase64Url)
            put("origin", origin)
            if (!credentialId.isNullOrEmpty()) {
                put("credential_id", credentialId)
            }
            if (!userVerification.isNullOrEmpty()) {
                put("user_verification", userVerification)
            }
            put("uv_verified", uvVerified)
        }
        val raw = withUtf8(payload.toString()) { reqBytes ->
            callForJson { active, out -> nativePasskeyAssert(active, reqBytes, out) }
        }
        return parseAssertionResponse(JSONObject(raw))
    }

    fun passkeyAssertClientDataHash(
        rpId: String,
        clientDataHashBase64Url: String,
        credentialId: String? = null,
        userVerification: String? = null,
        uvVerified: Boolean = false,
    ): FfiPasskeyAssertionResponse {
        validateUvPolicy(userVerification, uvVerified)
        val decodedHash = try {
            Base64.decode(
                clientDataHashBase64Url,
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP,
            )
        } catch (_: IllegalArgumentException) {
            throw FwFfiException(FwFfiResult.INVALID_ARG, "client_data_hash must be valid base64url.")
        }
        if (decodedHash.size != 32) {
            throw FwFfiException(FwFfiResult.INVALID_ARG, "client_data_hash must decode to 32 bytes.")
        }
        val payload = JSONObject().apply {
            put("rp_id", rpId)
            put("client_data_hash", clientDataHashBase64Url)
            if (!credentialId.isNullOrEmpty()) {
                put("credential_id", credentialId)
            }
            if (!userVerification.isNullOrEmpty()) {
                put("user_verification", userVerification)
            }
            put("uv_verified", uvVerified)
        }
        val raw = withUtf8(payload.toString()) { reqBytes ->
            callForJson { active, out ->
                nativePasskeyAssertClientDataHash(active, reqBytes, out)
            }
        }
        return parseAssertionResponse(JSONObject(raw))
    }

    fun lockAndFree() {
        val toFree: Long
        synchronized(lock) {
            toFree = handle
            handle = 0L
        }
        if (toFree != 0L) {
            nativeLockAndFree(toFree)
        }
    }

    override fun close() {
        lockAndFree()
    }

    private fun requireActiveHandle(): Long {
        if (handle == 0L) {
            throw FwFfiException(FwFfiResult.LOCKED, "FreshWarden FFI handle is closed.")
        }
        return handle
    }

    private inline fun callForJson(
        invoke: (activeHandle: Long, outJson: Array<ByteArray?>) -> Int,
    ): String {
        synchronized(lock) {
            val active = requireActiveHandle()
            val out = arrayOfNulls<ByteArray>(1)
            val status = FwFfiResult.fromCode(invoke(active, out))
            if (status != FwFfiResult.OK) {
                out[0]?.fill(0)
                throw FwFfiException(status, "fw-ffi call failed: $status")
            }
            val bytes = out[0] ?: throw FwFfiException(
                FwFfiResult.INTERNAL_ERROR,
                "fw-ffi returned OK with null JSON payload.",
            )
            return try {
                String(bytes, StandardCharsets.UTF_8)
            } finally {
                bytes.fill(0)
            }
        }
    }

    companion object {
        init {
            System.loadLibrary("fw_ffi")
        }

        private inline fun <T> withUtf8(value: String, block: (ByteArray) -> T): T {
            val bytes = value.toByteArray(StandardCharsets.UTF_8)
            return try {
                block(bytes)
            } finally {
                bytes.fill(0)
            }
        }

        fun openReadonly(dbPath: String): FreshWardenFfi {
            if (dbPath.isEmpty()) {
                throw FwFfiException(FwFfiResult.INVALID_ARG, "dbPath must be non-empty.")
            }
            val instance = FreshWardenFfi(0L)
            val outHandle = LongArray(1)
            val status = withUtf8(dbPath) { pathBytes ->
                FwFfiResult.fromCode(instance.nativeOpenReadonly(pathBytes, outHandle))
            }
            if (status != FwFfiResult.OK || outHandle[0] == 0L) {
                if (outHandle[0] != 0L) {
                    instance.nativeLockAndFree(outHandle[0])
                }
                throw FwFfiException(
                    if (status == FwFfiResult.OK) FwFfiResult.INTERNAL_ERROR else status,
                    "fw_ffi_open_readonly failed: $status",
                )
            }
            instance.handle = outHandle[0]
            return instance
        }

        private fun validateUvPolicy(userVerification: String?, uvVerified: Boolean) {
            if (userVerification == null) return
            when (userVerification.lowercase()) {
                "required" -> {
                    if (!uvVerified) {
                        throw FwFfiException(
                            FwFfiResult.INVALID_ARG,
                            "User verification is required but BiometricPrompt did not succeed.",
                        )
                    }
                }
                "preferred", "discouraged" -> Unit
                else -> throw FwFfiException(
                    FwFfiResult.INVALID_ARG,
                    "Invalid user_verification value.",
                )
            }
        }

        private fun parseSummary(obj: JSONObject): FfiItemSummary = FfiItemSummary(
            id = obj.getString("id"),
            cipherType = obj.getInt("cipher_type"),
            name = obj.getString("name"),
            subtitle = obj.optNullableString("subtitle"),
            uris = obj.optStringList("uris"),
            folderId = obj.optNullableString("folder_id"),
            organizationId = obj.optNullableString("organization_id"),
            collectionIds = obj.optStringList("collection_ids"),
            favorite = obj.optBoolean("favorite", false),
            revisionDate = obj.optNullableString("revision_date"),
            deletedDate = obj.optNullableString("deleted_date"),
            lastUsedUtc = if (obj.isNull("last_used_utc")) null else obj.optLong("last_used_utc").takeIf { it > 0L },
            hasTotp = obj.optBoolean("has_totp", false),
            hasPasskey = obj.optBoolean("has_passkey", false),
            profile = obj.optProfile("profile") ?: "unknown",
            signature = parseSignature(obj.getJSONObject("signature")),
        )

        private fun parseCredential(obj: JSONObject): FfiCredential {
            val data = obj.getJSONObject("data")
            val dataType = data.optString("type", "")
            val uris = ArrayList<FfiLoginUri>()
            val passkeys = ArrayList<FfiFido2Metadata>()
            if (dataType == "login") {
                val uriArr = data.optJSONArray("uris")
                if (uriArr != null) {
                    for (i in 0 until uriArr.length()) {
                        val u = uriArr.getJSONObject(i)
                        uris.add(
                            FfiLoginUri(
                                uri = u.getString("uri"),
                                matchType = if (u.isNull("match_type")) null else u.optInt("match_type"),
                            ),
                        )
                    }
                }
                val fidoArr = data.optJSONArray("fido2_credentials")
                if (fidoArr != null) {
                    for (i in 0 until fidoArr.length()) {
                        val c = fidoArr.getJSONObject(i)
                        passkeys.add(
                            FfiFido2Metadata(
                                credentialId = c.getString("credential_id"),
                                keyType = c.getString("key_type"),
                                keyAlgorithm = c.getString("key_algorithm"),
                                keyCurve = c.getString("key_curve"),
                                rpId = c.getString("rp_id"),
                                rpName = c.optNullableString("rp_name"),
                                userHandle = c.getString("user_handle"),
                                userName = c.optNullableString("user_name"),
                                userDisplayName = c.optNullableString("user_display_name"),
                                counter = c.optLong("counter", 0L),
                                discoverable = c.optBoolean("discoverable", true),
                                creationDate = c.getString("creation_date"),
                            ),
                        )
                    }
                }
            }
            return FfiCredential(
                id = obj.getString("id"),
                cipherType = obj.getInt("cipher_type"),
                name = obj.getString("name"),
                notes = obj.optNullableString("notes"),
                folderId = obj.optNullableString("folder_id"),
                organizationId = obj.optNullableString("organization_id"),
                collectionIds = obj.optStringList("collection_ids"),
                favorite = obj.optBoolean("favorite", false),
                reprompt = obj.optInt("reprompt", 0),
                dataType = dataType,
                username = if (dataType == "login") data.optNullableString("username") else null,
                password = if (dataType == "login") data.optNullableString("password") else null,
                totp = if (dataType == "login") data.optNullableString("totp") else null,
                uris = uris,
                fido2Credentials = passkeys,
                profile = obj.optProfile("profile") ?: "unknown",
                signature = parseSignature(obj.getJSONObject("signature")),
            )
        }

        private fun parsePasskeySummary(obj: JSONObject): FfiPasskeySummary =
            FfiPasskeySummary(
                credentialId = obj.getString("credential_id"),
                rpId = obj.getString("rp_id"),
                rpName = obj.optNullableString("rp_name"),
                userName = obj.optNullableString("user_name"),
                userDisplayName = obj.optNullableString("user_display_name"),
                itemId = obj.optNullableString("item_id"),
                itemName = obj.optNullableString("item_name"),
                creationDate = obj.getString("creation_date"),
            )

        private fun parseAssertionResponse(obj: JSONObject): FfiPasskeyAssertionResponse =
            FfiPasskeyAssertionResponse(
                credentialId = obj.getString("credential_id"),
                userHandle = obj.getString("user_handle"),
                authenticatorData = obj.getString("authenticator_data"),
                clientDataJson = obj.getString("client_data_json"),
                signature = obj.getString("signature"),
                publicKeySec1 = obj.getString("public_key_sec1"),
            )

        private fun parseSignature(obj: JSONObject): FfiSignatureStatus =
            when (val status = obj.getString("status")) {
                "verified" -> FfiSignatureStatus.Verified
                "missing" -> FfiSignatureStatus.Missing
                "invalid" -> FfiSignatureStatus.Invalid(obj.optString("reason", "invalid"))
                else -> FfiSignatureStatus.Invalid("unknown signature status: $status")
            }

        private fun JSONObject.optNullableString(key: String): String? =
            if (!has(key) || isNull(key)) null else optString(key)

        private fun JSONObject.optProfile(key: String): String? {
            if (!has(key) || isNull(key)) return null
            val raw = opt(key) ?: return null
            return when (raw) {
                is String -> raw
                is JSONObject -> raw.optNullableString("unknown")?.let { "unknown:$it" }
                else -> null
            }
        }

        private fun JSONObject.optStringList(key: String): List<String> {
            val arr = optJSONArray(key) ?: return emptyList()
            val list = ArrayList<String>(arr.length())
            for (i in 0 until arr.length()) {
                list.add(arr.getString(i))
            }
            return list
        }
    }
}
