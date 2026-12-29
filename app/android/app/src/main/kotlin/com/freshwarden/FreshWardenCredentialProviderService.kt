package com.freshwarden

import android.app.Activity
import android.app.AlertDialog
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.util.Base64
import android.view.WindowManager
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import androidx.fragment.app.FragmentActivity
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android 14+ (`API 34+`) `CredentialProviderService` for Passkey assertions.
 *
 * Security invariants:
 * - Zero Argon2id derivation, zero network I/O, zero SQLite writes.
 * - Signs assertions strictly via `fw_ffi_passkey_assert_client_data_hash` over the
 *   host-supplied 32-byte `clientDataHash`.
 * - `uvVerified` starts `false` and flips to `true` STRICTLY inside
 *   `BiometricPrompt.AuthenticationCallback.onAuthenticationSucceeded`.
 * - Never logs assertions, keys, or credential payloads.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class FreshWardenCredentialProviderService : CredentialProviderService() {
    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        try {
            if (cancellationSignal.isCanceled) {
                callback.onError(GetCredentialCancellationException("Credential request cancelled."))
                return
            }

            val keystore = AndroidKeystoreStore(this)
            val dbFile = keystore.sharedVaultDatabaseFile()
            val accountId = keystore.findStoredAccountId()
            if (!dbFile.isFile || accountId == null || !keystore.hasWrappedUserKey(accountId)) {
                callback.onResult(BeginGetCredentialResponse())
                return
            }

            val entries = ArrayList<PublicKeyCredentialEntry>()
            for (option in request.beginGetCredentialOptions) {
                if (option !is BeginGetPublicKeyCredentialOption) continue
                val rpId = runCatching {
                    val obj = JSONObject(option.requestJson)
                    if (obj.isNull("rpId")) null else obj.optString("rpId").takeIf { it.isNotBlank() }
                }.getOrNull() ?: continue

                // Fail closed unless caller is an allowlisted browser with verified origin matching rpId.
                if (!TrustedBrowserAllowlist.verifyWebCallerOrigin(this, request.callingAppInfo, rpId)) {
                    continue
                }

                val unlockIntent = Intent(this, CredentialProviderUnlockActivity::class.java).apply {
                    putExtra(EXTRA_ACCOUNT_ID, accountId)
                    putExtra(EXTRA_RP_ID, rpId)
                }
                val pendingIntent = PendingIntent.getActivity(
                    this,
                    nextRequestCode.getAndIncrement(),
                    unlockIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                )

                entries.add(
                    PublicKeyCredentialEntry.Builder(
                        context = this,
                        username = "FreshWarden Passkey",
                        pendingIntent = pendingIntent,
                        beginGetPublicKeyCredentialOption = option,
                    )
                        .setDisplayName(rpId)
                        .build(),
                )
            }

            callback.onResult(BeginGetCredentialResponse(credentialEntries = entries))
        } catch (_: Exception) {
            callback.onResult(BeginGetCredentialResponse())
        }
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        callback.onError(
            CreateCredentialUnsupportedException(
                "Passkey creation is performed inside the FreshWarden app.",
            ),
        )
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    companion object {
        internal const val EXTRA_ACCOUNT_ID = "com.freshwarden.passkey.ACCOUNT_ID"
        internal const val EXTRA_RP_ID = "com.freshwarden.passkey.RP_ID"
        private const val REQUEST_CODE_BASE = 4100
        private val nextRequestCode = AtomicInteger(REQUEST_CODE_BASE)
    }
}

/**
 * Biometric user-verification gate for Android 14+ Passkey assertions.
 *
 * Calls `FreshWardenFfi.passkeyAssertClientDataHash` with `uvVerified = true`
 * strictly after `BiometricPrompt.onAuthenticationSucceeded`.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class CredentialProviderUnlockActivity : FragmentActivity() {
    private lateinit var keystore: AndroidKeystoreStore
    private var activeFfi: FreshWardenFfi? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        keystore = AndroidKeystoreStore(this)

        val providerRequest = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        val passkeyOption = providerRequest?.credentialOptions
            ?.filterIsInstance<GetPublicKeyCredentialOption>()
            ?.firstOrNull()
        val accountId = intent.getStringExtra(FreshWardenCredentialProviderService.EXTRA_ACCOUNT_ID)
            ?: keystore.findStoredAccountId()

        if (passkeyOption == null || accountId.isNullOrEmpty()) {
            finishWithError(GetCredentialUnknownException("Missing passkey assertion request."))
            return
        }

        val clientDataHash = passkeyOption.clientDataHash
        if (clientDataHash == null || clientDataHash.size != 32) {
            finishWithError(
                GetCredentialUnknownException(
                    "Host did not supply a 32-byte clientDataHash.",
                ),
            )
            return
        }

        val parsedReq = try {
            parseRequestJson(passkeyOption.requestJson)
        } catch (e: Exception) {
            finishWithError(GetCredentialUnknownException(e.message ?: "Invalid WebAuthn request."))
            return
        }

        val extraRpId = intent.getStringExtra(FreshWardenCredentialProviderService.EXTRA_RP_ID)
        if (extraRpId.isNullOrBlank() || !extraRpId.equals(parsedReq.rpId, ignoreCase = true)) {
            finishWithError(GetCredentialUnknownException("Passkey rpId mismatch."))
            return
        }

        if (!TrustedBrowserAllowlist.verifyWebCallerOrigin(
                context = this,
                callingAppInfo = providerRequest.callingAppInfo,
                rpId = parsedReq.rpId,
            )
        ) {
            finishWithError(
                GetCredentialUnknownException("Caller identity or origin verification failed."),
            )
            return
        }

        val manager = BiometricManager.from(this)
        if (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) !=
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            finishWithError(
                GetCredentialUnknownException("Strong biometric verification is unavailable."),
            )
            return
        }

        val cipher = try {
            keystore.prepareUserKeyDecryptCipher(accountId)
        } catch (_: Exception) {
            null
        }
        if (cipher == null) {
            finishWithError(GetCredentialUnknownException("Wrapped UserKey is unavailable."))
            return
        }

        // Strict UV invariant: remains false until BiometricPrompt actually succeeds.
        var uvVerified = false

        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        finishWithError(
                            GetCredentialUnknownException("Biometric CryptoObject missing."),
                        )
                        return
                    }
                    uvVerified = true
                    unlockAndAssert(
                        accountId = accountId,
                        cipher = authedCipher,
                        request = parsedReq,
                        clientDataHash = clientDataHash,
                        uvVerified = uvVerified,
                    )
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    finishWithError(GetCredentialCancellationException("Passkey verification canceled."))
                }
            },
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("FreshWarden Passkey")
            .setSubtitle("Verify identity for ${parsedReq.rpId}")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }

    override fun onDestroy() {
        closeFfi()
        super.onDestroy()
    }

    private fun unlockAndAssert(
        accountId: String,
        cipher: javax.crypto.Cipher,
        request: ParsedPasskeyRequest,
        clientDataHash: ByteArray,
        uvVerified: Boolean,
    ) {
        if (request.userVerification == "required" && !uvVerified) {
            finishWithError(GetCredentialUnknownException("User verification required."))
            return
        }

        var userKey: ByteArray? = null
        try {
            val dbFile = keystore.sharedVaultDatabaseFile()
            if (!dbFile.isFile) {
                finishWithError(GetCredentialUnknownException("Shared vault database is missing."))
                return
            }
            userKey = keystore.finishUnwrapUserKey(accountId, cipher)
            val ffi = FreshWardenFfi.openReadonly(dbFile.absolutePath)
            activeFfi = ffi
            ffi.unlockWithWrappedKey(accountId, userKey)

            val candidates = findMatchingPasskeys(ffi, request)
            when {
                candidates.isEmpty() -> {
                    finishWithError(GetCredentialUnknownException("No matching passkey found."))
                }
                candidates.size == 1 -> {
                    signAndReturn(ffi, request, clientDataHash, candidates[0].credentialId, uvVerified)
                }
                else -> {
                    showPasskeyPicker(ffi, request, clientDataHash, candidates, uvVerified)
                }
            }
        } catch (e: FwFfiException) {
            finishWithError(GetCredentialUnknownException(e.message ?: "Passkey assertion failed."))
        } catch (_: Exception) {
            finishWithError(GetCredentialUnknownException("Passkey assertion failed."))
        } finally {
            userKey?.fill(0)
        }
    }

    private fun findMatchingPasskeys(
        ffi: FreshWardenFfi,
        request: ParsedPasskeyRequest,
    ): List<FfiPasskeySummary> {
        val allowed = request.allowCredentialIds
        return ffi.listPasskeys(request.rpId).filter { passkey ->
            val rpMatches = passkey.rpId.equals(request.rpId, ignoreCase = true)
            val idAllowed = allowed.isEmpty() || allowed.contains(passkey.credentialId)
            rpMatches && idAllowed
        }
    }

    private fun showPasskeyPicker(
        ffi: FreshWardenFfi,
        request: ParsedPasskeyRequest,
        clientDataHash: ByteArray,
        candidates: List<FfiPasskeySummary>,
        uvVerified: Boolean,
    ) {
        val labels = candidates.map { pk ->
            pk.userName?.takeIf { it.isNotBlank() }
                ?: pk.userDisplayName?.takeIf { it.isNotBlank() }
                ?: pk.rpId
        }.toTypedArray()

        AlertDialog.Builder(this)
            .setTitle("Select Passkey")
            .setItems(labels) { _, which ->
                signAndReturn(ffi, request, clientDataHash, candidates[which].credentialId, uvVerified)
            }
            .setOnCancelListener {
                finishWithError(GetCredentialCancellationException("Passkey selection canceled."))
            }
            .show()
    }

    private fun signAndReturn(
        ffi: FreshWardenFfi,
        request: ParsedPasskeyRequest,
        clientDataHash: ByteArray,
        credentialId: String,
        uvVerified: Boolean,
    ) {
        if (request.userVerification == "required" && !uvVerified) {
            finishWithError(GetCredentialUnknownException("User verification required."))
            return
        }
        try {
            val clientDataHashB64 = Base64.encodeToString(
                clientDataHash,
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP,
            )
            val assertion = ffi.passkeyAssertClientDataHash(
                rpId = request.rpId,
                clientDataHashBase64Url = clientDataHashB64,
                credentialId = credentialId,
                userVerification = request.userVerification,
                uvVerified = uvVerified,
            )

            val responseJson = JSONObject().apply {
                put("id", assertion.credentialId)
                put("rawId", assertion.credentialId)
                put("type", "public-key")
                put("authenticatorAttachment", "platform")
                put(
                    "response",
                    JSONObject().apply {
                        put("clientDataJSON", assertion.clientDataJson)
                        put("authenticatorData", assertion.authenticatorData)
                        put("signature", assertion.signature)
                        put("userHandle", assertion.userHandle)
                    },
                )
            }.toString()

            val resultIntent = Intent()
            PendingIntentHandler.setGetCredentialResponse(
                resultIntent,
                GetCredentialResponse(PublicKeyCredential(responseJson)),
            )
            setResult(Activity.RESULT_OK, resultIntent)
        } catch (e: FwFfiException) {
            finishWithError(GetCredentialUnknownException(e.message ?: "Passkey signing failed."))
            return
        } catch (_: Exception) {
            finishWithError(GetCredentialUnknownException("Passkey signing failed."))
            return
        } finally {
            closeFfi()
        }
        finish()
    }

    private fun parseRequestJson(rawJson: String): ParsedPasskeyRequest {
        val obj = JSONObject(rawJson)
        val rpId = if (obj.isNull("rpId")) "" else obj.optString("rpId").trim()
        require(rpId.isNotEmpty()) { "Missing rpId in WebAuthn request." }
        val uvRaw = obj.optString("userVerification", "preferred").lowercase()
        val userVerification = when (uvRaw) {
            "required", "preferred", "discouraged" -> uvRaw
            else -> throw IllegalArgumentException("Unsupported userVerification value.")
        }
        val allowIds = HashSet<String>()
        val allowArr: JSONArray? = obj.optJSONArray("allowCredentials")
        if (allowArr != null) {
            for (i in 0 until allowArr.length()) {
                val id = allowArr.optJSONObject(i)?.optString("id")
                if (!id.isNullOrEmpty()) {
                    allowIds.add(id)
                }
            }
        }
        return ParsedPasskeyRequest(
            rpId = rpId,
            userVerification = userVerification,
            allowCredentialIds = allowIds,
        )
    }

    private data class ParsedPasskeyRequest(
        val rpId: String,
        val userVerification: String,
        val allowCredentialIds: Set<String>,
    )

    private fun closeFfi() {
        activeFfi?.lockAndFree()
        activeFfi = null
    }

    private fun finishWithError(error: GetCredentialException) {
        closeFfi()
        val resultIntent = Intent()
        PendingIntentHandler.setGetCredentialException(resultIntent, error)
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }
}
