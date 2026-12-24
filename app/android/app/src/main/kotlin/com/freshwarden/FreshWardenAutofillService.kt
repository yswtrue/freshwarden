package com.freshwarden

import android.app.Activity
import android.app.AlertDialog
import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Bundle
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.util.Locale

internal data class AutofillTarget(
    val usernameIds: List<AutofillId>,
    val passwordIds: List<AutofillId>,
    val webUrl: String?,
    val androidAppUri: String?,
) {
    val hasFillableFields: Boolean
        get() = usernameIds.isNotEmpty() || passwordIds.isNotEmpty()

    val candidateUrls: List<String>
        get() = buildList {
            if (!webUrl.isNullOrEmpty()) add(webUrl)
            if (!androidAppUri.isNullOrEmpty()) add(androidAppUri)
        }
}

internal object AssistStructureParser {
    fun parse(structure: AssistStructure): AutofillTarget {
        val usernameIds = LinkedHashSet<AutofillId>()
        val passwordIds = LinkedHashSet<AutofillId>()
        var webDomain: String? = null
        var webScheme: String? = null

        fun visit(node: AssistStructure.ViewNode) {
            if (webDomain.isNullOrEmpty() && !node.webDomain.isNullOrBlank()) {
                webDomain = node.webDomain?.trim()
                webScheme = node.webScheme?.trim()?.takeIf { it.isNotEmpty() }
            }

            val id = node.autofillId
            if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                val hints = node.autofillHints?.map { it.lowercase(Locale.ROOT) }.orEmpty()
                val hintText = node.hint?.lowercase(Locale.ROOT).orEmpty()
                val idEntry = node.idEntry?.lowercase(Locale.ROOT).orEmpty()
                val inputType = node.inputType
                val variation = inputType and InputType.TYPE_MASK_VARIATION

                val isPassword = hints.any { it == View.AUTOFILL_HINT_PASSWORD } ||
                    variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                    variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                    variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                    idEntry.contains("password") ||
                    hintText.contains("password")

                val isUsername = hints.any {
                    it == View.AUTOFILL_HINT_USERNAME || it == View.AUTOFILL_HINT_EMAIL_ADDRESS
                } || variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                    variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS ||
                    idEntry.contains("username") ||
                    idEntry.contains("email") ||
                    hintText.contains("username") ||
                    hintText.contains("email")

                when {
                    isPassword -> passwordIds.add(id)
                    isUsername -> usernameIds.add(id)
                }
            }

            for (i in 0 until node.childCount) {
                visit(node.getChildAt(i))
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            visit(structure.getWindowNodeAt(i).rootViewNode)
        }

        val normalizedWebUrl = webDomain?.let { domain ->
            val scheme = webScheme ?: "https"
            if (domain.contains("://")) domain else "$scheme://$domain"
        }
        val packageName = structure.activityComponent?.packageName?.takeIf { it.isNotBlank() }
        val appUri = packageName?.let { "androidapp://$it" }

        return AutofillTarget(
            usernameIds = usernameIds.toList(),
            passwordIds = passwordIds.toList(),
            webUrl = normalizedWebUrl,
            androidAppUri = appUri,
        )
    }
}

/**
 * Read-only Android `AutofillService` over FreshWarden's WAL-mode SQLite mirror.
 *
 * Security invariants:
 * - Zero Argon2id derivation, zero network I/O, zero SQLite writes.
 * - No vault decryption occurs in `onFillRequest`; credentials are only read after
 *   `BiometricPrompt` unlocks the Keystore-wrapped `UserKey` via `CryptoObject`.
 * - Tampered-signature entries are excluded from matching and rejected on decrypt.
 * - Zero plaintext logging.
 */
class FreshWardenAutofillService : AutofillService() {
    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }

        val keystore = AndroidKeystoreStore(this)
        val dbFile = keystore.sharedVaultDatabaseFile()
        val accountId = keystore.findStoredAccountId()
        if (!dbFile.isFile || accountId == null || !keystore.hasWrappedUserKey(accountId)) {
            callback.onSuccess(null)
            return
        }

        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val target = AssistStructureParser.parse(structure)
        if (!target.hasFillableFields || target.candidateUrls.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val allIds = (target.usernameIds + target.passwordIds).distinct().toTypedArray()
        val authIntent = Intent(this, AutofillUnlockActivity::class.java).apply {
            putExtra(EXTRA_ACCOUNT_ID, accountId)
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            request.id,
            authIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
        )

        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, "Unlock FreshWarden AutoFill")
        }

        val response = FillResponse.Builder()
            .setAuthentication(allIds, pendingIntent.intentSender, presentation)
            .build()
        callback.onSuccess(response)
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onFailure("Saving credentials is performed inside the FreshWarden app.")
    }

    companion object {
        internal const val EXTRA_ACCOUNT_ID = "com.freshwarden.autofill.ACCOUNT_ID"
    }
}

/**
 * Biometric unlock gate launched by `FreshWardenAutofillService`.
 * Unlocks `FreshWardenFfi` strictly in read-only mode with zero Argon2id.
 */
class AutofillUnlockActivity : FragmentActivity() {
    private lateinit var keystore: AndroidKeystoreStore
    private var activeFfi: FreshWardenFfi? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        keystore = AndroidKeystoreStore(this)

        val accountId = intent.getStringExtra(FreshWardenAutofillService.EXTRA_ACCOUNT_ID)
            ?: keystore.findStoredAccountId()
        val structure: AssistStructure? = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        }

        if (accountId.isNullOrEmpty() || structure == null) {
            finishCanceled()
            return
        }

        val target = AssistStructureParser.parse(structure)
        if (!target.hasFillableFields || target.candidateUrls.isEmpty()) {
            finishCanceled()
            return
        }

        val manager = BiometricManager.from(this)
        if (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) !=
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            finishCanceled()
            return
        }

        val cipher = try {
            keystore.prepareUserKeyDecryptCipher(accountId)
        } catch (_: Exception) {
            null
        }
        if (cipher == null) {
            finishCanceled()
            return
        }

        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        finishCanceled()
                        return
                    }
                    unlockAndMatch(accountId, authedCipher, target)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    finishCanceled()
                }
            },
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("FreshWarden AutoFill")
            .setSubtitle("Authenticate to match and fill credentials")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }

    override fun onDestroy() {
        closeFfi()
        super.onDestroy()
    }

    private fun unlockAndMatch(
        accountId: String,
        cipher: javax.crypto.Cipher,
        target: AutofillTarget,
    ) {
        var userKey: ByteArray? = null
        try {
            val dbFile = keystore.sharedVaultDatabaseFile()
            if (!dbFile.isFile) {
                finishCanceled()
                return
            }
            userKey = keystore.finishUnwrapUserKey(accountId, cipher)
            val ffi = FreshWardenFfi.openReadonly(dbFile.absolutePath)
            activeFfi = ffi
            ffi.unlockWithWrappedKey(accountId, userKey)

            val matchesById = LinkedHashMap<String, FfiItemSummary>()
            for (url in target.candidateUrls) {
                for (summary in ffi.matchDomain(url)) {
                    if (!summary.signature.isInvalid) {
                        matchesById.putIfAbsent(summary.id, summary)
                    }
                }
            }
            val matches = matchesById.values.toList()
            when {
                matches.isEmpty() -> finishCanceled()
                matches.size == 1 -> fillCredential(ffi, matches[0].id, target)
                else -> showPicker(ffi, matches, target)
            }
        } catch (_: Exception) {
            finishCanceled()
        } finally {
            userKey?.fill(0)
        }
    }

    private fun showPicker(
        ffi: FreshWardenFfi,
        matches: List<FfiItemSummary>,
        target: AutofillTarget,
    ) {
        val labels = matches.map { item ->
            val sub = item.subtitle?.takeIf { it.isNotBlank() }
            if (sub != null) "${item.name} ($sub)" else item.name
        }.toTypedArray()

        AlertDialog.Builder(this)
            .setTitle("Select Login")
            .setItems(labels) { _, which ->
                fillCredential(ffi, matches[which].id, target)
            }
            .setOnCancelListener { finishCanceled() }
            .show()
    }

    private fun fillCredential(ffi: FreshWardenFfi, cipherId: String, target: AutofillTarget) {
        try {
            val credential = ffi.getCredential(cipherId)
            if (credential.signature.isInvalid || credential.dataType != "login") {
                finishCanceled()
                return
            }
            val datasetBuilder = Dataset.Builder()
            var hasValue = false

            val username = credential.username
            if (!username.isNullOrEmpty()) {
                for (id in target.usernameIds) {
                    val view = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                        setTextViewText(android.R.id.text1, credential.name)
                    }
                    @Suppress("DEPRECATION")
                    datasetBuilder.setValue(id, AutofillValue.forText(username), view)
                    hasValue = true
                }
            }

            val password = credential.password
            if (!password.isNullOrEmpty()) {
                for (id in target.passwordIds) {
                    val view = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                        setTextViewText(android.R.id.text1, credential.name)
                    }
                    @Suppress("DEPRECATION")
                    datasetBuilder.setValue(id, AutofillValue.forText(password), view)
                    hasValue = true
                }
            }

            if (!hasValue) {
                finishCanceled()
                return
            }

            val reply = Intent().apply {
                putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, datasetBuilder.build())
            }
            setResult(Activity.RESULT_OK, reply)
        } catch (_: FwFfiException) {
            finishCanceled()
            return
        } catch (_: Exception) {
            finishCanceled()
            return
        } finally {
            closeFfi()
        }
        finish()
    }

    private fun closeFfi() {
        activeFfi?.lockAndFree()
        activeFfi = null
    }

    private fun finishCanceled() {
        closeFfi()
        setResult(Activity.RESULT_CANCELED)
        finish()
    }
}
