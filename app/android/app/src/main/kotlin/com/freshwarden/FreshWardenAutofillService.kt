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

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.view.WindowManager
import androidx.annotation.RequiresApi
import androidx.credentials.provider.CallingAppInfo
import org.json.JSONObject
import java.net.URI
import java.security.MessageDigest

internal object TrustedBrowserAllowlist {
    /**
     * Explicit allowlist of trusted Android browsers whose signing certificate fingerprints
     * are bundled in `assets/privileged_browsers.json`. Entries without verified SHA-256
     * fingerprints are intentionally excluded so web matching fails closed.
     */
    val BROWSER_PACKAGES: Set<String> = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "com.microsoft.emmx",
        "com.microsoft.emmx.beta",
        "com.microsoft.emmx.canary",
        "com.microsoft.emmx.dev",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "org.mozilla.fenix",
        "com.brave.browser",
        "com.brave.browser_beta",
        "com.brave.browser_nightly",
        "com.vivaldi.browser",
        "com.vivaldi.browser.snapshot",
        "com.opera.browser",
        "com.opera.browser.beta",
        "com.duckduckgo.mobile.android",
        "com.sec.android.app.sbrowser",
        "com.sec.android.app.sbrowser.beta",
    )

    private const val PRIVILEGED_ALLOWLIST_ASSET = "privileged_browsers.json"
    private const val EMPTY_ALLOWLIST_JSON = "{\"apps\":[]}"
    private val allowlistLock = Any()
    @Volatile
    private var cachedAllowlistJson: String? = null
    @Volatile
    private var cachedFingerprints: Map<String, Set<String>>? = null

    fun isTrustedBrowserPackage(packageName: String?): Boolean =
        !packageName.isNullOrBlank() && BROWSER_PACKAGES.contains(packageName)

    /**
     * Loads the release-bundled Credential Manager privileged browser allowlist JSON
     * (`assets/privileged_browsers.json`). Defaults to an empty allowlist so origin
     * verification fails closed unless verified browser signing certificates are bundled.
     */
    fun loadPrivilegedAllowlistJson(context: Context): String {
        cachedAllowlistJson?.let { return it }
        return synchronized(allowlistLock) {
            cachedAllowlistJson?.let { return@synchronized it }
            val json = runCatching {
                context.assets.open(PRIVILEGED_ALLOWLIST_ASSET).bufferedReader(Charsets.UTF_8).use {
                    it.readText()
                }
            }.getOrDefault(EMPTY_ALLOWLIST_JSON)
            cachedAllowlistJson = json
            json
        }
    }

    private fun loadPrivilegedFingerprints(context: Context): Map<String, Set<String>> {
        cachedFingerprints?.let { return it }
        return synchronized(allowlistLock) {
            cachedFingerprints?.let { return@synchronized it }
            val map = HashMap<String, MutableSet<String>>()
            runCatching {
                val root = JSONObject(loadPrivilegedAllowlistJson(context))
                val apps = root.optJSONArray("apps") ?: return@runCatching
                for (i in 0 until apps.length()) {
                    val entry = apps.optJSONObject(i) ?: continue
                    if (entry.optString("type") != "android") continue
                    val info = entry.optJSONObject("info") ?: continue
                    val pkg = info.optString("package_name").takeIf { it.isNotBlank() } ?: continue
                    val sigs = info.optJSONArray("signatures") ?: continue
                    val fps = map.getOrPut(pkg) { HashSet() }
                    for (j in 0 until sigs.length()) {
                        val fp = sigs.optJSONObject(j)
                            ?.optString("cert_fingerprint_sha256")
                            ?.trim()
                            ?.uppercase(Locale.ROOT)
                            ?.takeIf { it.isNotEmpty() }
                            ?: continue
                        fps.add(fp)
                    }
                }
            }
            cachedFingerprints = map
            map
        }
    }

    /**
     * Verifies that an Autofill caller package is listed in `privileged_browsers.json` AND
     * that all of its active APK signing certificates match bundled SHA-256 fingerprints.
     * Fails closed on missing packages, unverified signatures, or lookup exceptions.
     */
    fun isVerifiedBrowserCaller(context: Context, packageName: String?): Boolean {
        if (packageName.isNullOrBlank() || !isTrustedBrowserPackage(packageName)) {
            return false
        }
        val allowedFingerprints = loadPrivilegedFingerprints(context)[packageName]
            ?.takeIf { it.isNotEmpty() }
            ?: return false
        return try {
            val pm = context.packageManager
            val signerBytes: List<ByteArray> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                val signingInfo = info.signingInfo ?: return false
                signingInfo.apkContentsSigners?.map { it.toByteArray() }.orEmpty()
            } else {
                @Suppress("DEPRECATION")
                val info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                @Suppress("DEPRECATION")
                info.signatures?.map { it.toByteArray() }.orEmpty()
            }
            signerBytes.isNotEmpty() && signerBytes.all { cert ->
                sha256ColonHex(cert) in allowedFingerprints
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun sha256ColonHex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return buildString(digest.size * 3 - 1) {
            for (i in digest.indices) {
                if (i > 0) append(':')
                val v = digest[i].toInt() and 0xFF
                append(HEX_UPPER[v ushr 4])
                append(HEX_UPPER[v and 0x0F])
            }
        }
    }

    private val HEX_UPPER = "0123456789ABCDEF".toCharArray()

    /**
     * Verifies that a Passkey caller is a trusted browser whose signing certificate matches
     * `privileged_browsers.json` and whose returned HTTPS origin matches `rpId`.
     * Fails closed for untrusted browsers and native callers (until DAL verification is added).
     */
    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun verifyWebCallerOrigin(
        context: Context,
        callingAppInfo: CallingAppInfo?,
        rpId: String,
    ): Boolean {
        if (callingAppInfo == null || !isTrustedBrowserPackage(callingAppInfo.packageName)) {
            return false
        }
        val allowlistJson = loadPrivilegedAllowlistJson(context)
        val origin = try {
            callingAppInfo.getOrigin(allowlistJson)
        } catch (_: Exception) {
            null
        } ?: return false
        return isOriginMatchingRpId(origin, rpId)
    }

    internal fun isOriginMatchingRpId(origin: String, rpId: String): Boolean {
        val normalizedRp = rpId.trim().lowercase(Locale.ROOT).trimEnd('.')
        if (normalizedRp.isEmpty() || !normalizedRp.contains('.') || normalizedRp.any { it.isWhitespace() }) {
            return false
        }
        val uri = try {
            URI(origin.trim())
        } catch (_: Exception) {
            return false
        }
        if (!"https".equals(uri.scheme, ignoreCase = true) || uri.userInfo != null) {
            return false
        }
        val host = uri.host?.lowercase(Locale.ROOT)?.trimEnd('.') ?: return false
        if (host.isEmpty() || host.any { it.isWhitespace() }) {
            return false
        }
        return host == normalizedRp || host.endsWith(".$normalizedRp")
    }
}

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
    private const val MAX_TRAVERSAL_DEPTH = 128

    fun parse(structure: AssistStructure, context: Context? = null): AutofillTarget {
        val usernameIds = LinkedHashSet<AutofillId>()
        val passwordIds = LinkedHashSet<AutofillId>()
        var webDomain: String? = null
        var webScheme: String? = null
        var webDomainConflict = false
        var invalidWebScheme = false

        val packageName = structure.activityComponent?.packageName?.takeIf { it.isNotBlank() }
        val knownBrowserPackage = TrustedBrowserAllowlist.isTrustedBrowserPackage(packageName)
        val trustedBrowser = knownBrowserPackage &&
            context != null &&
            TrustedBrowserAllowlist.isVerifiedBrowserCaller(context, packageName)

        fun visit(node: AssistStructure.ViewNode?, depth: Int) {
            if (node == null || depth > MAX_TRAVERSAL_DEPTH) {
                return
            }
            // Anti-phishing: trust `node.webDomain` ONLY for explicitly allowlisted browsers,
            // and fail closed if conflicting domains appear across frames or if webScheme is
            // present and not http/https.
            if (trustedBrowser) {
                val nodeDomain = node.webDomain?.trim()?.takeIf { it.isNotEmpty() }
                if (nodeDomain != null) {
                    val normalizedDomain = nodeDomain.lowercase(Locale.ROOT).trimEnd('.')
                    val existing = webDomain
                    if (existing == null) {
                        webDomain = nodeDomain
                    } else if (existing.lowercase(Locale.ROOT).trimEnd('.') != normalizedDomain) {
                        webDomainConflict = true
                    }
                }

                val nodeScheme = node.webScheme?.trim()?.takeIf { it.isNotEmpty() }
                if (nodeScheme != null) {
                    val normalizedScheme = nodeScheme.lowercase(Locale.ROOT)
                    if (normalizedScheme != "http" && normalizedScheme != "https") {
                        invalidWebScheme = true
                    } else if (webScheme == null) {
                        webScheme = normalizedScheme
                    } else if (webScheme != normalizedScheme) {
                        webDomainConflict = true
                    }
                }
            }

            val id = node.autofillId
            if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                val hints = node.autofillHints?.map { it.lowercase(Locale.ROOT) }.orEmpty()
                val hintText = node.hint?.lowercase(Locale.ROOT).orEmpty()
                val idEntry = node.idEntry?.lowercase(Locale.ROOT).orEmpty()
                val inputType = node.inputType
                val inputClass = inputType and InputType.TYPE_MASK_CLASS
                val variation = inputType and InputType.TYPE_MASK_VARIATION
                val isTextClass = inputClass == InputType.TYPE_CLASS_TEXT
                val isNumberClass = inputClass == InputType.TYPE_CLASS_NUMBER

                val isPassword = hints.any { it == View.AUTOFILL_HINT_PASSWORD } ||
                    (isTextClass && (
                        variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                            variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                            variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                        )) ||
                    (isNumberClass && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) ||
                    idEntry.contains("password") ||
                    hintText.contains("password")

                val isUsername = hints.any {
                    it == View.AUTOFILL_HINT_USERNAME || it == View.AUTOFILL_HINT_EMAIL_ADDRESS
                } || (isTextClass && (
                    variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS
                    )) ||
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
                visit(node.getChildAt(i), depth + 1)
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            visit(structure.getWindowNodeAt(i)?.rootViewNode, 0)
        }

        val normalizedWebUrl = if (trustedBrowser && !webDomainConflict && !invalidWebScheme) {
            webDomain?.let { rawDomain ->
                val cleanDomain = rawDomain.trim()
                val scheme = webScheme ?: "https"
                val candidate = when {
                    cleanDomain.isEmpty() ||
                        cleanDomain.contains('@') ||
                        cleanDomain.contains('\\') ||
                        cleanDomain.any { it.isWhitespace() } -> null
                    cleanDomain.contains("://") -> {
                        val lower = cleanDomain.lowercase(Locale.ROOT)
                        if (lower.startsWith("https://") || lower.startsWith("http://")) cleanDomain else null
                    }
                    else -> {
                        if (cleanDomain.contains('/') || cleanDomain.contains('?') || cleanDomain.contains('#')) {
                            null
                        } else {
                            "$scheme://$cleanDomain"
                        }
                    }
                }
                candidate?.takeIf { url ->
                    runCatching {
                        val parsed = URI(url)
                        val parsedScheme = parsed.scheme?.lowercase(Locale.ROOT)
                        (parsedScheme == "https" || parsedScheme == "http") &&
                            parsed.userInfo == null &&
                            !parsed.host.isNullOrBlank()
                    }.getOrDefault(false)
                }
            }
        } else {
            null
        }
        // For known browser packages (even if signature verification fails), never fall back to
        // `androidapp://<browser>` to avoid cross-site autofill or spoofed browser matching.
        val appUri = if (!knownBrowserPackage) packageName?.let { "androidapp://$it" } else null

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
        try {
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

            val target = AssistStructureParser.parse(structure, this)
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
        } catch (_: Exception) {
            callback.onSuccess(null)
        }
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
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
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

        val target = AssistStructureParser.parse(structure, this)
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

            val usageStore = AutofillUsageStore(this)
            val matchesById = LinkedHashMap<String, FfiItemSummary>()
            for (url in target.candidateUrls) {
                for (summary in ffi.matchDomain(url)) {
                    if (!summary.signature.isInvalid) {
                        matchesById.putIfAbsent(summary.id, summary)
                    }
                }
            }
            val matches = matchesById.values.sortedWith { a, b ->
                val aUsed = listOfNotNull(a.lastUsedUtc, usageStore.getLastUsedUtc(accountId, a.id)).maxOrNull()
                val bUsed = listOfNotNull(b.lastUsedUtc, usageStore.getLastUsedUtc(accountId, b.id)).maxOrNull()
                val byUsed = when {
                    aUsed != null && bUsed != null -> bUsed.compareTo(aUsed)
                    aUsed != null -> -1
                    bUsed != null -> 1
                    else -> 0
                }
                if (byUsed != 0) {
                    byUsed
                } else {
                    val byFav = b.favorite.compareTo(a.favorite)
                    if (byFav != 0) {
                        byFav
                    } else {
                        val byName = a.name.compareTo(b.name)
                        if (byName != 0) byName else a.id.compareTo(b.id)
                    }
                }
            }
            when {
                matches.isEmpty() -> finishCanceled()
                matches.size == 1 -> fillCredential(ffi, accountId, matches[0].id, target)
                else -> showPicker(ffi, accountId, matches, target)
            }
        } catch (_: Exception) {
            finishCanceled()
        } finally {
            userKey?.fill(0)
        }
    }

    private fun showPicker(
        ffi: FreshWardenFfi,
        accountId: String,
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
                fillCredential(ffi, accountId, matches[which].id, target)
            }
            .setOnCancelListener { finishCanceled() }
            .show()
    }

    private fun fillCredential(
        ffi: FreshWardenFfi,
        accountId: String,
        cipherId: String,
        target: AutofillTarget,
    ) {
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
                    addTextField(datasetBuilder, id, username, view)
                    hasValue = true
                }
            }

            val password = credential.password
            if (!password.isNullOrEmpty()) {
                for (id in target.passwordIds) {
                    val view = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                        setTextViewText(android.R.id.text1, credential.name)
                    }
                    addTextField(datasetBuilder, id, password, view)
                    hasValue = true
                }
            }

            if (!hasValue) {
                finishCanceled()
                return
            }

            AutofillUsageStore(this).recordUse(accountId, cipherId, System.currentTimeMillis())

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

    private fun addTextField(
        builder: Dataset.Builder,
        id: android.view.autofill.AutofillId,
        value: String,
        presentation: RemoteViews,
    ) {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            val field = android.service.autofill.Field.Builder()
                .setValue(AutofillValue.forText(value))
                .setPresentations(
                    android.service.autofill.Presentations.Builder()
                        .setMenuPresentation(presentation)
                        .build(),
                )
                .build()
            builder.setField(id, field)
        } else {
            @Suppress("DEPRECATION")
            builder.setValue(id, AutofillValue.forText(value), presentation)
        }
    }

    private fun finishCanceled() {
        closeFfi()
        setResult(Activity.RESULT_CANCELED)
        finish()
    }
}
