package com.freshwarden

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Implements `MethodChannel('com.freshwarden/mobile_platform')` matching
 * `app/lib/features/mobile/mobile_platform_channel.dart`.
 *
 * Security invariants:
 * - Zero plaintext logging of passwords, clipboard text, QR payloads, or secret bytes.
 * - Clipboard copies carry `ClipDescription.EXTRA_IS_SENSITIVE` on Android 13+ and keep
 *   only a SHA-256 digest in memory to verify ownership before scheduled auto-clear.
 * - `authenticateBiometrics` returns `true` strictly inside `onAuthenticationSucceeded`.
 * - `biometricCapability` accurately reports `"hardwareBound"`, `"softwareGated"`, or
 *   `"unavailable"` based on `BiometricManager` and `KeyInfo` inspection.
 */
class MobilePlatformChannel(
    private val activity: FragmentActivity,
    private val keystoreStore: AndroidKeystoreStore = AndroidKeystoreStore(activity),
) : MethodChannel.MethodCallHandler {
    private var channel: MethodChannel? = null

    /** Optional camera QR scanner launcher wired by `MainActivity`. */
    var onScanQrCode: ((callback: (scanned: String?, errorCode: String?, errorMessage: String?) -> Unit) -> Unit)? = null

    fun attach(messenger: BinaryMessenger) {
        val ch = MethodChannel(messenger, CHANNEL_NAME)
        ch.setMethodCallHandler(this)
        channel = ch
    }

    fun detach() {
        channel?.setMethodCallHandler(null)
        channel = null
        // Intentionally do NOT cancel pending clipboard auto-clear; it is application-scoped.
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "biometricCapability" -> handleBiometricCapability(result)
            "authenticateBiometrics" -> handleAuthenticateBiometrics(call, result)
            "copySensitiveClipboard" -> handleCopySensitiveClipboard(call, result)
            "scanQrCode" -> handleScanQrCode(result)
            "drainPendingAutofillUsage" -> handleDrainPendingAutofillUsage(call, result)
            "getNoBackupDir" -> handleGetNoBackupDir(result)
            "enrollBiometricUserKey" -> handleEnrollBiometricUserKey(call, result)
            "clearBiometricUserKey" -> handleClearBiometricUserKey(call, result)
            else -> result.notImplemented()
        }
    }

    private fun allowedAuthenticators(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_WEAK or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        }

    private fun handleBiometricCapability(result: MethodChannel.Result) {
        val manager = BiometricManager.from(activity)
        val strongStatus = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        val systemStatus = manager.canAuthenticate(allowedAuthenticators())
        val enabledByUser = keystoreStore.hasWrappedUserKey()

        if (strongStatus == BiometricManager.BIOMETRIC_SUCCESS) {
            val rawAssurance = keystoreStore.biometricKeyAssurance()
            val assurance = if (rawAssurance == "hardwareBound") "hardwareBound" else "softwareGated"
            val notice = if (rawAssurance == "hardwareBound") {
                null
            } else if (rawAssurance == "uninitialized") {
                "Biometric wrapping key has not been enrolled yet; hardware backing (TEE / StrongBox) will be verified after enrollment."
            } else if (rawAssurance == "softwareGated") {
                "Android Keystore could not verify biometric key hardware backing."
            } else {
                "Android Keystore biometric key backing status is currently unavailable."
            }
            result.success(
                mapOf(
                    "available" to true,
                    "enabledByUser" to enabledByUser,
                    "assurance" to assurance,
                    "notice" to notice,
                ),
            )
            return
        }

        if (systemStatus == BiometricManager.BIOMETRIC_SUCCESS) {
            result.success(
                mapOf(
                    "available" to true,
                    "enabledByUser" to enabledByUser,
                    "assurance" to "softwareGated",
                    "notice" to "Device lock screen credential (PIN/pattern/password) is available; strong biometric authentication is not enrolled.",
                ),
            )
            return
        }

        val notice = when (systemStatus) {
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ->
                "No biometric hardware or device credential is available on this device."
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
                "Biometric hardware is currently unavailable."
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
                "No screen lock or biometric credential is enrolled in Android settings."
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                "A security update is required before system authentication can be used."
            else -> "System authentication is unavailable."
        }
        result.success(
            mapOf(
                "available" to false,
                "enabledByUser" to false,
                "assurance" to "unavailable",
                "notice" to notice,
            ),
        )
    }

    private fun handleAuthenticateBiometrics(call: MethodCall, result: MethodChannel.Result) {
        val reason = call.argument<String>("reason")?.takeIf { it.isNotBlank() }
            ?: "Unlock FreshWarden"
        val authenticators = allowedAuthenticators()
        val manager = BiometricManager.from(activity)
        if (manager.canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
            result.success(false)
            return
        }

        val replied = AtomicBoolean(false)
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult) {
                    if (replied.compareAndSet(false, true)) {
                        result.success(true)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (replied.compareAndSet(false, true)) {
                        result.success(false)
                    }
                }

                override fun onAuthenticationFailed() {
                    // Keep prompt open for retry; final failure/cancel triggers onAuthenticationError.
                }
            },
        )

        // Do NOT call setNegativeButtonText when DEVICE_CREDENTIAL is allowed (throws IllegalArgumentException).
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("FreshWarden")
            .setSubtitle(reason)
            .setAllowedAuthenticators(authenticators)
            .build()

        activity.runOnUiThread {
            try {
                prompt.authenticate(promptInfo)
            } catch (_: Exception) {
                if (replied.compareAndSet(false, true)) {
                    result.success(false)
                }
            }
        }
    }

    private fun handleCopySensitiveClipboard(call: MethodCall, result: MethodChannel.Result) {
        val text = call.argument<String>("text")
        val ttlSeconds = call.argument<Int>("ttlSeconds") ?: 30
        if (text == null) {
            result.error("INVALID_ARG", "text is required", null)
            return
        }
        val appContext = activity.applicationContext
        val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        if (clipboard == null) {
            result.error("UNAVAILABLE", "ClipboardManager unavailable", null)
            return
        }

        val clip = ClipData.newPlainText("FreshWarden", text)
        val extras = PersistableBundle().apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            } else {
                putBoolean(EXTRA_IS_SENSITIVE_COMPAT, true)
            }
        }
        clip.description.extras = extras
        clipboard.setPrimaryClip(clip)

        val copiedDigest = sha256(text)
        val delayMs = ttlSeconds.coerceIn(1, 3600) * 1000L
        scheduleClipboardClear(appContext, copiedDigest, delayMs)

        result.success(null)
    }

    private fun handleScanQrCode(result: MethodChannel.Result) {
        if (!activity.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            result.error(
                "UNAVAILABLE",
                "No camera is available on this device; use manual or image QR import.",
                null,
            )
            return
        }

        val hook = onScanQrCode
        if (hook == null) {
            result.error(
                "UNAVAILABLE",
                "Camera QR scanner hook is not registered on MainActivity.",
                null,
            )
            return
        }

        val replied = AtomicBoolean(false)
        hook { scanned, errorCode, errorMessage ->
            if (replied.compareAndSet(false, true)) {
                if (errorCode != null) {
                    result.error(errorCode, errorMessage ?: "QR scanner error.", null)
                } else {
                    result.success(scanned)
                }
            }
        }
    }

    private fun handleDrainPendingAutofillUsage(call: MethodCall, result: MethodChannel.Result) {
        val accountId = call.argument<String>("accountId")
        result.success(AutofillUsageStore(activity).drainPending(accountId))
    }

    private fun handleGetNoBackupDir(result: MethodChannel.Result) {
        result.success(activity.applicationContext.noBackupFilesDir.absolutePath)
    }

    private fun handleEnrollBiometricUserKey(call: MethodCall, result: MethodChannel.Result) {
        val accountId = call.argument<String>("accountId")
        if (accountId.isNullOrEmpty()) {
            result.error("INVALID_ARG", "accountId is required.", null)
            return
        }
        if (!keystoreStore.hasSecret(accountId, BIOMETRIC_USER_KEY_SECRET)) {
            result.error(
                "KEY_NOT_FOUND",
                "Biometric user key is not stored in Android Keystore for this account.",
                null,
            )
            return
        }

        val manager = BiometricManager.from(activity)
        if (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) !=
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            result.success(false)
            return
        }

        val cipher = try {
            keystoreStore.prepareUserKeyEncryptCipher()
        } catch (e: Exception) {
            result.error(
                "KEYSTORE_ERROR",
                e.message ?: "Failed to initialize biometric encryption cipher.",
                null,
            )
            return
        }

        val reason = call.argument<String>("reason")?.takeIf { it.isNotBlank() }
            ?: "Enable biometric AutoFill and passkeys"
        val replied = AtomicBoolean(false)
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = authResult.cryptoObject?.cipher
                    if (authedCipher == null) {
                        if (replied.compareAndSet(false, true)) {
                            result.error("KEYSTORE_ERROR", "Biometric CryptoObject missing.", null)
                        }
                        return
                    }
                    var userKeyBytes: ByteArray? = null
                    try {
                        userKeyBytes = keystoreStore.getSecret(accountId, BIOMETRIC_USER_KEY_SECRET)
                        if (userKeyBytes == null || userKeyBytes.isEmpty()) {
                            if (replied.compareAndSet(false, true)) {
                                result.error("KEY_NOT_FOUND", "Biometric user key is unavailable.", null)
                            }
                            return
                        }
                        keystoreStore.finishWrapAndStoreUserKey(accountId, userKeyBytes, authedCipher)
                        if (replied.compareAndSet(false, true)) {
                            result.success(true)
                        }
                    } catch (e: Exception) {
                        if (replied.compareAndSet(false, true)) {
                            result.error(
                                "KEYSTORE_ERROR",
                                e.message ?: "Failed to wrap biometric user key.",
                                null,
                            )
                        }
                    } finally {
                        userKeyBytes?.fill(0)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (replied.compareAndSet(false, true)) {
                        result.success(false)
                    }
                }

                override fun onAuthenticationFailed() {
                    // Keep prompt open for retry; final failure/cancel triggers onAuthenticationError.
                }
            },
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("FreshWarden")
            .setSubtitle(reason)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        activity.runOnUiThread {
            try {
                prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
            } catch (e: Exception) {
                if (replied.compareAndSet(false, true)) {
                    result.error(
                        "KEYSTORE_ERROR",
                        e.message ?: "Failed to launch biometric enrollment prompt.",
                        null,
                    )
                }
            }
        }
    }

    private fun handleClearBiometricUserKey(call: MethodCall, result: MethodChannel.Result) {
        val accountId = call.argument<String>("accountId")?.takeIf { it.isNotEmpty() }
            ?: keystoreStore.findStoredAccountId()
        try {
            if (!accountId.isNullOrEmpty()) {
                keystoreStore.deleteWrappedUserKey(accountId)
            }
            result.success(null)
        } catch (e: Exception) {
            result.error("KEYSTORE_ERROR", e.message ?: "Failed to clear wrapped biometric key.", null)
        }
    }

    private fun sha256(value: String): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))

    companion object {
        const val CHANNEL_NAME = "com.freshwarden/mobile_platform"
        private const val BIOMETRIC_USER_KEY_SECRET = "biometric_user_key"
        private const val EXTRA_IS_SENSITIVE_COMPAT = "android.content.extra.IS_SENSITIVE"

        private val clipboardLock = Any()
        private val appMainHandler = Handler(Looper.getMainLooper())
        private var pendingClearRunnable: Runnable? = null
        private var pendingClearDigest: ByteArray? = null

        private fun scheduleClipboardClear(
            appContext: Context,
            copiedDigest: ByteArray,
            delayMs: Long,
        ) {
            synchronized(clipboardLock) {
                pendingClearRunnable?.let(appMainHandler::removeCallbacks)
                pendingClearDigest?.fill(0)
                pendingClearDigest = copiedDigest

                lateinit var clearRunnable: Runnable
                clearRunnable = Runnable {
                    try {
                        val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE)
                            as? ClipboardManager ?: return@Runnable
                        val primaryClip = clipboard.primaryClip
                        if (primaryClip == null) {
                            // Android 10+ blocks background clipboard reads; clear fail-closed.
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                                clipboard.clearPrimaryClip()
                            }
                            return@Runnable
                        }
                        val currentText = primaryClip
                            .takeIf { it.itemCount > 0 }
                            ?.getItemAt(0)
                            ?.text
                            ?.toString()
                        val currentDigest = currentText?.let {
                            MessageDigest.getInstance("SHA-256")
                                .digest(it.toByteArray(Charsets.UTF_8))
                        }
                        try {
                            if (currentDigest != null &&
                                MessageDigest.isEqual(currentDigest, copiedDigest)
                            ) {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                                    clipboard.clearPrimaryClip()
                                } else {
                                    clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                                }
                            }
                        } finally {
                            currentDigest?.fill(0)
                        }
                    } finally {
                        synchronized(clipboardLock) {
                            copiedDigest.fill(0)
                            if (pendingClearRunnable === clearRunnable) {
                                pendingClearRunnable = null
                                pendingClearDigest = null
                            }
                        }
                    }
                }
                pendingClearRunnable = clearRunnable
                appMainHandler.postDelayed(clearRunnable, delayMs)
            }
        }
    }
}
