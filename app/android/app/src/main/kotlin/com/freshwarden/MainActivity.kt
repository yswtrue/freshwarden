package com.freshwarden

import android.app.Activity
import android.content.Intent
import androidx.activity.result.contract.ActivityResultContracts
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine

/**
 * Host `FlutterFragmentActivity` (required by `androidx.biometric.BiometricPrompt`).
 * Registers `com.freshwarden/mobile_platform` without enabling any desktop plugins.
 */
class MainActivity : FlutterFragmentActivity() {
    private var mobilePlatformChannel: MobilePlatformChannel? = null
    private var pendingQrCallback: ((String?) -> Unit)? = null

    private val qrScanLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { activityResult ->
        val callback = pendingQrCallback
        pendingQrCallback = null
        if (callback == null) return@registerForActivityResult
        val scanned = if (activityResult.resultCode == Activity.RESULT_OK) {
            activityResult.data?.getStringExtra("SCAN_RESULT")?.takeIf { it.isNotBlank() }
        } else {
            null
        }
        callback(scanned)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val keystoreStore = AndroidKeystoreStore(this)
        check(FreshWardenSecretStoreBridge.register(keystoreStore)) {
            "Failed to register Android Keystore SecretStore bridge."
        }
        val platformChannel = MobilePlatformChannel(this, keystoreStore)
        platformChannel.onScanQrCode = { callback -> launchQrScanner(callback) }
        platformChannel.attach(flutterEngine.dartExecutor.binaryMessenger)
        mobilePlatformChannel = platformChannel
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        cancelPendingQrCallback()
        mobilePlatformChannel?.onScanQrCode = null
        mobilePlatformChannel?.detach()
        mobilePlatformChannel = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    override fun onDestroy() {
        cancelPendingQrCallback()
        mobilePlatformChannel?.onScanQrCode = null
        mobilePlatformChannel?.detach()
        mobilePlatformChannel = null
        super.onDestroy()
    }

    private fun launchQrScanner(callback: (String?) -> Unit) {
        if (pendingQrCallback != null) {
            callback(null)
            return
        }
        val intent = Intent(MobilePlatformChannel.ZXING_SCAN_ACTION).apply {
            putExtra("SCAN_MODE", "QR_CODE_MODE")
        }
        if (intent.resolveActivity(packageManager) == null) {
            callback(null)
            return
        }
        pendingQrCallback = callback
        try {
            qrScanLauncher.launch(intent)
        } catch (_: Exception) {
            cancelPendingQrCallback()
        }
    }

    private fun cancelPendingQrCallback() {
        val callback = pendingQrCallback
        pendingQrCallback = null
        callback?.invoke(null)
    }
}
