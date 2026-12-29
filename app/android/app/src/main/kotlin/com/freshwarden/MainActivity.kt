package com.freshwarden

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.result.contract.ActivityResultContracts
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine

/**
 * Host `FlutterFragmentActivity` (required by `androidx.biometric.BiometricPrompt`).
 * Registers `com.freshwarden/mobile_platform` without enabling any desktop plugins.
 */
class MainActivity : FlutterFragmentActivity() {
    private var mobilePlatformChannel: MobilePlatformChannel? = null
    private var pendingQrCallback: ((String?, String?, String?) -> Unit)? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Prevent vault contents from appearing in screenshots and Recents thumbnails.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    private val qrScanLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { activityResult ->
        val callback = pendingQrCallback
        pendingQrCallback = null
        if (callback == null) return@registerForActivityResult
        when (activityResult.resultCode) {
            Activity.RESULT_OK -> {
                val scanned = activityResult.data
                    ?.getStringExtra(QrScannerActivity.EXTRA_SCAN_RESULT)
                    ?.takeIf { it.isNotBlank() }
                callback(scanned, null, null)
            }
            QrScannerActivity.RESULT_SCAN_ERROR -> {
                val code = activityResult.data
                    ?.getStringExtra(QrScannerActivity.EXTRA_ERROR_CODE)
                    ?: QrScannerActivity.ERROR_SCANNER_UNAVAILABLE
                val message = activityResult.data
                    ?.getStringExtra(QrScannerActivity.EXTRA_ERROR_MESSAGE)
                    ?: "Failed to launch in-app QR scanner."
                callback(null, code, message)
            }
            else -> callback(null, null, null)
        }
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

    private fun launchQrScanner(callback: (String?, String?, String?) -> Unit) {
        if (pendingQrCallback != null) {
            callback(null, null, null)
            return
        }
        val intent = Intent(this, QrScannerActivity::class.java)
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
        callback?.invoke(null, null, null)
    }
}
