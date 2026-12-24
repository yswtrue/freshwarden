package com.freshwarden

import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine

/**
 * Host `FlutterFragmentActivity` (required by `androidx.biometric.BiometricPrompt`).
 * Registers `com.freshwarden/mobile_platform` without enabling any desktop plugins.
 */
class MainActivity : FlutterFragmentActivity() {
    private var mobilePlatformChannel: MobilePlatformChannel? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val keystoreStore = AndroidKeystoreStore(this)
        check(FreshWardenSecretStoreBridge.register(keystoreStore)) {
            "Failed to register Android Keystore SecretStore bridge."
        }
        val platformChannel = MobilePlatformChannel(this, keystoreStore)
        platformChannel.attach(flutterEngine.dartExecutor.binaryMessenger)
        mobilePlatformChannel = platformChannel
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        mobilePlatformChannel?.detach()
        mobilePlatformChannel = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    override fun onDestroy() {
        mobilePlatformChannel?.detach()
        mobilePlatformChannel = null
        super.onDestroy()
    }
}
