package com.freshwarden

/**
 * Registers the app's [AndroidKeystoreStore] instance as `fw-frb`'s native
 * `CallbackSecretStore` so embedded Rust core calls stay inside native/Keystore
 * memory and never pass secret blobs through the Dart isolate.
 */
object FreshWardenSecretStoreBridge {
    init {
        System.loadLibrary("fw_frb")
    }

    @JvmStatic
    private external fun nativeRegister(store: AndroidKeystoreStore): Boolean

    @Synchronized
    fun register(store: AndroidKeystoreStore): Boolean = nativeRegister(store)
}
