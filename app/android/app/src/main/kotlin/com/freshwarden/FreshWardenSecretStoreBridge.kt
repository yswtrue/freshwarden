package com.freshwarden

import androidx.annotation.Keep

/**
 * Registers the app's [AndroidKeystoreStore] instance as `fw-frb`'s native
 * `CallbackSecretStore` so embedded Rust core calls stay inside native/Keystore
 * memory and never pass secret blobs through the Dart isolate.
 */
@Keep
object FreshWardenSecretStoreBridge {
    init {
        System.loadLibrary("fw_frb")
    }

    @Keep
    @JvmStatic
    private external fun nativeRegister(store: AndroidKeystoreStore): Boolean

    @Synchronized
    fun register(store: AndroidKeystoreStore): Boolean = nativeRegister(store)
}
