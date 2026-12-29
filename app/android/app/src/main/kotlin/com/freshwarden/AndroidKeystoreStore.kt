package com.freshwarden

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import androidx.annotation.Keep
import java.io.File
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore-backed AES-256-GCM storage for:
 * 1. The biometric-bound wrapped `UserKey` unlocked strictly via `BiometricPrompt.CryptoObject`
 *    (used by `FreshWardenAutofillService` and `FreshWardenCredentialProviderService`, zero Argon2id).
 * 2. General app-private secrets accessed strictly over native JNI (`FreshWardenSecretStoreBridge`)
 *    so secret blobs never cross the Dart isolate.
 *
 * Security invariants:
 * - Only ciphertext + 12-byte GCM IV are persisted in `MODE_PRIVATE` SharedPreferences.
 * - Never logs keys, secrets, or account secret blobs.
 * - Biometric key requires `AUTH_BIOMETRIC_STRONG` (API 30+) / per-operation auth (`-1`, API 26-29)
 *   and is invalidated on biometric enrollment changes.
 */
class AndroidKeystoreStore(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Resolves the shared read-only SQLite ciphertext mirror inside `noBackupFilesDir`. */
    fun sharedVaultDatabaseFile(): File = File(appContext.noBackupFilesDir, VAULT_DB_FILE_NAME)

    fun findStoredAccountId(): String? {
        return synchronized(keystoreLock) {
            prefs.getString(ACTIVE_ACCOUNT_KEY, null)?.takeIf { it.isNotEmpty() }
        }
    }

    fun hasWrappedUserKey(accountId: String? = findStoredAccountId()): Boolean {
        return synchronized(keystoreLock) {
            if (accountId.isNullOrEmpty()) return@synchronized false
            prefs.contains(wrappedUserKeyPrefKey(accountId))
        }
    }

    /**
     * Prepares an encryption `Cipher` for wrapping a `UserKey` inside `BiometricPrompt.CryptoObject`.
     *
     * If the existing biometric-bound Keystore key was permanently invalidated (for example after
     * adding or removing fingerprints/face biometrics in Android Settings), deletes the stale
     * alias, purges all stale wrapped `UserKey` entries and the active account pointer from
     * preferences, regenerates a fresh biometric-bound key, and retries initialization once.
     */
    fun prepareUserKeyEncryptCipher(): Cipher {
        return synchronized(keystoreLock) {
            val key = getOrCreateBiometricKey()
            try {
                initEncryptCipher(key)
            } catch (_: KeyPermanentlyInvalidatedException) {
                recreateBiometricEncryptCipher()
            } catch (_: InvalidKeyException) {
                recreateBiometricEncryptCipher()
            }
        }
    }

    private fun initEncryptCipher(key: SecretKey): Cipher =
        Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, key)
        }

    private fun recreateBiometricEncryptCipher(): Cipher {
        return synchronized(keystoreLock) {
            loadKeyStore().deleteEntry(USER_KEY_ALIAS)
            purgeWrappedUserKeys()
            val newKey = generateAesGcmKey(alias = USER_KEY_ALIAS, requireBiometric = true)
            initEncryptCipher(newKey)
        }
    }

    private fun purgeWrappedUserKeys() {
        synchronized(keystoreLock) {
            val editor = prefs.edit()
            for (key in prefs.all.keys) {
                if (key.startsWith(WRAPPED_USER_KEY_PREFIX)) {
                    editor.remove(key)
                }
            }
            editor.remove(ACTIVE_ACCOUNT_KEY)
            check(editor.commit()) { "Failed to commit purge of wrapped UserKey entries." }
        }
    }

    /** Prepares a decryption `Cipher` for unwrapping the stored `UserKey` via `BiometricPrompt.CryptoObject`. */
    fun prepareUserKeyDecryptCipher(accountId: String): Cipher? {
        return synchronized(keystoreLock) {
            val encoded = prefs.getString(wrappedUserKeyPrefKey(accountId), null)
                ?: return@synchronized null
            val envelope = decodeEnvelope(encoded) ?: return@synchronized null
            val key = getBiometricKey() ?: return@synchronized null
            try {
                Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                    init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, envelope.iv))
                }
            } finally {
                envelope.iv.fill(0)
                envelope.ciphertext.fill(0)
            }
        }
    }

    /** Encrypts and persists `userKey` using an authenticated `BiometricPrompt.CryptoObject` cipher. */
    fun finishWrapAndStoreUserKey(accountId: String, userKey: ByteArray, authenticatedCipher: Cipher) {
        synchronized(keystoreLock) {
            require(accountId.isNotEmpty()) { "accountId must be non-empty." }
            require(userKey.isNotEmpty()) { "userKey must be non-empty." }
            val keyCopy = userKey.copyOf()
            try {
                authenticatedCipher.updateAAD(secretAad(accountId, WRAPPED_USER_KEY_AAD_KEY))
                val ciphertext = authenticatedCipher.doFinal(keyCopy)
                val iv = authenticatedCipher.iv
                val encoded = encodeEnvelope(ENVELOPE_VERSION, iv, ciphertext)
                check(
                    prefs.edit()
                        .putString(wrappedUserKeyPrefKey(accountId), encoded)
                        .putString(ACTIVE_ACCOUNT_KEY, accountId)
                        .commit(),
                ) { "Failed to commit wrapped UserKey." }
            } finally {
                keyCopy.fill(0)
            }
        }
    }

    /**
     * Unwraps the stored `UserKey` using an authenticated `BiometricPrompt.CryptoObject` cipher.
     * Callers MUST call `fill(0)` on the returned `ByteArray` in a `finally` block.
     */
    fun finishUnwrapUserKey(accountId: String, authenticatedCipher: Cipher): ByteArray {
        return synchronized(keystoreLock) {
            val encoded = prefs.getString(wrappedUserKeyPrefKey(accountId), null)
                ?: throw IllegalStateException("No wrapped UserKey stored for account.")
            val envelope = decodeEnvelope(encoded)
                ?: throw IllegalStateException("Stored wrapped UserKey envelope is corrupted.")
            try {
                if (envelope.version == ENVELOPE_VERSION) {
                    authenticatedCipher.updateAAD(secretAad(accountId, WRAPPED_USER_KEY_AAD_KEY))
                }
                authenticatedCipher.doFinal(envelope.ciphertext)
            } finally {
                envelope.iv.fill(0)
                envelope.ciphertext.fill(0)
            }
        }
    }

    fun deleteWrappedUserKey(accountId: String) {
        synchronized(keystoreLock) {
            val editor = prefs.edit().remove(wrappedUserKeyPrefKey(accountId))
            if (prefs.getString(ACTIVE_ACCOUNT_KEY, null) == accountId) {
                editor.remove(ACTIVE_ACCOUNT_KEY)
            }
            check(editor.commit()) { "Failed to commit wrapped UserKey deletion." }
        }
    }

    fun hasSecret(accountId: String, key: String): Boolean {
        return synchronized(keystoreLock) {
            if (accountId.isEmpty() || key.isEmpty()) return@synchronized false
            prefs.contains(secretPrefKey(accountId, key))
        }
    }

    /** Stores an app-private Keystore AES-256-GCM encrypted secret blob bound to `(accountId, key)` via AAD. */
    @Keep
    fun setSecret(accountId: String, key: String, plaintext: ByteArray) {
        synchronized(keystoreLock) {
            require(accountId.isNotEmpty()) { "accountId must be non-empty." }
            require(key.isNotEmpty()) { "key must be non-empty." }
            val plainCopy = plaintext.copyOf()
            try {
                val secretKey = getOrCreateSecretStoreKey()
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, secretKey)
                    updateAAD(secretAad(accountId, key))
                }
                val ciphertext = cipher.doFinal(plainCopy)
                val encoded = encodeEnvelope(ENVELOPE_VERSION, cipher.iv, ciphertext)
                check(prefs.edit().putString(secretPrefKey(accountId, key), encoded).commit()) {
                    "Failed to commit encrypted secret blob."
                }
            } finally {
                plainCopy.fill(0)
            }
        }
    }

    /** Reads and decrypts an app-private secret blob (v2 AAD-bound or backward-compatible v1), or returns `null` if absent. */
    @Keep
    fun getSecret(accountId: String, key: String): ByteArray? {
        return synchronized(keystoreLock) {
            require(accountId.isNotEmpty()) { "accountId must be non-empty." }
            require(key.isNotEmpty()) { "key must be non-empty." }
            val encoded = prefs.getString(secretPrefKey(accountId, key), null)
                ?: return@synchronized null
            val envelope = decodeEnvelope(encoded) ?: return@synchronized null
            val secretKey = getSecretStoreKey() ?: return@synchronized null
            try {
                val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                    init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, envelope.iv))
                    if (envelope.version == ENVELOPE_VERSION) {
                        updateAAD(secretAad(accountId, key))
                    }
                }
                cipher.doFinal(envelope.ciphertext)
            } finally {
                envelope.iv.fill(0)
                envelope.ciphertext.fill(0)
            }
        }
    }

    @Keep
    fun deleteSecret(accountId: String, key: String) {
        synchronized(keystoreLock) {
            require(accountId.isNotEmpty()) { "accountId must be non-empty." }
            require(key.isNotEmpty()) { "key must be non-empty." }
            check(prefs.edit().remove(secretPrefKey(accountId, key)).commit()) {
                "Failed to commit secret deletion."
            }
        }
    }

    /**
     * Reports whether an existing biometric wrapping key resides in TEE/StrongBox hardware.
     * Does not eagerly create a Keystore key during read-only capability queries.
     * Returns `"hardwareBound"`, `"softwareGated"`, `"uninitialized"`, or `"unavailable"`.
     */
    fun biometricKeyAssurance(): String {
        return synchronized(keystoreLock) {
            try {
                val key = getBiometricKey() ?: return@synchronized "uninitialized"
                val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                val keyInfo = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
                val hardwareBacked = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                        keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
                } else {
                    @Suppress("DEPRECATION")
                    keyInfo.isInsideSecureHardware
                }
                if (hardwareBacked) "hardwareBound" else "softwareGated"
            } catch (_: Exception) {
                "unavailable"
            }
        }
    }

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun getBiometricKey(): SecretKey? {
        val ks = loadKeyStore()
        return ks.getKey(USER_KEY_ALIAS, null) as? SecretKey
    }

    private fun getOrCreateBiometricKey(): SecretKey {
        getBiometricKey()?.let { return it }
        return generateAesGcmKey(alias = USER_KEY_ALIAS, requireBiometric = true)
    }

    private fun getSecretStoreKey(): SecretKey? {
        val ks = loadKeyStore()
        return ks.getKey(SECRET_STORE_ALIAS, null) as? SecretKey
    }

    private fun getOrCreateSecretStoreKey(): SecretKey {
        getSecretStoreKey()?.let { return it }
        return generateAesGcmKey(alias = SECRET_STORE_ALIAS, requireBiometric = false)
    }

    private fun generateAesGcmKey(alias: String, requireBiometric: Boolean): SecretKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return generateKeyWithSpec(
                    alias = alias,
                    requireBiometric = requireBiometric,
                    useStrongBox = true,
                )
            } catch (_: StrongBoxUnavailableException) {
                // Fall back to TEE-backed Android Keystore when StrongBox is unavailable.
            } catch (_: ProviderException) {
                // Some devices/emulators throw ProviderException instead of StrongBoxUnavailableException.
            }
        }
        return generateKeyWithSpec(
            alias = alias,
            requireBiometric = requireBiometric,
            useStrongBox = false,
        )
    }

    private fun generateKeyWithSpec(
        alias: String,
        requireBiometric: Boolean,
        useStrongBox: Boolean,
    ): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        if (requireBiometric) {
            builder.setUserAuthenticationRequired(true)
            builder.setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(true)
        }

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(builder.build())
        return generator.generateKey()
    }

    private data class Envelope(val version: Byte, val iv: ByteArray, val ciphertext: ByteArray)

    private fun secretAad(accountId: String, key: String): ByteArray {
        val accountBytes = accountId.toByteArray(Charsets.UTF_8)
        val keyBytes = key.toByteArray(Charsets.UTF_8)
        return "v2:${accountBytes.size}:$accountId:${keyBytes.size}:$key".toByteArray(Charsets.UTF_8)
    }

    private fun encodeEnvelope(version: Byte, iv: ByteArray, ciphertext: ByteArray): String {
        val out = ByteArray(2 + iv.size + ciphertext.size)
        out[0] = version
        out[1] = iv.size.toByte()
        System.arraycopy(iv, 0, out, 2, iv.size)
        System.arraycopy(ciphertext, 0, out, 2 + iv.size, ciphertext.size)
        return try {
            Base64.encodeToString(out, Base64.NO_WRAP)
        } finally {
            out.fill(0)
        }
    }

    private fun decodeEnvelope(encoded: String): Envelope? {
        val raw = try {
            Base64.decode(encoded, Base64.NO_WRAP)
        } catch (_: IllegalArgumentException) {
            return null
        }
        return try {
            if (raw.size < 3) return null
            val version = raw[0]
            if (version != ENVELOPE_VERSION_V1 && version != ENVELOPE_VERSION) return null
            val ivLen = raw[1].toInt() and 0xFF
            if (ivLen != GCM_IV_BYTES || raw.size <= 2 + ivLen) return null
            val iv = raw.copyOfRange(2, 2 + ivLen)
            val ciphertext = raw.copyOfRange(2 + ivLen, raw.size)
            Envelope(version, iv, ciphertext)
        } finally {
            raw.fill(0)
        }
    }

    private fun wrappedUserKeyPrefKey(accountId: String): String =
        "$WRAPPED_USER_KEY_PREFIX${sha256Hex("${accountId.length}:$accountId")}"

    private fun secretPrefKey(accountId: String, key: String): String =
        "sec_${sha256Hex("${accountId.length}:$accountId:${key.length}:$key")}"

    private fun sha256Hex(value: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
        return buildString(digest.size * 2) {
            for (b in digest) {
                append(HEX_CHARS[(b.toInt() ushr 4) and 0x0F])
                append(HEX_CHARS[b.toInt() and 0x0F])
            }
        }
    }

    companion object {
        private val keystoreLock = Any()
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val USER_KEY_ALIAS = "freshwarden.user_key_wrapper"
        private const val SECRET_STORE_ALIAS = "freshwarden.secret_store_wrapper"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "freshwarden_keystore_prefs"
        private const val ACTIVE_ACCOUNT_KEY = "active_account_id"
        private const val WRAPPED_USER_KEY_PREFIX = "wrapped_uk_"
        private const val VAULT_DB_FILE_NAME = "vault.db"
        private const val WRAPPED_USER_KEY_AAD_KEY = "__wrapped_user_key__"
        private const val ENVELOPE_VERSION_V1: Byte = 0x01
        private const val ENVELOPE_VERSION: Byte = 0x02
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private val HEX_CHARS = "0123456789abcdef".toCharArray()
    }
}
