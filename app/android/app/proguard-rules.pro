# FreshWarden Android R8 / ProGuard keep rules.
#
# Preserves JNI classes and methods called from Rust (`core/crates/fw-frb/src/android_secret_store.rs`)
# and C (`app/android/app/src/main/cpp/fw_ffi_jni.c`).

-keep class com.freshwarden.FreshWardenSecretStoreBridge {
    private static native boolean nativeRegister(com.freshwarden.AndroidKeystoreStore);
    public static boolean register(com.freshwarden.AndroidKeystoreStore);
}

-keep class com.freshwarden.AndroidKeystoreStore {
    public byte[] getSecret(java.lang.String, java.lang.String);
    public void setSecret(java.lang.String, java.lang.String, byte[]);
    public void deleteSecret(java.lang.String, java.lang.String);
}

-keep class com.freshwarden.FreshWardenFfi {
    native <methods>;
}

# Keep Autofill and Credential Provider services and unlock activities referenced by AndroidManifest.xml.
-keep class com.freshwarden.MainActivity { *; }
-keep class com.freshwarden.QrScannerActivity { *; }
-keep class com.freshwarden.FreshWardenAutofillService { *; }
-keep class com.freshwarden.AutofillUnlockActivity { *; }
-keep class com.freshwarden.FreshWardenCredentialProviderService { *; }
-keep class com.freshwarden.CredentialProviderUnlockActivity { *; }

# Keep @Keep-annotated APIs and JNI native declarations across the project.
-keepattributes *Annotation*
-keep @androidx.annotation.Keep class * { *; }
-keepclassmembers class * {
    @androidx.annotation.Keep <methods>;
    @androidx.annotation.Keep <fields>;
}
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}
