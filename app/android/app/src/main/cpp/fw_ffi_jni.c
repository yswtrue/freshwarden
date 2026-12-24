#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "freshwarden_ffi.h"

#define FW_MAX_USER_KEY_LEN 4096

/* Volatile byte-wise wipe so optimizing compilers cannot elide zeroization. */
static void fw_zeroize_bytes(void* ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    volatile uint8_t* p = (volatile uint8_t*)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

static FwFfiHandle* fw_cast_handle(jlong handle) {
    if (handle == 0) {
        return NULL;
    }
    return (FwFfiHandle*)(uintptr_t)handle;
}

static jint fw_emit_and_free_json(
    JNIEnv* env,
    jobjectArray out_json,
    char* json_ptr,
    FwFfiResult status
) {
    if (status != FW_FFI_OK) {
        if (json_ptr != NULL) {
            fw_ffi_string_free(json_ptr);
        }
        return (jint)status;
    }
    if (json_ptr == NULL) {
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    jstring j_json = (*env)->NewStringUTF(env, json_ptr);
    /* Always zeroize and free Rust-owned UTF-8 buffer immediately after copying. */
    fw_ffi_string_free(json_ptr);

    if (j_json == NULL || (*env)->ExceptionCheck(env)) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    (*env)->SetObjectArrayElement(env, out_json, 0, j_json);
    (*env)->DeleteLocalRef(env, j_json);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return (jint)FW_FFI_INTERNAL_ERROR;
    }
    return (jint)FW_FFI_OK;
}

static int fw_prepare_out_json(JNIEnv* env, jobjectArray out_json) {
    if (out_json == NULL || (*env)->GetArrayLength(env, out_json) < 1) {
        return 0;
    }
    (*env)->SetObjectArrayElement(env, out_json, 0, NULL);
    return !(*env)->ExceptionCheck(env);
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativeOpenReadonly(
    JNIEnv* env,
    jobject thiz,
    jstring db_path,
    jlongArray out_handle
) {
    (void)thiz;
    if (out_handle == NULL || (*env)->GetArrayLength(env, out_handle) < 1) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    jlong zero = 0;
    (*env)->SetLongArrayRegion(env, out_handle, 0, 1, &zero);

    if (db_path == NULL) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    const char* path_c = (*env)->GetStringUTFChars(env, db_path, NULL);
    if (path_c == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    FwFfiHandle* handle = NULL;
    FwFfiResult status = fw_ffi_open_readonly(path_c, &handle);
    (*env)->ReleaseStringUTFChars(env, db_path, path_c);

    if (status == FW_FFI_OK && handle != NULL) {
        jlong ptr_val = (jlong)(uintptr_t)handle;
        (*env)->SetLongArrayRegion(env, out_handle, 0, 1, &ptr_val);
        return (jint)FW_FFI_OK;
    }
    if (handle != NULL) {
        fw_ffi_lock_and_free(handle);
    }
    return (jint)(status == FW_FFI_OK ? FW_FFI_INTERNAL_ERROR : status);
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativeUnlockWithWrappedKey(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jstring account_id,
    jbyteArray user_key
) {
    (void)thiz;
    FwFfiHandle* h = fw_cast_handle(handle);
    if (h == NULL) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    if (account_id == NULL || user_key == NULL) {
        /* Fail closed: let fw-ffi drop any previously unlocked session on handle. */
        return (jint)fw_ffi_unlock_with_wrapped_key(h, NULL, NULL, 0);
    }

    jsize key_len = (*env)->GetArrayLength(env, user_key);
    if (key_len <= 0 || key_len > FW_MAX_USER_KEY_LEN) {
        return (jint)fw_ffi_unlock_with_wrapped_key(h, NULL, NULL, 0);
    }

    const char* account_c = (*env)->GetStringUTFChars(env, account_id, NULL);
    if (account_c == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        (void)fw_ffi_unlock_with_wrapped_key(h, NULL, NULL, 0);
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    jboolean is_copy = JNI_FALSE;
    jbyte* elems = (*env)->GetByteArrayElements(env, user_key, &is_copy);
    if (elems == NULL) {
        (*env)->ReleaseStringUTFChars(env, account_id, account_c);
        (void)fw_ffi_unlock_with_wrapped_key(h, NULL, NULL, 0);
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    uint8_t* key_copy = (uint8_t*)malloc((size_t)key_len);
    if (key_copy == NULL) {
        if (is_copy == JNI_TRUE) {
            fw_zeroize_bytes(elems, (size_t)key_len);
        }
        (*env)->ReleaseByteArrayElements(env, user_key, elems, JNI_ABORT);
        (*env)->ReleaseStringUTFChars(env, account_id, account_c);
        (void)fw_ffi_unlock_with_wrapped_key(h, NULL, NULL, 0);
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    memcpy(key_copy, elems, (size_t)key_len);
    if (is_copy == JNI_TRUE) {
        fw_zeroize_bytes(elems, (size_t)key_len);
    }
    (*env)->ReleaseByteArrayElements(env, user_key, elems, JNI_ABORT);

    FwFfiResult status = fw_ffi_unlock_with_wrapped_key(
        h,
        account_c,
        key_copy,
        (size_t)key_len
    );

    fw_zeroize_bytes(key_copy, (size_t)key_len);
    free(key_copy);
    (*env)->ReleaseStringUTFChars(env, account_id, account_c);
    return (jint)status;
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativeSessionStatus(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jobjectArray out_json
) {
    (void)thiz;
    if (!fw_prepare_out_json(env, out_json)) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    FwFfiHandle* h = fw_cast_handle(handle);
    if (h == NULL) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    char* json_ptr = NULL;
    FwFfiResult status = fw_ffi_session_status(h, &json_ptr);
    return fw_emit_and_free_json(env, out_json, json_ptr, status);
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativeMatchDomain(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jstring url,
    jobjectArray out_json
) {
    (void)thiz;
    if (!fw_prepare_out_json(env, out_json)) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    FwFfiHandle* h = fw_cast_handle(handle);
    if (h == NULL || url == NULL) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    const char* url_c = (*env)->GetStringUTFChars(env, url, NULL);
    if (url_c == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        return (jint)FW_FFI_INTERNAL_ERROR;
    }
    char* json_ptr = NULL;
    FwFfiResult status = fw_ffi_match_domain(h, url_c, &json_ptr);
    (*env)->ReleaseStringUTFChars(env, url, url_c);
    return fw_emit_and_free_json(env, out_json, json_ptr, status);
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativeGetCredential(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jstring cipher_id,
    jobjectArray out_json
) {
    (void)thiz;
    if (!fw_prepare_out_json(env, out_json)) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    FwFfiHandle* h = fw_cast_handle(handle);
    if (h == NULL || cipher_id == NULL) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    const char* id_c = (*env)->GetStringUTFChars(env, cipher_id, NULL);
    if (id_c == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        return (jint)FW_FFI_INTERNAL_ERROR;
    }
    char* json_ptr = NULL;
    FwFfiResult status = fw_ffi_get_credential(h, id_c, &json_ptr);
    (*env)->ReleaseStringUTFChars(env, cipher_id, id_c);
    return fw_emit_and_free_json(env, out_json, json_ptr, status);
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativePasskeyAssert(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jstring req_json,
    jobjectArray out_json
) {
    (void)thiz;
    if (!fw_prepare_out_json(env, out_json)) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    FwFfiHandle* h = fw_cast_handle(handle);
    if (h == NULL || req_json == NULL) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    const char* req_c = (*env)->GetStringUTFChars(env, req_json, NULL);
    if (req_c == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        return (jint)FW_FFI_INTERNAL_ERROR;
    }
    char* json_ptr = NULL;
    FwFfiResult status = fw_ffi_passkey_assert(h, req_c, &json_ptr);
    (*env)->ReleaseStringUTFChars(env, req_json, req_c);
    return fw_emit_and_free_json(env, out_json, json_ptr, status);
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativePasskeyAssertClientDataHash(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jstring req_json,
    jobjectArray out_json
) {
    (void)thiz;
    if (!fw_prepare_out_json(env, out_json)) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    FwFfiHandle* h = fw_cast_handle(handle);
    if (h == NULL || req_json == NULL) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    const char* req_c = (*env)->GetStringUTFChars(env, req_json, NULL);
    if (req_c == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        return (jint)FW_FFI_INTERNAL_ERROR;
    }
    char* json_ptr = NULL;
    FwFfiResult status = fw_ffi_passkey_assert_client_data_hash(h, req_c, &json_ptr);
    (*env)->ReleaseStringUTFChars(env, req_json, req_c);
    return fw_emit_and_free_json(env, out_json, json_ptr, status);
}

JNIEXPORT void JNICALL
Java_com_freshwarden_FreshWardenFfi_nativeLockAndFree(
    JNIEnv* env,
    jobject thiz,
    jlong handle
) {
    (void)env;
    (void)thiz;
    FwFfiHandle* h = fw_cast_handle(handle);
    if (h != NULL) {
        fw_ffi_lock_and_free(h);
    }
}

JNIEXPORT void JNICALL
Java_com_freshwarden_FreshWardenFfi_nativeStringFree(
    JNIEnv* env,
    jobject thiz,
    jlong str_ptr
) {
    (void)env;
    (void)thiz;
    if (str_ptr != 0) {
        fw_ffi_string_free((char*)(uintptr_t)str_ptr);
    }
}
