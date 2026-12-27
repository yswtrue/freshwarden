#include <jni.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "freshwarden_ffi.h"

#define FW_MAX_USER_KEY_LEN 4096
#define FW_MAX_UTF8_ARG_LEN (16 * 1024 * 1024)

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

static void fw_clear_exception(JNIEnv* env) {
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }
}

static FwFfiHandle* fw_cast_handle(jlong handle) {
    if (handle == 0) {
        return NULL;
    }
    return (FwFfiHandle*)(uintptr_t)handle;
}

static int fw_set_long_out(JNIEnv* env, jlongArray out_handle, jlong value) {
    (*env)->SetLongArrayRegion(env, out_handle, 0, 1, &value);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return 0;
    }
    return 1;
}

static int fw_prepare_out_json(JNIEnv* env, jobjectArray out_json) {
    if (out_json == NULL) {
        return 0;
    }
    jsize len = (*env)->GetArrayLength(env, out_json);
    if ((*env)->ExceptionCheck(env) || len < 1) {
        fw_clear_exception(env);
        return 0;
    }
    (*env)->SetObjectArrayElement(env, out_json, 0, NULL);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return 0;
    }
    return 1;
}

/*
 * Copies a standard UTF-8 jbyteArray into a NUL-terminated C buffer.
 * Rejects embedded NUL bytes with FW_FFI_INVALID_ARG. Avoids JNI Modified UTF-8
 * (GetStringUTFChars / NewStringUTF), which corrupts/aborts on 4-byte UTF-8.
 * Caller must zeroize (*out_len + 1) bytes and free(*out_str) on FW_FFI_OK.
 */
static FwFfiResult fw_copy_utf8_arg(
    JNIEnv* env,
    jbyteArray arr,
    char** out_str,
    size_t* out_len
) {
    if (out_str == NULL || out_len == NULL) {
        return FW_FFI_INVALID_ARG;
    }
    *out_str = NULL;
    *out_len = 0;

    if (arr == NULL) {
        return FW_FFI_INVALID_ARG;
    }
    jsize raw_len = (*env)->GetArrayLength(env, arr);
    if ((*env)->ExceptionCheck(env) || raw_len < 0 || (size_t)raw_len > FW_MAX_UTF8_ARG_LEN) {
        fw_clear_exception(env);
        return FW_FFI_INVALID_ARG;
    }

    size_t len = (size_t)raw_len;
    char* buf = (char*)malloc(len + 1);
    if (buf == NULL) {
        return FW_FFI_INTERNAL_ERROR;
    }

    if (len > 0) {
        jboolean is_copy = JNI_FALSE;
        jbyte* elems = (*env)->GetByteArrayElements(env, arr, &is_copy);
        if (elems == NULL || (*env)->ExceptionCheck(env)) {
            fw_clear_exception(env);
            free(buf);
            return FW_FFI_INTERNAL_ERROR;
        }
        if (memchr(elems, 0, len) != NULL) {
            if (is_copy == JNI_TRUE) {
                fw_zeroize_bytes(elems, len);
            }
            (*env)->ReleaseByteArrayElements(env, arr, elems, JNI_ABORT);
            free(buf);
            return FW_FFI_INVALID_ARG;
        }
        memcpy(buf, elems, len);
        if (is_copy == JNI_TRUE) {
            fw_zeroize_bytes(elems, len);
        }
        (*env)->ReleaseByteArrayElements(env, arr, elems, JNI_ABORT);
    }

    buf[len] = '\0';
    *out_str = buf;
    *out_len = len;
    return FW_FFI_OK;
}

static void fw_free_utf8_arg(char* buf, size_t len) {
    if (buf != NULL) {
        fw_zeroize_bytes(buf, len + 1);
        free(buf);
    }
}

/*
 * Copies exact standard UTF-8 bytes returned by fw-ffi into a jbyteArray and
 * immediately zeroizes/frees the Rust-owned string via fw_ffi_string_free.
 */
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

    size_t len = strlen(json_ptr);
    if (len > (size_t)INT32_MAX) {
        fw_ffi_string_free(json_ptr);
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    jbyteArray j_bytes = (*env)->NewByteArray(env, (jsize)len);
    if (j_bytes == NULL || (*env)->ExceptionCheck(env)) {
        fw_clear_exception(env);
        fw_ffi_string_free(json_ptr);
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    if (len > 0) {
        (*env)->SetByteArrayRegion(env, j_bytes, 0, (jsize)len, (const jbyte*)json_ptr);
    }
    /* Always zeroize and free Rust-owned UTF-8 buffer immediately after copying. */
    fw_ffi_string_free(json_ptr);

    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        (*env)->DeleteLocalRef(env, j_bytes);
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    (*env)->SetObjectArrayElement(env, out_json, 0, j_bytes);
    (*env)->DeleteLocalRef(env, j_bytes);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return (jint)FW_FFI_INTERNAL_ERROR;
    }
    return (jint)FW_FFI_OK;
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativeOpenReadonly(
    JNIEnv* env,
    jobject thiz,
    jbyteArray db_path_utf8,
    jlongArray out_handle
) {
    (void)thiz;
    if (out_handle == NULL) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    jsize out_len = (*env)->GetArrayLength(env, out_handle);
    if ((*env)->ExceptionCheck(env) || out_len < 1) {
        fw_clear_exception(env);
        return (jint)FW_FFI_INVALID_ARG;
    }
    if (!fw_set_long_out(env, out_handle, 0)) {
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    char* path_c = NULL;
    size_t path_len = 0;
    FwFfiResult arg_status = fw_copy_utf8_arg(env, db_path_utf8, &path_c, &path_len);
    if (arg_status != FW_FFI_OK) {
        return (jint)arg_status;
    }

    FwFfiHandle* handle = NULL;
    FwFfiResult status = fw_ffi_open_readonly(path_c, &handle);
    fw_free_utf8_arg(path_c, path_len);

    if (status == FW_FFI_OK && handle != NULL) {
        if (!fw_set_long_out(env, out_handle, (jlong)(uintptr_t)handle)) {
            fw_ffi_lock_and_free(handle);
            return (jint)FW_FFI_INTERNAL_ERROR;
        }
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
    jbyteArray account_id_utf8,
    jbyteArray user_key
) {
    (void)thiz;
    FwFfiHandle* h = fw_cast_handle(handle);
    if (h == NULL) {
        return (jint)FW_FFI_INVALID_ARG;
    }
    if (account_id_utf8 == NULL || user_key == NULL) {
        /* Fail closed: let fw-ffi drop any previously unlocked session on handle. */
        return (jint)fw_ffi_unlock_with_wrapped_key(h, NULL, NULL, 0);
    }

    jsize key_len = (*env)->GetArrayLength(env, user_key);
    if ((*env)->ExceptionCheck(env) || key_len <= 0 || key_len > FW_MAX_USER_KEY_LEN) {
        fw_clear_exception(env);
        return (jint)fw_ffi_unlock_with_wrapped_key(h, NULL, NULL, 0);
    }

    char* account_c = NULL;
    size_t account_len = 0;
    FwFfiResult arg_status = fw_copy_utf8_arg(env, account_id_utf8, &account_c, &account_len);
    if (arg_status != FW_FFI_OK) {
        (void)fw_ffi_unlock_with_wrapped_key(h, NULL, NULL, 0);
        return (jint)arg_status;
    }

    jboolean is_copy = JNI_FALSE;
    jbyte* elems = (*env)->GetByteArrayElements(env, user_key, &is_copy);
    if (elems == NULL || (*env)->ExceptionCheck(env)) {
        fw_clear_exception(env);
        fw_free_utf8_arg(account_c, account_len);
        (void)fw_ffi_unlock_with_wrapped_key(h, NULL, NULL, 0);
        return (jint)FW_FFI_INTERNAL_ERROR;
    }

    uint8_t* key_copy = (uint8_t*)malloc((size_t)key_len);
    if (key_copy == NULL) {
        if (is_copy == JNI_TRUE) {
            fw_zeroize_bytes(elems, (size_t)key_len);
        }
        (*env)->ReleaseByteArrayElements(env, user_key, elems, JNI_ABORT);
        fw_free_utf8_arg(account_c, account_len);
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
    fw_free_utf8_arg(account_c, account_len);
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
    jbyteArray url_utf8,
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
    char* url_c = NULL;
    size_t url_len = 0;
    FwFfiResult arg_status = fw_copy_utf8_arg(env, url_utf8, &url_c, &url_len);
    if (arg_status != FW_FFI_OK) {
        return (jint)arg_status;
    }
    char* json_ptr = NULL;
    FwFfiResult status = fw_ffi_match_domain(h, url_c, &json_ptr);
    fw_free_utf8_arg(url_c, url_len);
    return fw_emit_and_free_json(env, out_json, json_ptr, status);
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativeGetCredential(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jbyteArray cipher_id_utf8,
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
    char* id_c = NULL;
    size_t id_len = 0;
    FwFfiResult arg_status = fw_copy_utf8_arg(env, cipher_id_utf8, &id_c, &id_len);
    if (arg_status != FW_FFI_OK) {
        return (jint)arg_status;
    }
    char* json_ptr = NULL;
    FwFfiResult status = fw_ffi_get_credential(h, id_c, &json_ptr);
    fw_free_utf8_arg(id_c, id_len);
    return fw_emit_and_free_json(env, out_json, json_ptr, status);
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativeListPasskeys(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jbyteArray rp_id_utf8,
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
    char* rp_id_c = NULL;
    size_t rp_id_len = 0;
    FwFfiResult arg_status = fw_copy_utf8_arg(env, rp_id_utf8, &rp_id_c, &rp_id_len);
    if (arg_status != FW_FFI_OK) {
        return (jint)arg_status;
    }
    char* json_ptr = NULL;
    FwFfiResult status = fw_ffi_list_passkeys(h, rp_id_c, &json_ptr);
    fw_free_utf8_arg(rp_id_c, rp_id_len);
    return fw_emit_and_free_json(env, out_json, json_ptr, status);
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativePasskeyAssert(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jbyteArray req_json_utf8,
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
    char* req_c = NULL;
    size_t req_len = 0;
    FwFfiResult arg_status = fw_copy_utf8_arg(env, req_json_utf8, &req_c, &req_len);
    if (arg_status != FW_FFI_OK) {
        return (jint)arg_status;
    }
    char* json_ptr = NULL;
    FwFfiResult status = fw_ffi_passkey_assert(h, req_c, &json_ptr);
    fw_free_utf8_arg(req_c, req_len);
    return fw_emit_and_free_json(env, out_json, json_ptr, status);
}

JNIEXPORT jint JNICALL
Java_com_freshwarden_FreshWardenFfi_nativePasskeyAssertClientDataHash(
    JNIEnv* env,
    jobject thiz,
    jlong handle,
    jbyteArray req_json_utf8,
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
    char* req_c = NULL;
    size_t req_len = 0;
    FwFfiResult arg_status = fw_copy_utf8_arg(env, req_json_utf8, &req_c, &req_len);
    if (arg_status != FW_FFI_OK) {
        return (jint)arg_status;
    }
    char* json_ptr = NULL;
    FwFfiResult status = fw_ffi_passkey_assert_client_data_hash(h, req_c, &json_ptr);
    fw_free_utf8_arg(req_c, req_len);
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
