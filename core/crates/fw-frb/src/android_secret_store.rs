//! Android JNI bridge registering `AndroidKeystoreStore` as `fw-frb`'s
//! synchronous [`fw_storage::CallbackSecretStore`].
//!
//! Secrets stay strictly inside native Rust / Android Keystore memory and never
//! cross the Dart isolate.

use std::sync::Arc;

use fw_storage::{AccountId, CallbackSecretStore, StorageError};
use jni::objects::{JByteArray, JClass, JObject, JValue};
use jni::sys::jboolean;
use jni::{jni_sig, jni_str, Env, EnvUnowned};

struct JniStoreErr(String);

impl From<jni::errors::Error> for JniStoreErr {
    fn from(err: jni::errors::Error) -> Self {
        Self(err.to_string())
    }
}

fn zeroize_jbyte_array(env: &mut Env<'_>, byte_array: &JByteArray<'_>, len: usize) {
    if len == 0 {
        return;
    }
    const ZERO_CHUNK: [i8; 256] = [0i8; 256];
    let saved_exc = if env.exception_check() {
        env.exception_occurred()
    } else {
        None
    };
    if saved_exc.is_some() {
        env.exception_clear();
    }
    let mut offset = 0usize;
    while offset < len {
        let Ok(start) = jni::sys::jsize::try_from(offset) else {
            break;
        };
        let chunk = (len - offset).min(ZERO_CHUNK.len());
        if byte_array
            .set_region(env, start, &ZERO_CHUNK[..chunk])
            .is_err()
        {
            if env.exception_check() {
                env.exception_clear();
            }
            break;
        }
        offset += chunk;
    }
    if let Some(throwable) = saved_exc {
        let _ = env.throw(throwable);
    }
}

fn clear_pending_exception(env: &Env<'_>) {
    if env.exception_check() {
        env.exception_clear();
    }
}

/// Registers an Android `AndroidKeystoreStore` instance with `embedded_core`.
///
/// Called from `com.freshwarden.FreshWardenSecretStoreBridge.register(store)` before
/// Dart invokes `configureEmbeddedClient`.
#[no_mangle]
pub extern "system" fn Java_com_freshwarden_FreshWardenSecretStoreBridge_nativeRegister<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    store: JObject<'caller>,
) -> jboolean {
    let outcome = unowned_env.with_env(|env| -> Result<bool, jni::errors::Error> {
        if store.is_null() {
            return Ok(false);
        }
        let vm = Arc::new(env.get_java_vm()?);
        let global_store = Arc::new(env.new_global_ref(store)?);

        let set_vm = Arc::clone(&vm);
        let set_store = Arc::clone(&global_store);
        let get_vm = Arc::clone(&vm);
        let get_store = Arc::clone(&global_store);
        let del_vm = Arc::clone(&vm);
        let del_store = Arc::clone(&global_store);

        let callback_store = CallbackSecretStore::new(
            move |account_id: &AccountId, key: &str| -> Result<Option<Vec<u8>>, StorageError> {
                get_vm
                    .attach_current_thread(|env| -> Result<Option<Vec<u8>>, JniStoreErr> {
                        let j_account = env.new_string(account_id.0.as_str())?;
                        let j_key = env.new_string(key)?;
                        let call_res = env.call_method(
                            get_store.as_obj(),
                            jni_str!("getSecret"),
                            jni_sig!("(Ljava/lang/String;Ljava/lang/String;)[B"),
                            &[JValue::Object(&j_account), JValue::Object(&j_key)],
                        );
                        if call_res.is_err() {
                            clear_pending_exception(env);
                        }
                        let obj_res = call_res?.l();
                        if obj_res.is_err() {
                            clear_pending_exception(env);
                        }
                        let result = obj_res?;
                        if result.is_null() {
                            return Ok(None);
                        }
                        let cast_res = env.cast_local::<JByteArray>(result);
                        if cast_res.is_err() {
                            clear_pending_exception(env);
                        }
                        let byte_array = cast_res?;
                        let len_res = byte_array.len(env);
                        if len_res.is_err() {
                            clear_pending_exception(env);
                        }
                        let bytes_res = env.convert_byte_array(&byte_array);
                        if let Ok(len) = len_res {
                            zeroize_jbyte_array(env, &byte_array, len);
                        } else if let Ok(ref bytes) = bytes_res {
                            zeroize_jbyte_array(env, &byte_array, bytes.len());
                        }
                        if bytes_res.is_err() {
                            clear_pending_exception(env);
                        }
                        let bytes = bytes_res?;
                        Ok(Some(bytes))
                    })
                    .map_err(|err| StorageError::SecretStore(err.0))
            },
            move |account_id: &AccountId, key: &str, value: &[u8]| -> Result<(), StorageError> {
                set_vm
                    .attach_current_thread(|env| -> Result<(), JniStoreErr> {
                        let j_account = env.new_string(account_id.0.as_str())?;
                        let j_key = env.new_string(key)?;
                        let j_value = env.byte_array_from_slice(value)?;
                        let call_res = env.call_method(
                            set_store.as_obj(),
                            jni_str!("setSecret"),
                            jni_sig!("(Ljava/lang/String;Ljava/lang/String;[B)V"),
                            &[
                                JValue::Object(&j_account),
                                JValue::Object(&j_key),
                                JValue::Object(&j_value),
                            ],
                        );
                        zeroize_jbyte_array(env, &j_value, value.len());
                        if call_res.is_err() {
                            clear_pending_exception(env);
                        }
                        call_res?;
                        Ok(())
                    })
                    .map_err(|err| StorageError::SecretStore(err.0))
            },
            move |account_id: &AccountId, key: &str| -> Result<(), StorageError> {
                del_vm
                    .attach_current_thread(|env| -> Result<(), JniStoreErr> {
                        let j_account = env.new_string(account_id.0.as_str())?;
                        let j_key = env.new_string(key)?;
                        let call_res = env.call_method(
                            del_store.as_obj(),
                            jni_str!("deleteSecret"),
                            jni_sig!("(Ljava/lang/String;Ljava/lang/String;)V"),
                            &[JValue::Object(&j_account), JValue::Object(&j_key)],
                        );
                        if call_res.is_err() {
                            clear_pending_exception(env);
                        }
                        call_res?;
                        Ok(())
                    })
                    .map_err(|err| StorageError::SecretStore(err.0))
            },
        );

        crate::embedded_core::register_mobile_secret_store(Arc::new(callback_store));
        Ok(true)
    });

    match outcome.into_outcome() {
        jni::Outcome::Ok(registered) => registered,
        jni::Outcome::Err(_) | jni::Outcome::Panic(_) => false,
    }
}
