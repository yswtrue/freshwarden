//! Android JNI bridge registering `AndroidKeystoreStore` as `fw-frb`'s
//! synchronous [`fw_storage::CallbackSecretStore`].
//!
//! Secrets stay strictly inside native Rust / Android Keystore memory and never
//! cross the Dart isolate.

use std::sync::Arc;

use fw_storage::{AccountId, CallbackSecretStore, StorageError};
use jni::objects::{JByteArray, JClass, JObject, JValue};
use jni::sys::jboolean;
use jni::{jni_sig, jni_str, EnvUnowned};

struct JniStoreErr(String);

impl From<jni::errors::Error> for JniStoreErr {
    fn from(err: jni::errors::Error) -> Self {
        Self(err.to_string())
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
                        let result = env
                            .call_method(
                                get_store.as_obj(),
                                jni_str!("getSecret"),
                                jni_sig!("(Ljava/lang/String;Ljava/lang/String;)[B"),
                                &[JValue::Object(&j_account), JValue::Object(&j_key)],
                            )?
                            .l()?;
                        if result.is_null() {
                            return Ok(None);
                        }
                        let byte_array = env.cast_local::<JByteArray>(result)?;
                        let len = env.get_array_length(&byte_array).unwrap_or(0);
                        let bytes_res = env.convert_byte_array(&byte_array);
                        if len > 0 {
                            if env.exception_check() {
                                env.exception_clear();
                            }
                            let zeros = vec![0i8; len as usize];
                            let _ = env.set_byte_array_region(&byte_array, 0, &zeros);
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
                        if !value.is_empty() {
                            if env.exception_check() {
                                env.exception_clear();
                            }
                            let zeros = vec![0i8; value.len()];
                            let _ = env.set_byte_array_region(&j_value, 0, &zeros);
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
                        env.call_method(
                            del_store.as_obj(),
                            jni_str!("deleteSecret"),
                            jni_sig!("(Ljava/lang/String;Ljava/lang/String;)V"),
                            &[JValue::Object(&j_account), JValue::Object(&j_key)],
                        )?;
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
