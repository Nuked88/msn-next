//! Android: la chiave d'identità a riposo è cifrata con una chiave AES-256-GCM
//! che vive nell'Android Keystore e non lascia mai il chip/TEE del telefono.
//! Chi copia i file dell'app (root, backup forense, bug di un'altra app) non
//! ha più l'identità in chiaro.
//!
//! Formato del file: `[1][lunghezza IV][IV][testo cifrato + tag]`.

use jni::{
    objects::{JByteArray, JObject, JValue},
    JNIEnv, JavaVM,
};

const ALIAS: &str = "msnnext-identity-v1";
const FORMAT: u8 = 1;
/// KeyProperties.PURPOSE_ENCRYPT | PURPOSE_DECRYPT.
const PURPOSES: i32 = 3;
/// Cipher.ENCRYPT_MODE / DECRYPT_MODE.
const ENCRYPT: i32 = 1;
const DECRYPT: i32 = 2;

pub fn encrypt(plain: &[u8]) -> Result<Vec<u8>, String> {
    with_env(|env| {
        let key = key(env)?;
        let cipher = cipher(env)?;
        env.call_method(
            &cipher,
            "init",
            "(ILjava/security/Key;)V",
            &[JValue::Int(ENCRYPT), JValue::Object(&key)],
        )?;
        let iv = env.call_method(&cipher, "getIV", "()[B", &[])?.l()?;
        let iv = env.convert_byte_array(JByteArray::from(iv))?;
        let input = env.byte_array_from_slice(plain)?;
        let output = env
            .call_method(&cipher, "doFinal", "([B)[B", &[JValue::Object(&input)])?
            .l()?;
        let output = env.convert_byte_array(JByteArray::from(output))?;
        let mut blob = Vec::with_capacity(2 + iv.len() + output.len());
        blob.push(FORMAT);
        blob.push(u8::try_from(iv.len()).unwrap_or(0));
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&output);
        Ok(blob)
    })
    .and_then(|blob| {
        // Un IV vuoto o troppo lungo vorrebbe dire un file che non si riapre.
        if blob.get(1).is_some_and(|length| *length >= 12) {
            Ok(blob)
        } else {
            Err("unexpected keystore IV".into())
        }
    })
}

pub fn decrypt(blob: &[u8]) -> Result<Vec<u8>, String> {
    let (iv, ciphertext) = match blob {
        [FORMAT, length, rest @ ..] if rest.len() > usize::from(*length) && *length >= 12 => {
            rest.split_at(usize::from(*length))
        }
        _ => return Err("invalid encrypted identity file".into()),
    };
    with_env(|env| {
        let key = key(env)?;
        let cipher = cipher(env)?;
        let iv = env.byte_array_from_slice(iv)?;
        let spec = env.new_object(
            "javax/crypto/spec/GCMParameterSpec",
            "(I[B)V",
            &[JValue::Int(128), JValue::Object(&iv)],
        )?;
        env.call_method(
            &cipher,
            "init",
            "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
            &[
                JValue::Int(DECRYPT),
                JValue::Object(&key),
                JValue::Object(&spec),
            ],
        )?;
        let input = env.byte_array_from_slice(ciphertext)?;
        let output = env
            .call_method(&cipher, "doFinal", "([B)[B", &[JValue::Object(&input)])?
            .l()?;
        env.convert_byte_array(JByteArray::from(output))
    })
}

/// Esegue `work` con un ambiente JNI sul thread corrente. Un'eccezione Java
/// diventa un errore e viene tolta di mezzo: lasciarla in sospeso farebbe
/// abortire il processo alla chiamata JNI successiva.
fn with_env<T>(work: impl FnOnce(&mut JNIEnv) -> jni::errors::Result<T>) -> Result<T, String> {
    // `android_context` va in panic se l'attività non è ancora partita.
    let vm = std::panic::catch_unwind(|| ndk_context::android_context().vm())
        .map_err(|_| "android context not ready".to_owned())?;
    // SAFETY: il puntatore è la JavaVM del processo, registrata da tao
    // all'avvio dell'attività e valida finché il processo vive.
    let vm = unsafe { JavaVM::from_raw(vm.cast()) }.map_err(|error| error.to_string())?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|error| error.to_string())?;
    // Riferimenti locali liberati all'uscita, anche su un thread che resta
    // attaccato alla VM.
    let result = env.with_local_frame(32, |env| work(env));
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    result.map_err(|error| format!("android keystore: {error}"))
}

fn cipher<'local>(env: &mut JNIEnv<'local>) -> jni::errors::Result<JObject<'local>> {
    let transformation = env.new_string("AES/GCM/NoPadding")?;
    env.call_static_method(
        "javax/crypto/Cipher",
        "getInstance",
        "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
        &[JValue::Object(&transformation)],
    )?
    .l()
}

/// La chiave del Keystore, creata al primo uso.
fn key<'local>(env: &mut JNIEnv<'local>) -> jni::errors::Result<JObject<'local>> {
    let provider = env.new_string("AndroidKeyStore")?;
    let alias = env.new_string(ALIAS)?;
    let null = JObject::null();
    let store = env
        .call_static_method(
            "java/security/KeyStore",
            "getInstance",
            "(Ljava/lang/String;)Ljava/security/KeyStore;",
            &[JValue::Object(&provider)],
        )?
        .l()?;
    env.call_method(
        &store,
        "load",
        "(Ljava/security/KeyStore$LoadStoreParameter;)V",
        &[JValue::Object(&null)],
    )?;
    let existing = env
        .call_method(
            &store,
            "getKey",
            "(Ljava/lang/String;[C)Ljava/security/Key;",
            &[JValue::Object(&alias), JValue::Object(&null)],
        )?
        .l()?;
    if !existing.is_null() {
        return Ok(existing);
    }
    let builder = env.new_object(
        "android/security/keystore/KeyGenParameterSpec$Builder",
        "(Ljava/lang/String;I)V",
        &[JValue::Object(&alias), JValue::Int(PURPOSES)],
    )?;
    let gcm = env.new_string("GCM")?;
    let modes = env.new_object_array(1, "java/lang/String", &gcm)?;
    env.call_method(
        &builder,
        "setBlockModes",
        "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
        &[JValue::Object(&modes)],
    )?;
    let no_padding = env.new_string("NoPadding")?;
    let paddings = env.new_object_array(1, "java/lang/String", &no_padding)?;
    env.call_method(
        &builder,
        "setEncryptionPaddings",
        "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
        &[JValue::Object(&paddings)],
    )?;
    env.call_method(
        &builder,
        "setKeySize",
        "(I)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
        &[JValue::Int(256)],
    )?;
    let spec = env
        .call_method(
            &builder,
            "build",
            "()Landroid/security/keystore/KeyGenParameterSpec;",
            &[],
        )?
        .l()?;
    let algorithm = env.new_string("AES")?;
    let generator = env
        .call_static_method(
            "javax/crypto/KeyGenerator",
            "getInstance",
            "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;",
            &[JValue::Object(&algorithm), JValue::Object(&provider)],
        )?
        .l()?;
    env.call_method(
        &generator,
        "init",
        "(Ljava/security/spec/AlgorithmParameterSpec;)V",
        &[JValue::Object(&spec)],
    )?;
    env.call_method(&generator, "generateKey", "()Ljavax/crypto/SecretKey;", &[])?
        .l()
}
