//! The JNI boundary: the only file of this crate with exported native symbols.
//!
//! There is **no `unsafe` block here**. jni 0.22's `EnvUnowned::with_env` is the safe way to implement a native method
//! (it catches a panic in the closure instead of unwinding into the JVM), and every `Env` call used below is a safe
//! function. The one thing that counts as unsafe code is `#[no_mangle]` itself, which is why this crate cannot take the
//! workspace's `unsafe_code = "forbid"` (see the note in `Cargo.toml`) and why every other file of the crate forbids
//! unsafe code by its own attribute. If a later change needs an `unsafe` block in this file, it goes in a function of its
//! own with a `SAFETY:` comment naming the invariant it relies on.
//!
//! The Kotlin counterpart is `com.orthiclabs.rightpass.android.NativeVault` (a Kotlin `object`, `@JvmStatic external fun`),
//! so the symbols are `Java_com_orthiclabs_rightpass_android_NativeVault_<method>`. Rename neither side alone.
//!
//! The surface is eight functions, all of them taking and returning plain data, none returning a handle or holding state:
//!
//! | Method | Needs the root key | Does |
//! | --- | --- | --- |
//! | `nativeRelyingParty` | no | the relying party a WebAuthn request names |
//! | `nativeDecideAppBinding` | no | whether an assetlinks file binds a package and certificate |
//! | `nativeListPasskeys` | yes | the passkeys that may answer a get request |
//! | `nativeCreatePasskey` | yes | create, store and answer a registration |
//! | `nativeGetAssertion` | yes | sign an assertion with the chosen passkey |
//! | `nativeListLogins` | yes | the logins that may be offered to a page or app |
//! | `nativeRevealLogin` | yes | the one secret read: a login's username and password |
//! | `nativeSaveLogin` | yes | save a new login |
//!
//! Every function returns a JSON string (`{"ok":true,...}` or `{"ok":false,"error":...,"detail":...}`) or `null` when the
//! native side itself failed (a JNI error or a panic), which the Kotlin side treats as a refusal. None throws. The app's
//! files directory comes from `rightkit_android::handle()`, set by `RightKit.init` in `Application.onCreate`; before that
//! every call answers `not_initialised`.
//!
//! The root key arrives as a Java `byte[]` and is copied into a zeroizing buffer that is wiped when the call returns. The
//! Java array itself is the Kotlin side's to wipe, and a Java `String` (the revealed password) cannot be wiped at all.

use std::path::PathBuf;

use jni::objects::{JByteArray, JClass, JObject, JString};
use jni::sys::jint;
use jni::{Env, EnvUnowned, Outcome};
use rightkit_android::ContextHandle;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::Failure;
use crate::ops;

/// Re-exported so the linker keeps the bridge's init symbol in this one library: the app loads only
/// `librightpass_android_ffi.so`, and `RightKit.init(..., libraryName = "rightpass_android_ffi")` must find
/// `RightKitNative.nativeInit` in it. UNVERIFIED on a device build (rightkit-android's README says the same).
pub use rightkit_android::jni_entry::Java_com_orthiclabs_rightkit_android_RightKitNative_nativeInit;

const BAD_ARGUMENT: Failure = Failure::new("malformed", "argument");
const NOT_INITIALISED: Failure = Failure::new("not_initialised", "RightKit.init has not run");

fn files_dir() -> Result<PathBuf, Failure> {
    let handle = rightkit_android::handle().map_err(|_| NOT_INITIALISED)?;
    Ok(PathBuf::from(handle.paths().files_dir.clone()))
}

fn string_of(env: &Env<'_>, value: &JString<'_>) -> Result<String, Failure> {
    value.try_to_string(env).map_err(|_| BAD_ARGUMENT)
}

fn key_of(env: &Env<'_>, value: &JByteArray<'_>) -> Result<Zeroizing<Vec<u8>>, Failure> {
    env.convert_byte_array(value)
        .map(Zeroizing::new)
        .map_err(|_| BAD_ARGUMENT)
}

/// Runs `work` in the native method's frame and returns its JSON as a Java string, or null when the native side failed.
fn answer<'local>(
    env: &mut EnvUnowned<'local>,
    work: impl FnOnce(&mut Env<'local>) -> Result<Value, Failure>,
) -> JObject<'local> {
    let outcome = env
        .with_env(|env| -> jni::errors::Result<JObject<'local>> {
            let text = ops::envelope(work(env));
            Ok(JObject::from(env.new_string(text)?))
        })
        .into_outcome();
    match outcome {
        Outcome::Ok(object) => object,
        Outcome::Err(_) | Outcome::Panic(_) => JObject::null(),
    }
}

/// `fun nativeRelyingParty(purpose: Int, requestJson: String): String?`
#[no_mangle]
pub extern "system" fn Java_com_orthiclabs_rightpass_android_NativeVault_nativeRelyingParty<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    purpose: jint,
    request_json: JString<'local>,
) -> JObject<'local> {
    answer(&mut env, |env| {
        let request = string_of(env, &request_json)?;
        ops::relying_party(purpose, &request)
    })
}

/// `fun nativeDecideAppBinding(assetLinksJson: String, packageName: String, certSha256Hex: String): String?`
#[no_mangle]
pub extern "system" fn Java_com_orthiclabs_rightpass_android_NativeVault_nativeDecideAppBinding<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    asset_links_json: JString<'local>,
    package_name: JString<'local>,
    cert_sha256_hex: JString<'local>,
) -> JObject<'local> {
    answer(&mut env, |env| {
        let links = string_of(env, &asset_links_json)?;
        let package = string_of(env, &package_name)?;
        let cert = string_of(env, &cert_sha256_hex)?;
        ops::decide_app_binding(&links, &package, &cert)
    })
}

/// `fun nativeListPasskeys(rootKey: ByteArray, callerJson: String, requestJson: String): String?`
#[no_mangle]
pub extern "system" fn Java_com_orthiclabs_rightpass_android_NativeVault_nativeListPasskeys<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    root_key: JByteArray<'local>,
    caller_json: JString<'local>,
    request_json: JString<'local>,
) -> JObject<'local> {
    answer(&mut env, |env| {
        let key = key_of(env, &root_key)?;
        let caller = string_of(env, &caller_json)?;
        let request = string_of(env, &request_json)?;
        ops::list_passkeys(&files_dir()?, &key, &caller, &request)
    })
}

/// `fun nativeCreatePasskey(rootKey: ByteArray, callerJson: String, requestJson: String, userProof: Int): String?`
#[no_mangle]
pub extern "system" fn Java_com_orthiclabs_rightpass_android_NativeVault_nativeCreatePasskey<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    root_key: JByteArray<'local>,
    caller_json: JString<'local>,
    request_json: JString<'local>,
    user_proof: jint,
) -> JObject<'local> {
    answer(&mut env, |env| {
        let key = key_of(env, &root_key)?;
        let caller = string_of(env, &caller_json)?;
        let request = string_of(env, &request_json)?;
        ops::create_passkey(&files_dir()?, &key, &caller, &request, user_proof)
    })
}

/// `fun nativeGetAssertion(rootKey: ByteArray, callerJson: String, requestJson: String, credentialId: String,
/// userProof: Int): String?`
#[no_mangle]
pub extern "system" fn Java_com_orthiclabs_rightpass_android_NativeVault_nativeGetAssertion<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    root_key: JByteArray<'local>,
    caller_json: JString<'local>,
    request_json: JString<'local>,
    credential_id: JString<'local>,
    user_proof: jint,
) -> JObject<'local> {
    answer(&mut env, |env| {
        let key = key_of(env, &root_key)?;
        let caller = string_of(env, &caller_json)?;
        let request = string_of(env, &request_json)?;
        let credential = string_of(env, &credential_id)?;
        ops::get_assertion(
            &files_dir()?,
            &key,
            &caller,
            &request,
            &credential,
            user_proof,
        )
    })
}

/// `fun nativeListLogins(rootKey: ByteArray, targetJson: String): String?`
#[no_mangle]
pub extern "system" fn Java_com_orthiclabs_rightpass_android_NativeVault_nativeListLogins<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    root_key: JByteArray<'local>,
    target_json: JString<'local>,
) -> JObject<'local> {
    answer(&mut env, |env| {
        let key = key_of(env, &root_key)?;
        let target = string_of(env, &target_json)?;
        ops::list_logins(&files_dir()?, &key, &target)
    })
}

/// `fun nativeRevealLogin(rootKey: ByteArray, itemId: String, targetJson: String): String?`
#[no_mangle]
pub extern "system" fn Java_com_orthiclabs_rightpass_android_NativeVault_nativeRevealLogin<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    root_key: JByteArray<'local>,
    item_id: JString<'local>,
    target_json: JString<'local>,
) -> JObject<'local> {
    answer(&mut env, |env| {
        let key = key_of(env, &root_key)?;
        let item = string_of(env, &item_id)?;
        let target = string_of(env, &target_json)?;
        ops::reveal_login(&files_dir()?, &key, &item, &target)
    })
}

/// `fun nativeSaveLogin(rootKey: ByteArray, targetJson: String, title: String, username: String, password: String):
/// String?`
#[no_mangle]
pub extern "system" fn Java_com_orthiclabs_rightpass_android_NativeVault_nativeSaveLogin<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    root_key: JByteArray<'local>,
    target_json: JString<'local>,
    title: JString<'local>,
    username: JString<'local>,
    password: JString<'local>,
) -> JObject<'local> {
    answer(&mut env, |env| {
        let key = key_of(env, &root_key)?;
        let target = string_of(env, &target_json)?;
        let title = string_of(env, &title)?;
        let username = string_of(env, &username)?;
        let password = Zeroizing::new(string_of(env, &password)?);
        ops::save_login(&files_dir()?, &key, &target, &title, &username, &password)
    })
}
