package com.orthiclabs.rightpass.android

import org.json.JSONException
import org.json.JSONObject

/**
 * The JNI surface of `crates/android-ffi` (`src/jni_boundary.rs`): eight functions, plain data in and out, no handle and no
 * state. The symbols are `Java_com_orthiclabs_rightpass_android_NativeVault_<method>`; rename neither side alone.
 *
 * Every function returns a JSON string, or null when the native side itself failed (a JNI error or a panic), and none
 * throws. Use [NativeCall] to read the answer. The root key is a `ByteArray` the caller wipes after the call.
 */
internal object NativeVault {
    const val LIBRARY = "rightpass_android_ffi"

    /** `purpose` of [nativeRelyingParty]. */
    const val PURPOSE_GET = 0
    const val PURPOSE_CREATE = 1

    /** The only `userProof` that signs or creates: the person was verified by BiometricPrompt for this operation. */
    const val PROOF_VERIFICATION = 2

    @JvmStatic external fun nativeRelyingParty(purpose: Int, requestJson: String): String?

    @JvmStatic external fun nativeDecideAppBinding(
        assetLinksJson: String,
        packageName: String,
        certSha256Hex: String,
    ): String?

    @JvmStatic external fun nativeListPasskeys(
        rootKey: ByteArray,
        callerJson: String,
        requestJson: String,
    ): String?

    @JvmStatic external fun nativeCreatePasskey(
        rootKey: ByteArray,
        callerJson: String,
        requestJson: String,
        userProof: Int,
    ): String?

    @JvmStatic external fun nativeGetAssertion(
        rootKey: ByteArray,
        callerJson: String,
        requestJson: String,
        credentialId: String,
        userProof: Int,
    ): String?

    @JvmStatic external fun nativeListLogins(rootKey: ByteArray, targetJson: String): String?

    @JvmStatic external fun nativeRevealLogin(rootKey: ByteArray, itemId: String, targetJson: String): String?

    @JvmStatic external fun nativeSaveLogin(
        rootKey: ByteArray,
        targetJson: String,
        title: String,
        username: String,
        password: String,
    ): String?
}

/** One answer from [NativeVault]: `{"ok":true,...}` or `{"ok":false,"error":...,"detail":...}`. Never logs a value. */
internal class NativeCall private constructor(
    val ok: Boolean,
    val error: String,
    val detail: String,
    val json: JSONObject,
) {
    /** A string field, or null when it is missing or JSON null (`optString` would turn JSON null into "null"). */
    fun text(name: String): String? = if (json.isNull(name)) null else json.optString(name)

    companion object {
        /** A null or unreadable answer is a refusal, never a success. */
        fun of(text: String?): NativeCall {
            if (text == null) return NativeCall(false, "native_failure", "", JSONObject())
            return try {
                val json = JSONObject(text)
                NativeCall(
                    ok = json.optBoolean("ok", false),
                    error = json.optString("error", ""),
                    detail = json.optString("detail", ""),
                    json = json,
                )
            } catch (e: JSONException) {
                NativeCall(false, "native_failure", "unreadable answer", JSONObject())
            }
        }
    }
}
