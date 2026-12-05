package com.orthiclabs.rightpass.android

import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import android.util.Base64
import androidx.credentials.provider.CallingAppInfo
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONObject

/**
 * The facts about a caller, collected from what the OS verified and handed to Rust as JSON. This file decides nothing: the
 * rules (a privileged origin only with a client data hash, a hash only with a privileged origin, one signer, the relying
 * party's assetlinks, the matcher) are in `crates/android-ffi/src/caller.rs` and run again in the passkey core.
 *
 * Where each fact comes from:
 *  - package name and signing certificate digests: the system's `CallingAppInfo` (Credential Manager) or `PackageManager`
 *    (Autofill), never a value the calling app reports about itself;
 *  - the privileged origin: `CallingAppInfo.getOrigin(privilegedAllowlist)`, which returns an origin only for a caller
 *    whose package and signing certificate are on the allowlist it is given.
 */
internal object CallerFacts {
    /** SHA-256 of each APK signing certificate, lower-case hex, as the Digital Asset Links file lists them (colons aside). */
    fun signerDigests(signingInfo: SigningInfo?): List<String> {
        if (signingInfo == null) return emptyList()
        // The current signers only. `signingCertificateHistory` (key rotation) is deliberately never read: an old key that
        // was rotated away must not be accepted.
        val signers = signingInfo.apkContentsSigners ?: return emptyList()
        return signers.map { sha256Hex(it.toByteArray()) }
    }

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /**
     * The origin the framework resolved for a privileged browser, or null for every other caller (including a privileged
     * browser while the allowlist asset is still the placeholder, which makes the browser an ordinary app that the relying
     * party's assetlinks will not list: the safe outcome).
     *
     * API NAME TO CONFIRM: `CallingAppInfo.getOrigin(String)` of androidx.credentials 1.5.0. Any failure (empty or malformed
     * allowlist, no origin set) is read as "not privileged".
     */
    fun privilegedOrigin(info: CallingAppInfo, allowlist: String): String? =
        try {
            info.getOrigin(allowlist)?.takeIf { it.isNotEmpty() }
        } catch (e: RuntimeException) {
            null
        }

    /**
     * The `callerJson` of `nativeListPasskeys`, `nativeCreatePasskey` and `nativeGetAssertion`.
     *
     * @param clientDataHash the hash a privileged browser supplied, or null (always null for `Begin*` requests).
     * @param assetLinks the text of the relying party's assetlinks file, only for a caller that is not privileged.
     */
    fun callerJson(
        info: CallingAppInfo,
        allowlist: String,
        clientDataHash: ByteArray?,
        assetLinks: String?,
    ): String {
        val origin = privilegedOrigin(info, allowlist)
        val json = JSONObject()
        json.put("package", info.packageName)
        // API NAME TO CONFIRM: `signingInfo` is deprecated in androidx.credentials 1.5 in favour of `signingInfoCompat`;
        // both give the system's SigningInfo for the calling package.
        json.put("signer_cert_sha256", JSONArray(signerDigests(info.signingInfo)))
        json.put("privileged_origin", origin ?: JSONObject.NULL)
        json.put(
            "client_data_hash",
            if (clientDataHash == null) JSONObject.NULL else b64url(clientDataHash),
        )
        json.put("asset_links", assetLinks ?: JSONObject.NULL)
        return json.toString()
    }

    /**
     * The `targetJson` of the login functions, for a Credential Manager caller. The web origin is present only for a
     * privileged browser, and the framework resolved it.
     */
    fun targetJson(info: CallingAppInfo, allowlist: String): String {
        val origin = privilegedOrigin(info, allowlist)
        val json = JSONObject()
        json.put("package", info.packageName)
        json.put("signer_cert_sha256", JSONArray(signerDigests(info.signingInfo)))
        json.put("web_origin", origin ?: JSONObject.NULL)
        json.put("origin_framework_verified", origin != null)
        return json.toString()
    }

    /**
     * The `targetJson` for an Autofill request: the foreground app as the system names it, with the page it reports. Rust
     * believes the page only if this app is on the allowlist. `PackageManager` here is the system's record of the package.
     */
    fun autofillTargetJson(
        packageManager: PackageManager,
        packageName: String,
        webOrigin: String?,
        allowlist: String,
    ): String? {
        val info = try {
            packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        } catch (e: PackageManager.NameNotFoundException) {
            return null
        }
        val json = JSONObject()
        json.put("package", packageName)
        json.put("signer_cert_sha256", JSONArray(signerDigests(info.signingInfo)))
        json.put("web_origin", webOrigin ?: JSONObject.NULL)
        json.put("origin_framework_verified", false)
        json.put("allowlist", allowlist)
        return json.toString()
    }

    fun b64url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
}
