package com.orthiclabs.rightpass.android.provider

import androidx.annotation.RequiresApi
import androidx.credentials.provider.CallingAppInfo
import com.orthiclabs.rightpass.android.AssetLinks
import com.orthiclabs.rightpass.android.CallerFacts
import com.orthiclabs.rightpass.android.NativeCall
import com.orthiclabs.rightpass.android.NativeVault

/**
 * The caller JSON for a signature or a creation, and the early refusal that spares the person a prompt which must end in
 * a refusal. Rust decides again in the same call that signs; nothing here is trusted over that.
 */
@RequiresApi(34)
internal object CallerPreparation {
    /**
     * Blocking (network): call off the main thread. Returns the `callerJson`, or null when the caller is refused:
     *  - for a privileged browser (the framework resolved an origin against the allowlist): the facts are passed on as they
     *    are, with the client data hash the browser supplied;
     *  - for every other app: the relying party must be readable from the request, its assetlinks file must be fetched, the
     *    app must have exactly one signing certificate, and that package and certificate must be listed.
     */
    fun prepare(
        appInfo: CallingAppInfo,
        allowlist: String,
        purpose: Int,
        requestJson: String,
        clientDataHash: ByteArray?,
    ): String? {
        val privileged = CallerFacts.privilegedOrigin(appInfo, allowlist) != null
        var links: String? = null
        if (!privileged) {
            val rpId = NativeCall.of(NativeVault.nativeRelyingParty(purpose, requestJson))
                .takeIf { it.ok }?.text("rp_id") ?: return null
            links = AssetLinks.fetch(rpId) ?: return null
            val signers = CallerFacts.signerDigests(appInfo.signingInfo)
            if (signers.size != 1) return null
            val binding = NativeCall.of(NativeVault.nativeDecideAppBinding(links, appInfo.packageName, signers[0]))
            if (!binding.ok || !binding.json.optBoolean("bound", false)) return null
        }
        return CallerFacts.callerJson(appInfo, allowlist, clientDataHash, links)
    }
}
