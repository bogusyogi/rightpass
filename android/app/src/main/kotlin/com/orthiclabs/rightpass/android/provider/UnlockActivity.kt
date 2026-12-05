package com.orthiclabs.rightpass.android.provider

import android.app.Activity
import android.app.PendingIntent
import android.content.Intent
import android.os.Bundle
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.orthiclabs.rightpass.android.AssetLinks
import com.orthiclabs.rightpass.android.CallerFacts
import com.orthiclabs.rightpass.android.DeviceUnlockKey
import com.orthiclabs.rightpass.android.NativeCall
import com.orthiclabs.rightpass.android.NativeVault
import com.orthiclabs.rightpass.android.PrivilegedAllowlist
import com.orthiclabs.rightpass.android.PromptActivity
import com.orthiclabs.rightpass.android.R
import com.orthiclabs.rightpass.android.UnlockFailure

/**
 * The activity behind "Unlock RightPass" (the [androidx.credentials.provider.AuthenticationAction] the service returns for
 * a get request). It prompts the person (`BiometricPrompt` with the auth-per-use Keystore key), opens the vault with the
 * released root key, lists the credentials that may answer this request, and hands the real entries back to Credential
 * Manager. Each entry carries only the credential's id and kind; choosing one starts [GetCredentialActivity], which asks
 * the person again before anything is signed or revealed (the verification that released the key here proves nothing
 * about the choice made afterwards). Two prompts is the price of per-use authentication; accepting this prompt as the
 * proof for a signature within a short window is a product decision left open (README, "Decisions").
 *
 * The caller is checked by Rust on every list: a privileged browser by the allowlist, any other app by package, signing
 * certificate and the relying party's assetlinks file. A caller that fails sees an empty list, not the reason.
 *
 * API NAMES TO CONFIRM against androidx.credentials 1.5.0: `PendingIntentHandler.retrieveBeginGetCredentialRequest`,
 * `PendingIntentHandler.setBeginGetCredentialResponse`, `PendingIntentHandler.setGetCredentialException`,
 * `PublicKeyCredentialEntry.Builder(Context, CharSequence, PendingIntent, BeginGetPublicKeyCredentialOption)`,
 * `PasswordCredentialEntry.Builder(Context, CharSequence, PendingIntent, BeginGetPasswordOption)`,
 * `BeginGetCredentialResponse.Builder.setCredentialEntries`.
 */
@RequiresApi(34)
internal class UnlockActivity : PromptActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)
        val appInfo = request?.callingAppInfo
        if (request == null || appInfo == null) {
            finishWithUnknown()
            return
        }
        DeviceUnlockKey(this).unlock(
            activity = this,
            title = getString(R.string.prompt_title_unlock),
            subtitle = null,
            negative = getString(R.string.prompt_negative),
            onKey = { key -> listAndReturn(request, appInfo, key) },
            onFailure = { failure ->
                explain(failure)
                if (failure == UnlockFailure.CANCELLED) finishWithCancel() else finishWithUnknown()
            },
        )
    }

    private fun listAndReturn(request: BeginGetCredentialRequest, appInfo: CallingAppInfo, key: ByteArray) {
        val allowlist = PrivilegedAllowlist.load(this)
        background {
            val entries = try {
                buildEntries(request, appInfo, allowlist, key)
            } finally {
                key.fill(0)
            }
            foreground {
                val result = Intent()
                PendingIntentHandler.setBeginGetCredentialResponse(
                    result,
                    BeginGetCredentialResponse.Builder().setCredentialEntries(entries).build(),
                )
                setResult(Activity.RESULT_OK, result)
                finish()
            }
        }
    }

    /** Off the main thread: the network (assetlinks) and the vault file. */
    private fun buildEntries(
        request: BeginGetCredentialRequest,
        appInfo: CallingAppInfo,
        allowlist: String,
        key: ByteArray,
    ): List<CredentialEntry> {
        val entries = mutableListOf<CredentialEntry>()
        val privileged = CallerFacts.privilegedOrigin(appInfo, allowlist) != null
        for (option in request.beginGetCredentialOptions) {
            when (option) {
                is BeginGetPublicKeyCredentialOption -> {
                    val requestJson = option.requestJson
                    val rpId = NativeCall.of(NativeVault.nativeRelyingParty(NativeVault.PURPOSE_GET, requestJson))
                        .takeIf { it.ok }?.text("rp_id")
                    val links = if (!privileged && rpId != null) AssetLinks.fetch(rpId) else null
                    // The `Begin*` request carries no client data hash: this is a listing, nothing is signed.
                    val callerJson = CallerFacts.callerJson(appInfo, allowlist, null, links)
                    val listed = NativeCall.of(NativeVault.nativeListPasskeys(key, callerJson, requestJson))
                    if (!listed.ok) continue
                    val candidates = listed.json.optJSONArray("candidates") ?: continue
                    for (i in 0 until candidates.length()) {
                        val candidate = candidates.optJSONObject(i) ?: continue
                        val id = candidate.optString("credential_id", "")
                        if (id.isEmpty()) continue
                        val rp = candidate.optString("rp_id", "")
                        val user = candidate.optString("user_name", "").ifBlank { rp }
                        val display = candidate.optString("user_display_name", "").ifBlank { user }
                        entries += PublicKeyCredentialEntry.Builder(
                            this, user, entryIntent(GetCredentialActivity.KIND_PASSKEY, id), option,
                        ).setDisplayName(display).build()
                    }
                }
                is BeginGetPasswordOption -> {
                    val targetJson = CallerFacts.targetJson(appInfo, allowlist)
                    val listed = NativeCall.of(NativeVault.nativeListLogins(key, targetJson))
                    if (!listed.ok) continue
                    val logins = listed.json.optJSONArray("logins") ?: continue
                    for (i in 0 until logins.length()) {
                        val login = logins.optJSONObject(i) ?: continue
                        val id = login.optString("id", "")
                        if (id.isEmpty()) continue
                        val user = login.optString("username", "").ifBlank { login.optString("title", "RightPass") }
                        entries += PasswordCredentialEntry.Builder(
                            this, user, entryIntent(GetCredentialActivity.KIND_PASSWORD, id), option,
                        ).build()
                    }
                }
                else -> Unit
            }
        }
        return entries
    }

    /**
     * The PendingIntent of one entry, to [GetCredentialActivity], by explicit component. Mutable (Credential Manager adds
     * the request to it) and distinct per entry (the request code is derived from the kind and id, so one entry's extras
     * never replace another's).
     */
    private fun entryIntent(kind: String, id: String): PendingIntent {
        val intent = Intent(this, GetCredentialActivity::class.java)
            .putExtra(GetCredentialActivity.EXTRA_KIND, kind)
            .putExtra(GetCredentialActivity.EXTRA_ID, id)
        return PendingIntent.getActivity(
            this,
            "$kind:$id".hashCode(),
            intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private fun finishWithCancel() {
        val result = Intent()
        PendingIntentHandler.setGetCredentialException(result, GetCredentialCancellationException())
        setResult(Activity.RESULT_OK, result)
        finish()
    }

    private fun finishWithUnknown() {
        val result = Intent()
        PendingIntentHandler.setGetCredentialException(result, GetCredentialUnknownException())
        setResult(Activity.RESULT_OK, result)
        finish()
    }
}
