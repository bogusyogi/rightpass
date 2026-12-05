package com.orthiclabs.rightpass.android.provider

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import com.orthiclabs.rightpass.android.R

/**
 * The Credential Manager provider (Android 14+). The system binds it with `BIND_CREDENTIAL_PROVIDER_SERVICE` and calls it
 * on a cold start with no main app alive.
 *
 * What it does and does not do:
 *  - **Get**: it never lists credentials here. Listing needs the vault open, which needs the person
 *    (`BiometricPrompt` releases the Keystore-held root key), and a service has no screen. So it answers every get request
 *    that includes a passkey or password option with one [AuthenticationAction], "Unlock RightPass", whose activity
 *    ([UnlockActivity]) prompts, lists, and returns the real entries. A cost of this design: the account chooser shows only
 *    that row until the person unlocks, even for a site with no RightPass credential. A non-secret identity index that
 *    this service could read while locked would remove that cost; it is a product decision (it keeps usernames and sites in
 *    a file readable without a prompt) and is not made here.
 *  - **Create**: it answers a create request with one [CreateEntry] whose activity ([CreateCredentialActivity]) does the
 *    prompt, the caller verification and the write. Nothing is created here.
 *  - It reads no request content: the calling app is verified in the activities, where the vault is.
 *
 * API NAMES TO CONFIRM against androidx.credentials 1.5.0 (all from the provider guide
 * https://developer.android.com/identity/sign-in/credential-provider): `CredentialProviderService.onBeginGetCredentialRequest`,
 * `onBeginCreateCredentialRequest`, `onClearCredentialStateRequest` with `OutcomeReceiver`; `BeginGetCredentialResponse.Builder`
 * `.setAuthenticationActions`; `AuthenticationAction(CharSequence, PendingIntent)`; `CreateEntry.Builder(CharSequence,
 * PendingIntent)` `.setDescription`; `BeginCreateCredentialResponse.Builder().addCreateEntry`.
 */
@RequiresApi(34)
class RightPassCredentialProviderService : CredentialProviderService() {

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val wanted = request.beginGetCredentialOptions.any {
            it is BeginGetPublicKeyCredentialOption || it is BeginGetPasswordOption
        }
        if (!wanted) {
            callback.onResult(BeginGetCredentialResponse())
            return
        }
        val unlock = AuthenticationAction(
            getString(R.string.unlock_action_title),
            activityIntent(UnlockActivity::class.java, REQUEST_UNLOCK),
        )
        callback.onResult(
            BeginGetCredentialResponse.Builder()
                .setAuthenticationActions(listOf(unlock))
                .build(),
        )
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val supported = request is BeginCreatePublicKeyCredentialRequest ||
            request is BeginCreatePasswordCredentialRequest
        if (!supported) {
            callback.onError(CreateCredentialUnknownException("unsupported credential type"))
            return
        }
        val entry = CreateEntry.Builder(
            getString(R.string.app_name),
            activityIntent(CreateCredentialActivity::class.java, REQUEST_CREATE),
        )
            .setDescription(getString(R.string.create_entry_description))
            .build()
        callback.onResult(BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // RightPass keeps no per-app sign-in state to clear.
        callback.onResult(null)
    }

    /**
     * A mutable PendingIntent to one of this app's own activities, by explicit component. Mutable because the system
     * adds the request to it (Credential Manager requires it); explicit so no other app can resolve it.
     */
    private fun activityIntent(target: Class<*>, requestCode: Int): PendingIntent {
        val intent = Intent(applicationContext, target)
        return PendingIntent.getActivity(
            applicationContext,
            requestCode,
            intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private companion object {
        const val REQUEST_UNLOCK = 1
        const val REQUEST_CREATE = 2
    }
}
