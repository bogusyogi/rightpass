package com.orthiclabs.rightpass.android.provider

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.annotation.RequiresApi
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderGetCredentialRequest
import com.orthiclabs.rightpass.android.CallerFacts
import com.orthiclabs.rightpass.android.DeviceUnlockKey
import com.orthiclabs.rightpass.android.NativeCall
import com.orthiclabs.rightpass.android.NativeVault
import com.orthiclabs.rightpass.android.PrivilegedAllowlist
import com.orthiclabs.rightpass.android.PromptActivity
import com.orthiclabs.rightpass.android.R
import com.orthiclabs.rightpass.android.UnlockFailure

/**
 * The activity behind one entry the person chose: a passkey sign-in or a password.
 *
 * Order, and why:
 *  1. Collect what the OS verified about the caller (package, signing certificates, the privileged origin and the client
 *     data hash a privileged browser supplied) and, for a caller that is not a privileged browser, the relying party's
 *     assetlinks file. Refuse early, before the person is prompted, when the assetlinks file does not bind the caller.
 *  2. `BiometricPrompt` with the auth-per-use key. This is the verification that signs: it releases the root key for this
 *     one call and is passed to Rust as `PROOF_VERIFICATION`.
 *  3. One native call that decides the caller again (the passkey core runs the origin, relying-party and app-binding checks
 *     before it reads a key), signs, and returns the WebAuthn JSON. The root key is wiped when the call returns.
 *
 * API NAMES TO CONFIRM against androidx.credentials 1.5.0: `PendingIntentHandler.retrieveProviderGetCredentialRequest`,
 * `ProviderGetCredentialRequest.credentialOptions` and `.callingAppInfo`, `GetPublicKeyCredentialOption.requestJson` and
 * `.clientDataHash`, `PublicKeyCredential(String)`, `PasswordCredential(String, String)`, `GetCredentialResponse(Credential)`,
 * `PendingIntentHandler.setGetCredentialResponse`, `PendingIntentHandler.setGetCredentialException`.
 */
@RequiresApi(34)
internal class GetCredentialActivity : PromptActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        val kind = intent.getStringExtra(EXTRA_KIND)
        val id = intent.getStringExtra(EXTRA_ID)
        if (request == null || id.isNullOrEmpty()) {
            finishWithUnknown()
            return
        }
        val allowlist = PrivilegedAllowlist.load(this)
        when (kind) {
            KIND_PASSKEY -> startPasskey(request, id, allowlist)
            KIND_PASSWORD -> startPassword(request, id, allowlist)
            else -> finishWithUnknown()
        }
    }

    private fun startPasskey(request: ProviderGetCredentialRequest, credentialId: String, allowlist: String) {
        val appInfo = request.callingAppInfo
        val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull()
        if (option == null) {
            finishWithUnknown()
            return
        }
        val requestJson = option.requestJson
        background {
            val callerJson = CallerPreparation.prepare(
                appInfo, allowlist, NativeVault.PURPOSE_GET, requestJson, option.clientDataHash,
            )
            foreground {
                if (callerJson == null) {
                    finishWithUnknown()
                    return@foreground
                }
                unlock { key ->
                    background {
                        val answer = try {
                            NativeCall.of(
                                NativeVault.nativeGetAssertion(
                                    key, callerJson, requestJson, credentialId, NativeVault.PROOF_VERIFICATION,
                                ),
                            )
                        } finally {
                            key.fill(0)
                        }
                        foreground {
                            val responseJson = answer.takeIf { it.ok }?.text("response_json")
                            if (responseJson == null) {
                                finishWithUnknown()
                            } else {
                                deliver(GetCredentialResponse(PublicKeyCredential(responseJson)))
                            }
                        }
                    }
                }
            }
        }
    }

    private fun startPassword(request: ProviderGetCredentialRequest, itemId: String, allowlist: String) {
        val targetJson = CallerFacts.targetJson(request.callingAppInfo, allowlist)
        unlock { key ->
            background {
                val answer = try {
                    NativeCall.of(NativeVault.nativeRevealLogin(key, itemId, targetJson))
                } finally {
                    key.fill(0)
                }
                foreground {
                    val username = answer.takeIf { it.ok }?.text("username")
                    val password = answer.takeIf { it.ok }?.text("password")
                    if (username == null || password == null) {
                        finishWithUnknown()
                    } else {
                        deliver(GetCredentialResponse(PasswordCredential(username, password)))
                    }
                }
            }
        }
    }

    private fun unlock(onKey: (ByteArray) -> Unit) {
        DeviceUnlockKey(this).unlock(
            activity = this,
            title = getString(R.string.prompt_title_sign_in),
            subtitle = null,
            negative = getString(R.string.prompt_negative),
            onKey = onKey,
            onFailure = { failure ->
                explain(failure)
                if (failure == UnlockFailure.CANCELLED) finishWithCancel() else finishWithUnknown()
            },
        )
    }

    private fun deliver(response: GetCredentialResponse) {
        val result = Intent()
        PendingIntentHandler.setGetCredentialResponse(result, response)
        setResult(Activity.RESULT_OK, result)
        finish()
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

    companion object {
        const val EXTRA_KIND = "com.orthiclabs.rightpass.extra.KIND"
        const val EXTRA_ID = "com.orthiclabs.rightpass.extra.ID"
        const val KIND_PASSKEY = "passkey"
        const val KIND_PASSWORD = "password"
    }
}
