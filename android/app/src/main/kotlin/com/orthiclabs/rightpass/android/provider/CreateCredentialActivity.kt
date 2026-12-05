package com.orthiclabs.rightpass.android.provider

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import com.orthiclabs.rightpass.android.CallerFacts
import com.orthiclabs.rightpass.android.DeviceUnlockKey
import com.orthiclabs.rightpass.android.NativeCall
import com.orthiclabs.rightpass.android.NativeVault
import com.orthiclabs.rightpass.android.PrivilegedAllowlist
import com.orthiclabs.rightpass.android.PromptActivity
import com.orthiclabs.rightpass.android.R
import com.orthiclabs.rightpass.android.UnlockFailure

/**
 * The activity behind the "Save to RightPass" create entry: a new passkey or a new password.
 *
 * A passkey: the caller is collected and (for an app that is not a privileged browser) checked against the relying
 * party's assetlinks file before the person is prompted; `BiometricPrompt` verifies the person and releases the root key;
 * one native call decides the caller again, creates the credential, stores it in the vault, and only then returns the
 * registration JSON. A relying party is never given a credential the vault does not hold.
 *
 * A password: saved as a new login, bound to the page (a privileged browser's origin, resolved by the framework) or to the
 * calling app (package and signing certificate). Never an overwrite.
 *
 * API NAMES TO CONFIRM against androidx.credentials 1.5.0: `PendingIntentHandler.retrieveProviderCreateCredentialRequest`,
 * `ProviderCreateCredentialRequest.callingRequest` and `.callingAppInfo`, `CreatePublicKeyCredentialRequest.requestJson`
 * and `.clientDataHash`, `CreatePasswordRequest.id` and `.password`, `CreatePublicKeyCredentialResponse(String)`,
 * `CreatePasswordResponse()`, `PendingIntentHandler.setCreateCredentialResponse` and `.setCreateCredentialException`.
 */
@RequiresApi(34)
internal class CreateCredentialActivity : PromptActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        if (request == null) {
            finishWithUnknown()
            return
        }
        val appInfo = request.callingAppInfo
        val allowlist = PrivilegedAllowlist.load(this)
        when (val calling = request.callingRequest) {
            is CreatePublicKeyCredentialRequest ->
                createPasskey(appInfo, allowlist, calling.requestJson, calling.clientDataHash)
            is CreatePasswordRequest -> savePassword(appInfo, allowlist, calling.id, calling.password)
            else -> finishWithUnknown()
        }
    }

    private fun createPasskey(
        appInfo: CallingAppInfo,
        allowlist: String,
        requestJson: String,
        clientDataHash: ByteArray?,
    ) {
        background {
            val callerJson = CallerPreparation.prepare(
                appInfo, allowlist, NativeVault.PURPOSE_CREATE, requestJson, clientDataHash,
            )
            foreground {
                if (callerJson == null) {
                    finishWithUnknown()
                    return@foreground
                }
                unlock(R.string.prompt_title_create) { key ->
                    background {
                        val answer = try {
                            NativeCall.of(
                                NativeVault.nativeCreatePasskey(
                                    key, callerJson, requestJson, NativeVault.PROOF_VERIFICATION,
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
                                deliver(CreatePublicKeyCredentialResponse(responseJson))
                            }
                        }
                    }
                }
            }
        }
    }

    private fun savePassword(appInfo: CallingAppInfo, allowlist: String, username: String, password: String) {
        val targetJson = CallerFacts.targetJson(appInfo, allowlist)
        // The title is only a label: the page host, or the package name. Never a value the calling app chose.
        val origin = CallerFacts.privilegedOrigin(appInfo, allowlist)
        val title = origin?.removePrefix("https://") ?: appInfo.packageName
        unlock(R.string.prompt_title_save) { key ->
            background {
                val answer = try {
                    NativeCall.of(NativeVault.nativeSaveLogin(key, targetJson, title, username, password))
                } finally {
                    key.fill(0)
                }
                foreground {
                    if (answer.ok) deliver(CreatePasswordResponse()) else finishWithUnknown()
                }
            }
        }
    }

    private fun unlock(title: Int, onKey: (ByteArray) -> Unit) {
        DeviceUnlockKey(this).unlock(
            activity = this,
            title = getString(title),
            subtitle = null,
            negative = getString(R.string.prompt_negative),
            onKey = onKey,
            onFailure = { failure ->
                explain(failure)
                if (failure == UnlockFailure.CANCELLED) finishWithCancel() else finishWithUnknown()
            },
        )
    }

    private fun deliver(response: androidx.credentials.CreateCredentialResponse) {
        val result = Intent()
        PendingIntentHandler.setCreateCredentialResponse(result, response)
        setResult(Activity.RESULT_OK, result)
        finish()
    }

    private fun finishWithCancel() {
        val result = Intent()
        PendingIntentHandler.setCreateCredentialException(result, CreateCredentialCancellationException())
        setResult(Activity.RESULT_OK, result)
        finish()
    }

    private fun finishWithUnknown() {
        val result = Intent()
        PendingIntentHandler.setCreateCredentialException(result, CreateCredentialUnknownException())
        setResult(Activity.RESULT_OK, result)
        finish()
    }
}
