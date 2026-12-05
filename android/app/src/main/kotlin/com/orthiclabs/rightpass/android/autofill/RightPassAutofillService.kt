package com.orthiclabs.rightpass.android.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import com.orthiclabs.rightpass.android.CallerFacts
import com.orthiclabs.rightpass.android.DeviceUnlockKey
import com.orthiclabs.rightpass.android.PrivilegedAllowlist
import com.orthiclabs.rightpass.android.R

/**
 * The Autofill service: passwords, for Android 8 to 13 and for apps that have not adopted Credential Manager.
 *
 * It lists nothing itself. A fill request is answered with one **authenticated dataset** ("RightPass") whose activity
 * ([AutofillAuthActivity]) prompts the person, opens the vault, picks the login that matches, and returns the real values.
 * So no username, no title and no site name is ever shown on a screen before the person is verified, and this service
 * (which has no screen and no prompt) never holds a key.
 *
 * Who the target is: the foreground app comes from `AssistStructure.activityComponent` and its signing certificate from
 * `PackageManager`; a page it reports is a claim that Rust believes only for a privileged browser (the allowlist asset).
 * Compat-mode browsers (those that do not report a web domain themselves) are not supported: there is no page, so the
 * browser app itself is the target and matches nothing. No accessibility service is used or declared.
 *
 * Save: `onSaveRequest` copies the submitted values into [PendingSave] and starts [SaveLoginActivity], which asks the person
 * to confirm and verifies them before the login is written as a new item (never an overwrite).
 *
 * API NAMES TO CONFIRM (Android framework, documented at developer.android.com/identity/autofill/autofill-services):
 * `AutofillService.onFillRequest/onSaveRequest`, `Dataset.Builder(RemoteViews)` (deprecated from API 33 in favour of
 * `Dataset.Builder(Presentations)`), `Dataset.Builder.setValue(AutofillId, AutofillValue?)` with a null value for an
 * authenticated dataset, `Dataset.Builder.setAuthentication(IntentSender)`, `SaveInfo.Builder(int, Array<AutofillId>)`,
 * `SaveCallback.onSuccess(IntentSender)` (API 28).
 */
class RightPassAutofillService : AutofillService() {

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        val form = structure?.let { FormParser.parse(it) }
        // Never fill RightPass into itself; and nothing to offer before the device is set up.
        if (form == null || form.packageName == packageName || !DeviceUnlockKey(this).isEnrolled()) {
            callback.onSuccess(null)
            return
        }
        val presentation = RemoteViews(packageName, R.layout.autofill_item)
        val authIntent = Intent(this, AutofillAuthActivity::class.java)
            .putExtra(AutofillAuthActivity.EXTRA_PASSWORD_ID, form.passwordId)
            .putExtra(AutofillAuthActivity.EXTRA_USERNAME_ID, form.usernameId)
            .putExtra(AutofillAuthActivity.EXTRA_PACKAGE, form.packageName)
            .putExtra(AutofillAuthActivity.EXTRA_WEB_ORIGIN, form.webOrigin)
        // Immutable and cancel-current: the extras are ours alone, and an old request's intent must not be reused.
        val sender = PendingIntent.getActivity(
            this,
            REQUEST_AUTH,
            authIntent,
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        ).intentSender

        @Suppress("DEPRECATION")
        val dataset = Dataset.Builder(presentation).apply {
            form.usernameId?.let { setValue(it, null) }
            setValue(form.passwordId, null)
            setAuthentication(sender)
        }.build()

        val required: Array<AutofillId> = arrayOf(form.passwordId)
        val saveInfo = SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, required).apply {
            form.usernameId?.let { setOptionalIds(arrayOf(it)) }
        }.build()
        callback.onSuccess(FillResponse.Builder().addDataset(dataset).setSaveInfo(saveInfo).build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        val form = structure?.let { FormParser.parse(it) }
        if (form == null || form.password.isEmpty() || form.packageName == packageName) {
            callback.onFailure(null)
            return
        }
        val allowlist = PrivilegedAllowlist.load(this)
        val targetJson = CallerFacts.autofillTargetJson(packageManager, form.packageName, form.webOrigin, allowlist)
        if (targetJson == null) {
            callback.onFailure(null)
            return
        }
        // The title is only a label: the page host or the package name, never a value the app chose.
        val title = form.webOrigin?.removePrefix("https://") ?: form.packageName
        PendingSave.put(targetJson, title, form.username, form.password)
        val sender = PendingIntent.getActivity(
            this,
            REQUEST_SAVE,
            Intent(this, SaveLoginActivity::class.java),
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        ).intentSender
        callback.onSuccess(sender)
    }

    private companion object {
        const val REQUEST_AUTH = 1
        const val REQUEST_SAVE = 2
    }
}
