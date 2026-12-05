package com.orthiclabs.rightpass.android.autofill

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.appcompat.app.AlertDialog
import androidx.core.content.IntentCompat
import com.orthiclabs.rightpass.android.CallerFacts
import com.orthiclabs.rightpass.android.DeviceUnlockKey
import com.orthiclabs.rightpass.android.NativeCall
import com.orthiclabs.rightpass.android.NativeVault
import com.orthiclabs.rightpass.android.PrivilegedAllowlist
import com.orthiclabs.rightpass.android.PromptActivity
import com.orthiclabs.rightpass.android.R
import com.orthiclabs.rightpass.android.UnlockFailure
import org.json.JSONArray

/**
 * The activity behind the "RightPass" dataset: verifies the person, finds the login that matches, and returns the values.
 *
 * Flow: `BiometricPrompt` (auth-per-use Keystore key) releases the root key; Rust lists the logins bound to this target
 * (the page, for a privileged browser, or the app's package and signing certificate); none ends the flow with a message,
 * one is revealed, several are offered in a plain dialog. The reveal decides the target again in Rust. The result is a
 * `Dataset` with the username and the password, returned through `EXTRA_AUTHENTICATION_RESULT`. The root key is wiped as
 * soon as the reveal returns or the dialog is dismissed.
 *
 * The password reaches the Autofill framework as a Java `String`, which cannot be wiped: a limit of the framework, said
 * plainly in the README.
 */
internal class AutofillAuthActivity : PromptActivity() {
    private var usernameId: AutofillId? = null
    private lateinit var passwordId: AutofillId
    private lateinit var targetJson: String

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val password = IntentCompat.getParcelableExtra(intent, EXTRA_PASSWORD_ID, AutofillId::class.java)
        val packageName = intent.getStringExtra(EXTRA_PACKAGE)
        if (password == null || packageName == null) {
            cancel()
            return
        }
        passwordId = password
        usernameId = IntentCompat.getParcelableExtra(intent, EXTRA_USERNAME_ID, AutofillId::class.java)
        val target = CallerFacts.autofillTargetJson(
            packageManager,
            packageName,
            intent.getStringExtra(EXTRA_WEB_ORIGIN),
            PrivilegedAllowlist.load(this),
        )
        if (target == null) {
            cancel()
            return
        }
        targetJson = target
        DeviceUnlockKey(this).unlock(
            activity = this,
            title = getString(R.string.prompt_title_fill),
            subtitle = null,
            negative = getString(R.string.prompt_negative),
            onKey = ::onKey,
            onFailure = { failure ->
                explain(failure)
                cancel()
            },
        )
    }

    private fun onKey(key: ByteArray) {
        background {
            val listed = NativeCall.of(NativeVault.nativeListLogins(key, targetJson))
            val logins = if (listed.ok) listed.json.optJSONArray("logins") else null
            foreground {
                when {
                    logins == null -> {
                        key.fill(0)
                        cancel()
                    }
                    logins.length() == 0 -> {
                        key.fill(0)
                        tell(R.string.no_login)
                        cancel()
                    }
                    logins.length() == 1 -> reveal(key, logins.optJSONObject(0)?.optString("id", "").orEmpty())
                    else -> choose(key, logins)
                }
            }
        }
    }

    private fun choose(key: ByteArray, logins: JSONArray) {
        val ids = ArrayList<String>()
        val labels = ArrayList<String>()
        for (i in 0 until logins.length()) {
            val login = logins.optJSONObject(i) ?: continue
            val id = login.optString("id", "")
            if (id.isEmpty()) continue
            ids += id
            val user = login.optString("username", "")
            val title = login.optString("title", "")
            labels += if (user.isBlank()) title else "$title ($user)"
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.chooser_title)
            .setItems(labels.toTypedArray()) { _, which -> reveal(key, ids[which]) }
            .setOnCancelListener {
                key.fill(0)
                cancel()
            }
            .show()
    }

    private fun reveal(key: ByteArray, itemId: String) {
        if (itemId.isEmpty()) {
            key.fill(0)
            cancel()
            return
        }
        background {
            val answer = try {
                NativeCall.of(NativeVault.nativeRevealLogin(key, itemId, targetJson))
            } finally {
                key.fill(0)
            }
            foreground { deliver(answer) }
        }
    }

    private fun deliver(answer: NativeCall) {
        val username = answer.takeIf { it.ok }?.text("username")
        val password = answer.takeIf { it.ok }?.text("password")
        if (username == null || password == null) {
            cancel()
            return
        }
        val presentation = RemoteViews(packageName, R.layout.autofill_item)

        @Suppress("DEPRECATION")
        val dataset = Dataset.Builder(presentation).apply {
            usernameId?.let { setValue(it, AutofillValue.forText(username), presentation) }
            setValue(passwordId, AutofillValue.forText(password), presentation)
        }.build()
        setResult(
            Activity.RESULT_OK,
            Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset),
        )
        finish()
    }

    private fun cancel() {
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

    companion object {
        const val EXTRA_PASSWORD_ID = "com.orthiclabs.rightpass.extra.PASSWORD_ID"
        const val EXTRA_USERNAME_ID = "com.orthiclabs.rightpass.extra.USERNAME_ID"
        const val EXTRA_PACKAGE = "com.orthiclabs.rightpass.extra.PACKAGE"
        const val EXTRA_WEB_ORIGIN = "com.orthiclabs.rightpass.extra.WEB_ORIGIN"
    }
}
