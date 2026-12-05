package com.orthiclabs.rightpass.android.autofill

import android.app.Activity
import android.os.Bundle
import androidx.appcompat.app.AlertDialog
import com.orthiclabs.rightpass.android.DeviceUnlockKey
import com.orthiclabs.rightpass.android.NativeCall
import com.orthiclabs.rightpass.android.NativeVault
import com.orthiclabs.rightpass.android.PromptActivity
import com.orthiclabs.rightpass.android.R

/**
 * The confirmation behind an Autofill save request: shows where the login would be saved (the page host or the package
 * name, and the username, never the password), and on "Save" verifies the person with `BiometricPrompt` before one new
 * login item is written. Never an overwrite of an existing login; a duplicate is the person's to delete.
 */
internal class SaveLoginActivity : PromptActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val entry = PendingSave.take()
        if (entry == null) {
            finish()
            return
        }
        val what = if (entry.username.isBlank()) entry.title else "${entry.title} (${entry.username})"
        AlertDialog.Builder(this)
            .setTitle(R.string.save_title)
            .setMessage(what)
            .setPositiveButton(R.string.save_confirm) { _, _ -> verifyAndSave(entry) }
            .setNegativeButton(R.string.save_cancel) { _, _ -> finish() }
            .setOnCancelListener { finish() }
            .show()
    }

    private fun verifyAndSave(entry: PendingSave.Entry) {
        DeviceUnlockKey(this).unlock(
            activity = this,
            title = getString(R.string.prompt_title_save),
            subtitle = entry.title,
            negative = getString(R.string.prompt_negative),
            onKey = { key ->
                background {
                    val answer = try {
                        NativeCall.of(
                            NativeVault.nativeSaveLogin(key, entry.targetJson, entry.title, entry.username, entry.password),
                        )
                    } finally {
                        key.fill(0)
                    }
                    foreground {
                        if (!answer.ok) tell(R.string.save_failed)
                        setResult(Activity.RESULT_OK)
                        finish()
                    }
                }
            },
            onFailure = { failure ->
                explain(failure)
                finish()
            },
        )
    }
}
