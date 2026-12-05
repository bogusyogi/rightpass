package com.orthiclabs.rightpass.android.autofill

import android.os.SystemClock

/**
 * The one login an Autofill save request is waiting to save, between `onSaveRequest` (a service: no screen, no prompt) and
 * [SaveLoginActivity] (the person confirms and is verified).
 *
 * It lives in this process's memory only, for [TTL_MS], and is handed out once: never in an Intent extra, a file or a log.
 * The password is a Java `String` because the Autofill framework hands it over as text; it cannot be wiped, only dropped.
 */
internal object PendingSave {
    private const val TTL_MS = 2 * 60 * 1000L

    class Entry(
        val targetJson: String,
        val title: String,
        val username: String,
        val password: String,
        val expiresAt: Long,
    )

    @Volatile
    private var entry: Entry? = null

    fun put(targetJson: String, title: String, username: String, password: String) {
        entry = Entry(targetJson, title, username, password, SystemClock.elapsedRealtime() + TTL_MS)
    }

    /** The waiting login, once, if it has not expired. */
    @Synchronized
    fun take(): Entry? {
        val taken = entry
        entry = null
        return taken?.takeIf { SystemClock.elapsedRealtime() < it.expiresAt }
    }
}
