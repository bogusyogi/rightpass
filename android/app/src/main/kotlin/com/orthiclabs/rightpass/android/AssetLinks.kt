package com.orthiclabs.rightpass.android

import android.content.Context
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.HttpsURLConnection

/**
 * The relying party's Digital Asset Links file.
 *
 * The file is the relying party's own statement of which Android apps (package and signing certificate) may use its
 * passkeys and saved logins. This fetches it directly from the relying party's host (not through a third party), over
 * https, with no redirect, a short timeout and a size cap. Blocking: call from a worker thread. The text is only ever read
 * by Rust (`assetlinks.rs`), which skips anything that is not exactly the documented shape.
 */
internal object AssetLinks {
    private const val MAX_BYTES = 256 * 1024
    private const val TIMEOUT_MS = 5_000
    private const val TTL_MS = 5 * 60 * 1000L

    // Lower-case ASCII labels only. A relying party id that is not already in that form (a Unicode name) is not fetched at
    // all, so no look-alike host can be built from it; the passkey core refuses it as well.
    private val HOST = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

    private class Entry(val text: String, val at: Long)

    private val cache = ConcurrentHashMap<String, Entry>()

    /** The assetlinks text for [rpId], or null when it cannot be fetched as a plain 200 response. Null binds nothing. */
    fun fetch(rpId: String): String? {
        if (rpId.length > 253 || !HOST.matches(rpId)) return null
        val now = System.currentTimeMillis()
        cache[rpId]?.let { if (now - it.at < TTL_MS) return it.text }
        val text = download(rpId) ?: return null
        cache[rpId] = Entry(text, now)
        return text
    }

    private fun download(rpId: String): String? {
        var connection: HttpsURLConnection? = null
        return try {
            val url = URL("https://$rpId/.well-known/assetlinks.json")
            val opened = url.openConnection() as? HttpsURLConnection ?: return null
            connection = opened
            opened.instanceFollowRedirects = false
            opened.connectTimeout = TIMEOUT_MS
            opened.readTimeout = TIMEOUT_MS
            opened.requestMethod = "GET"
            opened.useCaches = false
            opened.setRequestProperty("Accept", "application/json")
            if (opened.responseCode != HttpURLConnection.HTTP_OK) return null
            opened.inputStream.use { stream ->
                val buffer = ByteArrayOutputStream()
                val chunk = ByteArray(8 * 1024)
                while (true) {
                    val read = stream.read(chunk)
                    if (read < 0) break
                    if (buffer.size() + read > MAX_BYTES) return null
                    buffer.write(chunk, 0, read)
                }
                buffer.toString(Charsets.UTF_8.name())
            }
        } catch (e: IOException) {
            null
        } finally {
            connection?.disconnect()
        }
    }
}

/** The privileged-browser allowlist: Google's published list, shipped as an asset and refreshed at release time. */
internal object PrivilegedAllowlist {
    private const val ASSET = "privileged_browsers.json"

    /**
     * The allowlist text. The checked-in asset is a placeholder with no apps, which trusts no browser; the release build
     * refuses to ship it (`verifyPrivilegedAllowlist` in app/build.gradle.kts). On a read failure the same empty list is
     * returned, so a missing asset also trusts no browser.
     */
    fun load(context: Context): String =
        try {
            context.assets.open(ASSET).bufferedReader(Charsets.UTF_8).use { it.readText() }
        } catch (e: IOException) {
            "{\"apps\":[]}"
        }
}
