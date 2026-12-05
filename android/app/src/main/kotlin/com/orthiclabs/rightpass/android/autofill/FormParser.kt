package com.orthiclabs.rightpass.android.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

/**
 * What the Autofill service learned from one screen: where the password field is, the username field if there is one, the
 * foreground app, and the page the app reports (if it reports one).
 *
 * Rules, each a guard against filling the wrong thing:
 *  - Only visible fields are considered ("never fill hidden fields").
 *  - A page is reported as an https origin only when the app reports the scheme `https`. A domain reported with any other
 *    scheme (or none) makes the whole form unusable ([parse] returns null), not an app form: the app is a browser and an
 *    insecure or unknown page is not filled.
 *  - The page is **a claim by the foreground app**, not a fact. Rust believes it only when that app is on the privileged-
 *    browser allowlist (`crates/android-ffi/src/logins.rs`); this parser only reads it.
 *  - The package comes from `AssistStructure.activityComponent`, which the system fills in.
 *  - Bounded: at most [MAX_NODES] nodes and [MAX_DEPTH] levels are walked.
 */
internal class ParsedForm(
    val packageName: String,
    val webOrigin: String?,
    val usernameId: AutofillId?,
    val passwordId: AutofillId,
    /** The current text of the fields, for a save request. Empty on a fill request. */
    val username: String,
    val password: String,
)

internal object FormParser {
    private const val MAX_NODES = 5_000
    private const val MAX_DEPTH = 64

    fun parse(structure: AssistStructure): ParsedForm? {
        val packageName = structure.activityComponent?.packageName ?: return null
        val walk = Walk()
        for (i in 0 until structure.windowNodeCount) {
            walk.visit(structure.getWindowNodeAt(i).rootViewNode, 0)
        }
        val password = walk.password ?: return null
        var origin: String? = null
        val domain = walk.webDomain
        if (!domain.isNullOrEmpty()) {
            if (walk.webScheme != "https") return null
            origin = "https://$domain"
        }
        return ParsedForm(
            packageName = packageName,
            webOrigin = origin,
            usernameId = walk.username?.first,
            passwordId = password.first,
            username = walk.username?.second.orEmpty(),
            password = password.second,
        )
    }

    private class Walk {
        var username: Pair<AutofillId, String>? = null
        var password: Pair<AutofillId, String>? = null
        var webDomain: String? = null
        var webScheme: String? = null
        private var lastText: Pair<AutofillId, String>? = null
        private var count = 0

        fun visit(node: AssistStructure.ViewNode, depth: Int) {
            if (depth > MAX_DEPTH || ++count > MAX_NODES) return
            if (webDomain == null && !node.webDomain.isNullOrEmpty()) {
                webDomain = node.webDomain
                webScheme = node.webScheme
            }
            val id = node.autofillId
            if (id != null && node.visibility == View.VISIBLE && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                val text = node.autofillValue?.takeIf { it.isText }?.textValue?.toString().orEmpty()
                if (isPassword(node)) {
                    if (password == null) {
                        password = id to text
                        // Without a hint, the text field just before the password field is the username.
                        if (username == null) username = lastText
                    }
                } else if (hasUsernameHint(node)) {
                    if (username == null) username = id to text
                } else {
                    lastText = id to text
                }
            }
            for (i in 0 until node.childCount) visit(node.getChildAt(i), depth + 1)
        }

        private fun hasUsernameHint(node: AssistStructure.ViewNode): Boolean {
            val hints = node.autofillHints ?: return false
            return hints.any { it == View.AUTOFILL_HINT_USERNAME || it == View.AUTOFILL_HINT_EMAIL_ADDRESS }
        }

        private fun isPassword(node: AssistStructure.ViewNode): Boolean {
            if (node.autofillHints?.any { it == View.AUTOFILL_HINT_PASSWORD } == true) return true
            val type = node.inputType
            val cls = type and InputType.TYPE_MASK_CLASS
            val variation = type and InputType.TYPE_MASK_VARIATION
            if (cls == InputType.TYPE_CLASS_TEXT &&
                (
                    variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                    )
            ) {
                return true
            }
            if (cls == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return true
            val html = node.htmlInfo ?: return false
            if (!"input".equals(html.tag, ignoreCase = true)) return false
            return html.attributes?.any { it.first == "type" && "password".equals(it.second, ignoreCase = true) } == true
        }
    }
}
