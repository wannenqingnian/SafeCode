package com.cl.safecode

import android.app.assist.AssistStructure
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import androidx.annotation.RequiresApi
import java.util.Locale

internal data class AutofillFormTarget(
    val packageName: String,
    val webAuthority: String?,
    val fields: AutofillTargets<AutofillId>,
)

@RequiresApi(Build.VERSION_CODES.O)
internal object AutofillFormParser {
    private val KNOWN_BROWSER_PACKAGES = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "com.microsoft.emmx",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "org.mozilla.fenix",
        "com.brave.browser",
        "com.opera.browser",
        "com.opera.mini.native",
        "com.vivaldi.browser",
        "com.sec.android.app.sbrowser",
        "mark.via",
        "mark.via.gp",
        "com.quark.browser",
        "com.UCMobile",
        "com.android.browser",
        "com.huawei.browser",
        "com.hihonor.baidu.browser",
        "com.heytap.browser",
        "com.coloros.browser",
        "com.vivo.browser",
        "com.kiwibrowser.browser",
        "com.duckduckgo.mobile.android",
        "com.yandex.browser",
        "com.tencent.mtt",
        "sogou.mobile.explorer",
        "com.mycompany.app.soulbrowser",
        "com.mmbox.xbrowser",
        "com.mmbox.xbrowser.pro",
        "com.mi.globalbrowser",
    )

    fun isKnownBrowser(pkg: String): Boolean = pkg in KNOWN_BROWSER_PACKAGES

    private val PASSWORD_KEYWORDS = listOf(
        "password", "passwd", "pwd", "passcode", "密码", "口令",
    )

    private val USERNAME_KEYWORDS = listOf(
        "username", "uname", "account", "acct", "userid", "passport",
        "login_id", "loginid", "email", "e-mail", "mobile", "phone",
        "账号", "帐号", "用户名", "手机号", "手机号码", "邮箱", "登录名", "qq号",
    )

    private val dnsLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    private val htmlTextTypes = setOf("", "text", "email", "password", "tel", "number")
    private val passwordVariations = setOf(
        InputType.TYPE_TEXT_VARIATION_PASSWORD,
        InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
        InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
    )
    private val usernameVariations = setOf(
        InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
        InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS,
    )
    private val excludedHints = setOf(
        "new-password", "newpassword", "newusername", "new-username",
        "one-time-code", "smsotp", "otp", "creditcardnumber",
        "creditcardsecuritycode", "cc-number", "cc-csc", "street-address",
    )
    private val usernameHints = setOf("username", "email", "emailaddress")
    private val EXCLUDED_FIELD_KEYWORDS = listOf(
        "search", "query", "keyword", "filter", "omnibox", "url_bar", "urlbar",
        "address_bar", "addressbar", "location_bar", "input_url", "toolbar",
        "chat", "message", "msg_", "comment", "reply", "post_content", "memo",
        "note", "caption", "subject", "remark", "feedback", "captcha", "verify",
        "vcode", "smscode", "authcode", "invite", "coupon", "amount", "money",
        "搜索", "查找", "筛选", "网址", "输入网址", "发消息", "聊天", "评论",
        "回复", "备注", "验证码", "短信码", "邀请码", "金额",
    )

    private data class ParsedForm(
        val domain: String? = null,
        val scheme: String? = null,
        val web: Boolean = false,
        val fields: MutableList<AutofillField<AutofillId>> = mutableListOf(),
        var containerFocused: Boolean = false,
    )

    fun parse(
        context: Context,
        structure: AssistStructure,
        cancellationSignal: CancellationSignal = CancellationSignal(),
        expected: AutofillTargets<AutofillId>? = null,
        forSave: Boolean = false,
    ): AutofillFormTarget? {
        val caller = structure.activityComponent?.packageName
        if (caller.isNullOrBlank() || caller == context.packageName) return null
        val browser = isKnownBrowser(caller) || AutofillBrowserTrust.isDefault(context, caller)

        val forms = mutableListOf<ParsedForm>()
        for (i in 0 until structure.windowNodeCount) {
            val root = ParsedForm().also(forms::add)
            traverseNode(structure.getWindowNodeAt(i).rootViewNode, root, forms, cancellationSignal, forSave)
        }
        if (cancellationSignal.isCanceled) return null

        val focusedForms = forms.filter { form -> form.fields.any { it.focused } }
        val form = if (expected != null) {
            forms.singleOrNull { expected.matchesForm(it.fields) }
        } else if (focusedForms.isEmpty()) {
            // After a reload, some browsers only report the form's virtual IDs.
            // Suggest only on those specific IDs when the reported document is unambiguous.
            val focusedDocument = forms.singleOrNull { it.web && it.containerFocused }
            forms.singleOrNull {
                val trustedDocument = it.web && (focusedDocument == null ||
                    (it.domain == focusedDocument.domain && it.scheme == focusedDocument.scheme))
                (trustedDocument || (!browser && !it.web && focusedDocument == null)) &&
                    selectAutofillTargets(it.fields, containerFocused = true) != null
            }
        } else focusedForms.singleOrNull()
        if (form == null) return null
        val targets = expected ?: selectAutofillTargets(form.fields, focusedForms.isEmpty()) ?: return null
        val web = form.web || browser
        // WebViews embedded in regular apps must be usable too; only browsers need the
        // browser-package trust gate, while every caller still requires HTTPS.
        val safeDomain = if (web) exactHttpsAutofillAuthority(
            form.domain,
            form.scheme,
            !browser || AutofillBrowserTrust.isTrusted(context, caller),
        ) else null
        if (web && safeDomain == null) return null
        return AutofillFormTarget(caller, safeDomain, targets)
    }

    private fun traverseNode(
        node: AssistStructure.ViewNode,
        parent: ParsedForm,
        forms: MutableList<ParsedForm>,
        cancellationSignal: CancellationSignal,
        forSave: Boolean,
    ) {
        if (cancellationSignal.isCanceled) return
        val html = node.htmlInfo
        val tag = html?.tag?.lowercase(Locale.ROOT)
        val rawDomain = node.webDomain?.takeIf { it.isNotBlank() }
        val hasFullUrl = rawDomain?.contains("://") == true
        val source = rawDomain?.let { Uri.parse(if (hasFullUrl) it else "https://$it") }
        val frameworkScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            node.webScheme?.lowercase(Locale.ROOT) else null
        val urlScheme = source?.scheme?.lowercase(Locale.ROOT)?.takeIf { hasFullUrl }
        val ownScheme = if (frameworkScheme != null && urlScheme != null &&
            frameworkScheme != urlScheme) "" else frameworkScheme ?: urlScheme
        val domain = source?.let { uri ->
            val host = uri.host?.lowercase(Locale.ROOT) ?: return@let null
            val port = uri.port
            val authority = uri.encodedAuthority?.lowercase(Locale.ROOT)
            if (uri.userInfo != null || !(uri.path.isNullOrEmpty() || uri.path == "/") ||
                uri.query != null || uri.fragment != null ||
                !host.split('.').all(dnsLabel::matches)) return@let null
            when {
                port == -1 && authority == host -> host
                port in 1..65535 && authority == "$host:$port" -> if (port == 443) host else "$host:$port"
                else -> null
            }
        }
        val webView = node.className?.endsWith("WebView", ignoreCase = true) == true
        val newOrigin = (source != null && (!parent.web || domain != parent.domain)) ||
            (ownScheme != null && ownScheme != parent.scheme)
        val out = if (newOrigin || tag == "form" || tag == "iframe" ||
            ((html != null || webView) && !parent.web)
        ) {
            ParsedForm(
                domain = if (source != null || tag == "iframe" || newOrigin) domain else parent.domain,
                scheme = if (source != null || tag == "iframe" || newOrigin) {
                    ownScheme ?: parent.scheme.takeIf { tag != "iframe" && domain != null && parent.domain == domain }
                } else parent.scheme,
                web = true,
            ).also(forms::add)
        } else {
            parent
        }

        val autofillId = node.autofillId
        val editable = autofillId != null && (forSave || (node.visibility == View.VISIBLE && node.isEnabled)) &&
            (node.autofillType == View.AUTOFILL_TYPE_TEXT || tag == "input" || tag == "textarea" ||
                node.className?.contains("EditText", ignoreCase = true) == true)
        if (editable && autofillId != null) {
            out.fields.add(classify(node, autofillId, tag))
        } else if (node.isFocused && out.web && (webView || rawDomain != null || tag == "form")) {
            out.containerFocused = true
        }

        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), out, forms, cancellationSignal, forSave)
        }
    }

    private fun classify(
        node: AssistStructure.ViewNode,
        id: AutofillId,
        tag: String?,
    ): AutofillField<AutofillId> {
        val attrs = node.htmlInfo?.attributes.orEmpty().associate {
            it.first.lowercase(Locale.ROOT) to it.second.orEmpty()
        }
        val type = attrs["type"].orEmpty().lowercase(Locale.ROOT)
        val hints = (node.autofillHints.orEmpty().asList() +
            attrs["autocomplete"].orEmpty().split(Regex("\\s+")))
            .map { it.lowercase(Locale.ROOT) }
        val descriptor = listOfNotNull(
            node.idEntry, node.hint, node.contentDescription?.toString(),
            attrs["id"], attrs["name"], attrs["placeholder"], attrs["aria-label"],
        ).joinToString(" ").lowercase(Locale.ROOT)
        val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        val textInput = inputClass == InputType.TYPE_CLASS_TEXT
        val current = "current-password" in hints
        val role = when {
            tag == "textarea" || (tag == "input" && (type !in htmlTextTypes ||
                "readonly" in attrs || "disabled" in attrs)) ||
                hints.any(excludedHints::contains) -> AutofillRole.EXCLUDED
            textInput && (variation == InputType.TYPE_TEXT_VARIATION_URI ||
                (node.inputType and InputType.TYPE_TEXT_FLAG_MULTI_LINE) != 0) -> AutofillRole.EXCLUDED
            current || View.AUTOFILL_HINT_PASSWORD in hints || type == "password" ||
                (textInput && variation in passwordVariations) ||
                (inputClass == InputType.TYPE_CLASS_NUMBER &&
                    variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) -> {
                // Explicit OTP and verification fields are excluded even when masked.
                if (!current && descriptor.let { text ->
                        listOf("otp", "captcha", "vcode", "smscode", "验证码", "短信码").any(text::contains)
                    }) AutofillRole.EXCLUDED else AutofillRole.PASSWORD
            }
            hints.any(usernameHints::contains) -> AutofillRole.USERNAME
            EXCLUDED_FIELD_KEYWORDS.any(descriptor::contains) -> AutofillRole.EXCLUDED
            type == "email" || (textInput && variation in usernameVariations) ||
                USERNAME_KEYWORDS.any(descriptor::contains) -> AutofillRole.USERNAME
            PASSWORD_KEYWORDS.any(descriptor::contains) &&
                type in setOf("", "text") && (textInput || tag == "input") -> AutofillRole.PASSWORD
            inputClass == InputType.TYPE_CLASS_NUMBER || type == "number" -> AutofillRole.EXCLUDED
            else -> AutofillRole.TEXT
        }
        return AutofillField(id, role, node.isFocused, current)
    }
}
