package com.safecode.safecode

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android 系统级自动填充服务（AutofillService）：
 * 同时支持原生应用、内嵌 WebView 登录页与主流浏览器网站表单自动填充，
 * 使用 Dataset 级认证以兼容 Android 8~16 单击即填。
 */
@RequiresApi(Build.VERSION_CODES.O)
class SafeCodeAutofillService : AutofillService() {

    private companion object {
        val requestId = AtomicInteger()

        val KNOWN_BROWSER_PACKAGES = setOf(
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
        )

        val BLOCKED_SCHEMES = setOf("javascript", "file", "data", "about", "content", "blob")

        val PASSWORD_KEYWORDS = listOf(
            "password", "passwd", "pwd", "passcode", "密码", "口令",
        )

        val USERNAME_KEYWORDS = listOf(
            "user", "username", "uname", "account", "acct", "phone", "mobile",
            "tel", "email", "mail", "login", "userid", "passport",
            "账号", "帐号", "用户名", "手机", "邮箱", "登录",
        )

        val SEARCH_KEYWORDS = listOf(
            "search", "query", "keyword", "filter", "搜索", "查找", "筛选",
        )
    }

    private data class ParsedForm(
        val domain: String? = null,
        val scheme: String? = null,
        val web: Boolean = false,
        var usernameId: AutofillId? = null,
        var passwordId: AutofillId? = null,
        val editableTextIds: MutableList<AutofillId> = mutableListOf(),
        var focusedEditableId: AutofillId? = null,
        var focused: Boolean = false,
        var focusedField: Boolean = false,
    ) {
        val hasExplicitFields get() = usernameId != null || passwordId != null
        val hasAnyFields get() = hasExplicitFields || focusedEditableId != null
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val context = request.fillContexts.lastOrNull() ?: run {
            callback.onSuccess(null)
            return
        }
        val structure = context.structure
        val caller = structure.activityComponent?.packageName
        if (caller == packageName) {
            callback.onSuccess(null)
            return
        }

        val forms = mutableListOf<ParsedForm>()
        for (i in 0 until structure.windowNodeCount) {
            val root = ParsedForm()
            forms.add(root)
            traverseNode(structure.getWindowNodeAt(i).rootViewNode, root, forms)
        }

        // 若某表单仅有密码框而无显式用户名框，自动将密码框前的可编辑文本框识别为用户名框
        for (f in forms) {
            if (f.passwordId != null && f.usernameId == null && f.editableTextIds.isNotEmpty()) {
                f.usernameId = f.editableTextIds.last()
            }
        }

        val focused = forms.filter { it.focused }
        val parsed = focused.firstOrNull { it.focusedField && it.hasExplicitFields }
            ?: focused.firstOrNull { it.hasExplicitFields }
            ?: forms.firstOrNull { it.hasExplicitFields }
            ?: focused.firstOrNull { it.focusedEditableId != null }
            ?: forms.firstOrNull { it.focusedEditableId != null }

        if (parsed == null || !parsed.hasAnyFields) {
            callback.onSuccess(null)
            return
        }

        val isBrowser = isBrowserApp(caller)
        // 浏览器必须能解析出合法域名且不能是危险协议；普通应用（含内嵌 WebView）允许按包名或域名填充
        val safeDomain = if (parsed.domain != null &&
            (parsed.scheme == null || parsed.scheme !in BLOCKED_SCHEMES)
        ) {
            parsed.domain
        } else {
            null
        }
        if (isBrowser && safeDomain == null) {
            callback.onSuccess(null)
            return
        }

        val usernameId = parsed.usernameId ?: if (parsed.passwordId == null) parsed.focusedEditableId else null
        val passwordId = parsed.passwordId
        val ids = listOfNotNull(usernameId, passwordId).distinct()
        if (ids.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val appLabel = caller?.let { pkg ->
            try {
                val ai = packageManager.getApplicationInfo(pkg, 0)
                packageManager.getApplicationLabel(ai)?.toString()?.trim()?.ifEmpty { pkg }
            } catch (_: Exception) {
                pkg
            }
        }
        val targetLabel = safeDomain ?: appLabel ?: "此应用"
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, "使用 SafeCode 填充 ($targetLabel)")
        }

        val authIntent = Intent(this, AutofillAuthenticationActivity::class.java).apply {
            action = MainActivity.ACTION_AUTOFILL
            safeDomain?.let { putExtra("autofill_web_domain", it) }
            caller?.let { putExtra("autofill_package_name", it) }
            usernameId?.let { putExtra("autofill_username_id", it) }
            passwordId?.let { putExtra("autofill_password_id", it) }
        }
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT
        } else {
            PendingIntent.FLAG_ONE_SHOT
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            requestId.incrementAndGet(),
            authIntent,
            flags,
        )

        // 使用 Dataset 级认证，与 MainActivity 返回的 Dataset 精确匹配，避免 Android 11+ 忽略 FillResponse 级返回
        @Suppress("DEPRECATION")
        val datasetBuilder = Dataset.Builder(presentation)
        for (id in ids) {
            datasetBuilder.setValue(id, null)
        }
        datasetBuilder.setAuthentication(pendingIntent.intentSender)

        val responseBuilder = FillResponse.Builder()
            .addDataset(datasetBuilder.build())

        // 注册 SaveInfo 以支持新账号保存提醒（仅在识别到显式登录字段时注册）
        if (parsed.hasExplicitFields && !isBrowser) {
            val saveTypes = when {
                usernameId != null && passwordId != null ->
                    SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
                passwordId != null -> SaveInfo.SAVE_DATA_TYPE_PASSWORD
                else -> SaveInfo.SAVE_DATA_TYPE_USERNAME
            }
            responseBuilder.setSaveInfo(
                SaveInfo.Builder(saveTypes, ids.toTypedArray()).build()
            )
        }

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // 零知识保护：未解锁状态不直接明文落盘，确认系统回调并提示用户在 SafeCode 内保存
        callback.onSuccess()
    }

    @Suppress("DEPRECATION")
    private fun isBrowserApp(caller: String?): Boolean {
        if (caller.isNullOrBlank()) return false
        if (caller in KNOWN_BROWSER_PACKAGES) return true
        val browserIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://safecode.invalid"))
            .addCategory(Intent.CATEGORY_BROWSABLE)
        val resolved = packageManager.resolveActivity(browserIntent, PackageManager.MATCH_DEFAULT_ONLY)
            ?.activityInfo?.packageName
        return resolved == caller
    }

    private fun traverseNode(
        node: AssistStructure.ViewNode,
        parent: ParsedForm,
        forms: MutableList<ParsedForm>,
    ) {
        val html = node.htmlInfo
        val tag = html?.tag?.lowercase()
        val rawDomain = node.webDomain
        val source = rawDomain?.takeIf { it.isNotBlank() }?.let {
            Uri.parse(if (it.contains("://")) it else "https://$it")
        }
        val ownScheme = when {
            rawDomain?.contains("://") == true -> source?.scheme
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P -> node.webScheme
            else -> null
        }?.lowercase()
        val domain = if (source != null && source.userInfo == null) {
            source.host?.lowercase()?.takeIf { it.isNotBlank() }
        } else {
            null
        }
        val newOrigin = source != null && (!parent.web || domain != parent.domain ||
            (ownScheme != null && ownScheme != parent.scheme))
        val out = if (newOrigin || tag == "form" || tag == "iframe" ||
            (html != null && !parent.web)
        ) {
            ParsedForm(
                domain = if (source != null) domain else parent.domain,
                scheme = if (source != null) {
                    ownScheme ?: parent.scheme.takeIf { parent.domain == domain }
                } else parent.scheme,
                web = true,
            ).also(forms::add)
        } else {
            parent
        }

        if (node.isFocused) out.focused = true

        val autofillId = node.autofillId
        val isEditableNode = autofillId != null &&
            node.visibility == View.VISIBLE &&
            node.isEnabled &&
            (node.autofillType == View.AUTOFILL_TYPE_TEXT ||
                tag == "input" ||
                node.inputType != InputType.TYPE_NULL ||
                node.className?.contains("EditText", ignoreCase = true) == true)

        if (isEditableNode && autofillId != null) {
            val attributes = html?.attributes.orEmpty().associate {
                it.first.lowercase() to it.second.orEmpty().lowercase()
            }
            val htmlType = attributes["type"].orEmpty()
            val nonTextHtmlTypes = setOf(
                "hidden", "submit", "button", "checkbox", "radio", "file",
                "image", "reset", "range", "color", "date", "time", "search",
            )
            if (htmlType !in nonTextHtmlTypes) {
                val hints = (node.autofillHints.orEmpty().toList() +
                    attributes["autocomplete"].orEmpty().split(Regex("\\s+")))
                    .map { it.lowercase() }
                    .filter { it.isNotBlank() }

                val descriptors = listOfNotNull(
                    node.idEntry,
                    node.hint,
                    node.contentDescription?.toString(),
                    attributes["id"],
                    attributes["name"],
                    attributes["placeholder"],
                    attributes["aria-label"],
                ).joinToString(" ").lowercase()

                val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
                val variation = node.inputType and InputType.TYPE_MASK_VARIATION
                val isSearchField = SEARCH_KEYWORDS.any(descriptors::contains)

                val isPassword = htmlType == "password" ||
                    "current-password" in hints ||
                    View.AUTOFILL_HINT_PASSWORD in hints ||
                    (inputClass == InputType.TYPE_CLASS_TEXT && variation in listOf(
                        InputType.TYPE_TEXT_VARIATION_PASSWORD,
                        InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
                        InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                    )) ||
                    (inputClass == InputType.TYPE_CLASS_NUMBER &&
                        variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) ||
                    PASSWORD_KEYWORDS.any(descriptors::contains)

                val isUsername = hints.any {
                    it in listOf(
                        "username", "email", "emailaddress", "tel", "phone",
                        View.AUTOFILL_HINT_USERNAME,
                        View.AUTOFILL_HINT_EMAIL_ADDRESS,
                        View.AUTOFILL_HINT_PHONE,
                    )
                } ||
                    htmlType in listOf("email", "tel") ||
                    (inputClass == InputType.TYPE_CLASS_TEXT && variation in listOf(
                        InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
                        InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS,
                    )) ||
                    inputClass == InputType.TYPE_CLASS_PHONE ||
                    USERNAME_KEYWORDS.any(descriptors::contains)

                if (hints.none { it in listOf("new-password", "one-time-code") }) {
                    if (isPassword && (out.passwordId == null || node.isFocused)) {
                        out.passwordId = autofillId
                        out.focusedField = out.focusedField || node.isFocused
                    } else if (!isPassword && isUsername && !isSearchField &&
                        (out.usernameId == null || node.isFocused)
                    ) {
                        out.usernameId = autofillId
                        out.focusedField = out.focusedField || node.isFocused
                    } else if (!isPassword && !isSearchField) {
                        out.editableTextIds.add(autofillId)
                        if (node.isFocused) {
                            out.focusedEditableId = autofillId
                            out.focusedField = true
                        }
                    }
                }
            }
        }

        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), out, forms)
        }
    }
}
