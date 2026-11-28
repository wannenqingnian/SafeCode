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
 * 解析登录表单的包名、严格 Web 域名（防钓鱼）与用户名/密码输入框，
 * 引导用户通过 SafeCode 解锁后安全填充凭据，并支持新账号保存提醒。
 */
@RequiresApi(Build.VERSION_CODES.O)
class SafeCodeAutofillService : AutofillService() {

    private companion object {
        val requestId = AtomicInteger()
    }

    private data class ParsedForm(
        val domain: String? = null,
        val scheme: String? = null,
        val web: Boolean = false,
        var usernameId: AutofillId? = null,
        var passwordId: AutofillId? = null,
        var focused: Boolean = false,
        var focusedField: Boolean = false,
    ) {
        val hasFields get() = usernameId != null || passwordId != null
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
        val forms = mutableListOf<ParsedForm>()
        for (i in 0 until structure.windowNodeCount) {
            val root = ParsedForm()
            forms.add(root)
            traverseNode(structure.getWindowNodeAt(i).rootViewNode, root, forms)
        }
        val focused = forms.filter { it.focused }
        val parsed = focused.firstOrNull { it.focusedField }
            ?: (if (focused.isNotEmpty()) focused else forms).firstOrNull { it.hasFields }
        val defaultBrowser = isDefaultBrowser(caller)
        if (parsed == null || (parsed.web || defaultBrowser) &&
            (!defaultBrowser || parsed.domain == null ||
                parsed.scheme != "https")
        ) {
            callback.onSuccess(null)
            return
        }

        val ids = listOfNotNull(parsed.usernameId, parsed.passwordId)
        if (ids.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            val targetLabel = parsed.domain ?: caller ?: "此应用"
            setTextViewText(android.R.id.text1, "使用 SafeCode 填充 ($targetLabel)")
        }

        val authIntent = Intent(this, AutofillAuthenticationActivity::class.java).apply {
            action = MainActivity.ACTION_AUTOFILL
            putExtra("autofill_web_domain", parsed.domain)
            putExtra("autofill_package_name", caller)
            parsed.usernameId?.let { putExtra("autofill_username_id", it) }
            parsed.passwordId?.let { putExtra("autofill_password_id", it) }
        }
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT
        } else {
            PendingIntent.FLAG_ONE_SHOT
        }
        val pendingIntent = PendingIntent.getActivity(this, requestId.incrementAndGet(), authIntent, flags)

        val responseBuilder = FillResponse.Builder()
            .setAuthentication(ids.toTypedArray(), pendingIntent.intentSender, presentation)

        // 注册 SaveInfo 以支持新账号保存/密码变更提醒
        val saveTypes = when {
            parsed.usernameId != null && parsed.passwordId != null ->
                SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
            parsed.passwordId != null -> SaveInfo.SAVE_DATA_TYPE_PASSWORD
            else -> SaveInfo.SAVE_DATA_TYPE_USERNAME
        }
        if (parsed.domain == null) {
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
    private fun isDefaultBrowser(caller: String?): Boolean {
        if (caller == null) return false
        val browserIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://safecode.invalid"))
            .addCategory(Intent.CATEGORY_BROWSABLE)
        return packageManager.resolveActivity(browserIntent, PackageManager.MATCH_DEFAULT_ONLY)
            ?.activityInfo?.packageName == caller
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
        val domain = if (source != null && source.userInfo == null &&
            (source.port == -1 || source.port == 443)
        ) source.host?.lowercase() else null
        val newOrigin = source != null && (!parent.web || domain != parent.domain ||
            ownScheme != null && ownScheme != parent.scheme)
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
        } else parent
        if (node.isFocused) out.focused = true
        val autofillId = node.autofillId
        if (autofillId != null &&
            (node.autofillType == View.AUTOFILL_TYPE_TEXT || tag == "input" ||
                node.inputType != InputType.TYPE_NULL)
        ) {
            val attributes = html?.attributes.orEmpty().associate {
                it.first.lowercase() to it.second.orEmpty().lowercase()
            }
            val hints = (node.autofillHints.orEmpty().toList() +
                attributes["autocomplete"].orEmpty().split(Regex("\\s+")))
                .map { it.lowercase() }
            val fieldNames = listOfNotNull(node.idEntry, attributes["id"], attributes["name"])
                .joinToString(" ").lowercase()
            val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
            val variation = node.inputType and InputType.TYPE_MASK_VARIATION
            val password = attributes["type"] == "password" ||
                "current-password" in hints || View.AUTOFILL_HINT_PASSWORD in hints ||
                (inputClass == InputType.TYPE_CLASS_TEXT && variation in listOf(
                    InputType.TYPE_TEXT_VARIATION_PASSWORD, InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
                )) || fieldNames.contains("password") || fieldNames.contains("passwd") ||
                fieldNames.contains("pwd")
            val username = hints.any { it in listOf("username", "email", "emailaddress", "tel", "phone") } ||
                attributes["type"] in listOf("email", "tel") ||
                listOf("user", "account", "phone", "mobile", "email", "login").any(fieldNames::contains)

            if (attributes["type"] != "hidden" &&
                hints.none { it in listOf("new-password", "one-time-code") }
            ) {
                if (password && (out.passwordId == null || node.isFocused)) {
                    out.passwordId = autofillId
                    out.focusedField = out.focusedField || node.isFocused
                } else if (!password && username && (out.usernameId == null || node.isFocused)) {
                    out.usernameId = autofillId
                    out.focusedField = out.focusedField || node.isFocused
                }
            }
        }
        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), out, forms)
        }
    }
}
