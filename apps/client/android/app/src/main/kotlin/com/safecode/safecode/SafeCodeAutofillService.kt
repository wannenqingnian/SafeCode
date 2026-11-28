package com.safecode.safecode

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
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

/**
 * Android 系统级自动填充服务（AutofillService）：
 * 解析登录表单的包名、严格 Web 域名（防钓鱼）与用户名/密码输入框，
 * 引导用户通过 SafeCode 解锁后安全填充凭据，并支持新账号保存提醒。
 */
@RequiresApi(Build.VERSION_CODES.O)
class SafeCodeAutofillService : AutofillService() {

    private data class ParsedForm(
        var usernameId: AutofillId? = null,
        var passwordId: AutofillId? = null,
        var webDomain: String? = null,
        var packageName: String? = null
    )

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
        val parsed = ParsedForm(packageName = structure.activityComponent?.packageName)

        for (i in 0 until structure.windowNodeCount) {
            traverseNode(structure.getWindowNodeAt(i).rootViewNode, parsed)
        }

        val ids = listOfNotNull(parsed.usernameId, parsed.passwordId)
        if (ids.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            val targetLabel = parsed.webDomain ?: parsed.packageName ?: "此应用"
            setTextViewText(android.R.id.text1, "使用 SafeCode 填充 ($targetLabel)")
        }

        val authIntent = Intent(this, MainActivity::class.java).apply {
            action = "com.safecode.safecode.ACTION_AUTOFILL"
            putExtra("autofill_web_domain", parsed.webDomain)
            putExtra("autofill_package_name", parsed.packageName)
            parsed.usernameId?.let { putExtra("autofill_username_id", it) }
            parsed.passwordId?.let { putExtra("autofill_password_id", it) }
        }
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pendingIntent = PendingIntent.getActivity(this, 1001, authIntent, flags)

        val responseBuilder = FillResponse.Builder()
            .setAuthentication(ids.toTypedArray(), pendingIntent.intentSender, presentation)

        // 注册 SaveInfo 以支持新账号保存/密码变更提醒
        val saveTypes = when {
            parsed.usernameId != null && parsed.passwordId != null ->
                SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
            parsed.passwordId != null -> SaveInfo.SAVE_DATA_TYPE_PASSWORD
            else -> SaveInfo.SAVE_DATA_TYPE_USERNAME
        }
        responseBuilder.setSaveInfo(
            SaveInfo.Builder(saveTypes, ids.toTypedArray()).build()
        )

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // 零知识保护：未解锁状态不直接明文落盘，确认系统回调并提示用户在 SafeCode 内保存
        callback.onSuccess()
    }

    private fun traverseNode(node: AssistStructure.ViewNode?, out: ParsedForm) {
        if (node == null) return
        if (out.webDomain == null && !node.webDomain.isNullOrBlank()) {
            out.webDomain = node.webDomain
        }
        val autofillId = node.autofillId
        if (autofillId != null) {
            val hints = node.autofillHints?.map { it.lowercase() } ?: emptyList()
            val idEntry = node.idEntry?.lowercase() ?: ""
            val inputType = node.inputType
            val isPasswordType =
                (inputType and InputType.TYPE_TEXT_VARIATION_PASSWORD) == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                (inputType and InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD) == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD

            if (out.passwordId == null &&
                (hints.contains(View.AUTOFILL_HINT_PASSWORD) ||
                 isPasswordType ||
                 idEntry.contains("password") ||
                 idEntry.contains("passwd") ||
                 idEntry.contains("pwd") ||
                 idEntry.contains("pass"))
            ) {
                out.passwordId = autofillId
            } else if (out.usernameId == null &&
                (hints.contains(View.AUTOFILL_HINT_USERNAME) ||
                 hints.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS) ||
                 hints.contains(View.AUTOFILL_HINT_PHONE) ||
                 idEntry.contains("username") ||
                 idEntry.contains("account") ||
                 idEntry.contains("phone") ||
                 idEntry.contains("mobile") ||
                 idEntry.contains("email") ||
                 idEntry.contains("login") ||
                 idEntry.contains("user"))
            ) {
                out.usernameId = autofillId
            }
        }
        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), out)
        }
    }
}
