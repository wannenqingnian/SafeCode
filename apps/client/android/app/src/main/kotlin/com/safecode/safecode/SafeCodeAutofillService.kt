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
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android 系统级自动填充服务（AutofillService）：
 * 同时支持原生应用、已授权默认浏览器的 HTTPS 网站表单自动填充，
 * 使用 Dataset 级认证以兼容 Android 8~16 单击即填。
 */
@RequiresApi(Build.VERSION_CODES.O)
class SafeCodeAutofillService : AutofillService() {

    private companion object {
        val requestId = AtomicInteger()
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        val target = structure?.let { AutofillFormParser.parse(this, it, cancellationSignal) }
        if (cancellationSignal.isCanceled) return
        if (target == null) {
            callback.onSuccess(null)
            return
        }

        val (caller, safeDomain, targets) = target
        val usernameId = targets.username
        val passwordId = targets.password
        val ids = listOfNotNull(usernameId, passwordId).distinct()

        val appLabel = caller.let { pkg ->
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
            putExtra("autofill_package_name", caller)
            usernameId?.let { putExtra("autofill_username_id", it) }
            passwordId?.let { putExtra("autofill_password_id", it) }
        }
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE
        } else {
            0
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
        val inline = inlinePresentation(request, pendingIntent)
        for (id in ids) {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inline != null) {
                datasetBuilder.setValue(id, null, null, presentation, inline)
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                datasetBuilder.setValue(id, null, null as java.util.regex.Pattern?, presentation)
            } else {
                datasetBuilder.setValue(id, null)
            }
        }
        datasetBuilder.setAuthentication(pendingIntent.intentSender)
        callback.onSuccess(FillResponse.Builder().addDataset(datasetBuilder.build()).build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onFailure("请在 SafeCode 中保存账号")
    }

    private fun inlinePresentation(request: FillRequest, action: PendingIntent): InlinePresentation? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
        val inlineRequest = request.inlineSuggestionsRequest ?: return null
        if (inlineRequest.maxSuggestionCount == 0) return null
        val spec = inlineRequest.inlinePresentationSpecs.firstOrNull {
            UiVersions.getVersions(it.style).contains(UiVersions.INLINE_UI_VERSION_1)
        } ?: return null
        val content = InlineSuggestionUi.newContentBuilder(action)
            .setTitle("SafeCode")
            .setContentDescription("使用 SafeCode 填充")
            .build()
        return InlinePresentation(content.slice, spec, Build.VERSION.SDK_INT == Build.VERSION_CODES.R)
    }
}
