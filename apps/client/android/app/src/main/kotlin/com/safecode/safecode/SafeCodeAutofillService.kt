package com.safecode.safecode

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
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
import android.widget.inline.InlinePresentationSpec
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import java.util.UUID

/**
 * Android 系统级自动填充服务（AutofillService）：
 * 同时支持原生应用、已授权默认浏览器的 HTTPS 网站表单自动填充，
 * 使用 Dataset 级认证以兼容 Android 8~16 单击即填。
 */
@RequiresApi(Build.VERSION_CODES.O)
class SafeCodeAutofillService : AutofillService() {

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

        callback.onSuccess(buildAutofillSuggestion(this, target, suggestionState(request)))
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onFailure("请在 SafeCode 中保存账号")
    }
}

private const val INLINE_SPEC = "safecode.autofill.inline_spec"

private fun suggestionState(request: FillRequest): Bundle? {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
    val inlineRequest = request.inlineSuggestionsRequest ?: return null
    if (inlineRequest.maxSuggestionCount == 0) return null
    val spec = inlineRequest.inlinePresentationSpecs.firstOrNull {
        UiVersions.getVersions(it.style).contains(UiVersions.INLINE_UI_VERSION_1)
    } ?: return null
    return Bundle().apply { putParcelable(INLINE_SPEC, spec) }
}

@RequiresApi(Build.VERSION_CODES.O)
internal fun buildAutofillSuggestion(
    context: Context,
    target: AutofillFormTarget,
    clientState: Bundle?,
): FillResponse {
    val (caller, safeDomain, targets) = target
    val appLabel = runCatching {
        val manager = context.packageManager
        manager.getApplicationLabel(manager.getApplicationInfo(caller, 0)).toString().trim()
    }.getOrNull()?.takeIf { it.isNotEmpty() }
    val targetLabel = safeDomain ?: appLabel ?: caller
    val presentation = RemoteViews(context.packageName, android.R.layout.simple_list_item_1).apply {
        setTextViewText(android.R.id.text1, "使用 SafeCode 填充 ($targetLabel)")
    }

    val authIntent = Intent(context, AutofillAuthenticationActivity::class.java).apply {
        action = MainActivity.ACTION_AUTOFILL
        data = Uri.parse("safecode-autofill://request/${UUID.randomUUID()}")
        putExtra("autofill_package_name", caller)
        safeDomain?.let { putExtra("autofill_web_domain", it) }
        targets.username?.let { putExtra("autofill_username_id", it) }
        targets.password?.let { putExtra("autofill_password_id", it) }
    }
    val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
    val pendingIntent = PendingIntent.getActivity(context, 0, authIntent, flags)
    val inline = inlinePresentation(clientState, pendingIntent)

    @Suppress("DEPRECATION")
    val dataset = Dataset.Builder(presentation)
    for (id in listOfNotNull(targets.username, targets.password).distinct()) {
        @Suppress("DEPRECATION")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inline != null) {
            dataset.setValue(id, null, null, presentation, inline)
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            dataset.setValue(id, null, null as java.util.regex.Pattern?, presentation)
        } else {
            dataset.setValue(id, null)
        }
    }
    return FillResponse.Builder()
        .setClientState(clientState)
        .addDataset(dataset.setAuthentication(pendingIntent.intentSender).build())
        .build()
}

@Suppress("DEPRECATION")
private fun inlinePresentation(state: Bundle?, action: PendingIntent): InlinePresentation? {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
    val spec = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        state?.getParcelable(INLINE_SPEC, InlinePresentationSpec::class.java)
    } else {
        state?.getParcelable<InlinePresentationSpec>(INLINE_SPEC)
    } ?: return null
    val content = InlineSuggestionUi.newContentBuilder(action)
        .setTitle("SafeCode")
        .setContentDescription("使用 SafeCode 填充")
        .build()
    return InlinePresentation(content.slice, spec, Build.VERSION.SDK_INT == Build.VERSION_CODES.R)
}
