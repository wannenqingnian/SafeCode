package com.safecode.safecode

import android.app.PendingIntent
import android.app.ActivityOptions
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.util.Log
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.app.assist.AssistStructure
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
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
        val caller = structure?.activityComponent?.packageName
        val target = runCatching {
            structure?.let { AutofillFormParser.parse(this, it, cancellationSignal) }
        }.onFailure {
            Log.w(TAG, "fill parse failed for $caller", it)
        }.getOrNull()
        if (cancellationSignal.isCanceled) return
        if (target == null) {
            Log.d(TAG, "no fill target for $caller")
            callback.onSuccess(null)
            return
        }

        val response = runCatching {
            buildAutofillSuggestion(this, target, suggestionState(request), structure)
        }.onFailure {
            Log.w(TAG, "build fill response failed for $caller", it)
        }.getOrNull()
        Log.d(
            TAG,
            "fill target pkg=$caller web=${target.webAuthority} " +
                "user=${target.fields.username != null} pwd=${target.fields.password != null} " +
                "response=${response != null}",
        )
        callback.onSuccess(response)
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val target = suggestionTarget(request.clientState)
        if (target == null ||
            (target.fields.username == null && target.fields.password == null)
        ) {
            Log.d(TAG, "save rejected: missing target")
            callback.onFailure("未检测到可保存的账号或密码")
            return
        }

        val structure = request.fillContexts.asReversed().firstOrNull {
            AutofillFormParser.parse(this, it.structure, expected = target.fields, forSave = true) == target
        }?.structure
        val values = structure?.let { extractFieldValues(it, target.fields) }
        val username = values?.first.orEmpty()
        val password = values?.second.orEmpty()
        if (username.isEmpty() && password.isEmpty()) {
            Log.d(TAG, "save rejected: empty fields for ${target.packageName}")
            callback.onFailure("未检测到账号或密码内容")
            return
        }
        Log.d(
            TAG,
            "save request pkg=${target.packageName} web=${target.webAuthority} " +
                "hasUser=${username.isNotEmpty()} hasPwd=${password.isNotEmpty()}",
        )

        val saveIntent = Intent(this, AutofillAuthenticationActivity::class.java).apply {
            action = MainActivity.ACTION_AUTOFILL_SAVE
            data = Uri.parse("safecode-autofill://save/${UUID.randomUUID()}")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            putExtra("autofill_save_package", target.packageName)
            target.webAuthority?.let { putExtra("autofill_save_domain", it) }
            putExtra("autofill_save_username", username)
            putExtra("autofill_save_password", password)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val flags = PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE
            val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                // Android 14+ 限制后台启动界面；允许系统保存回调拉起保存页。
                val options = ActivityOptions.makeBasic()
                    .setPendingIntentBackgroundActivityStartMode(
                        ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED
                    )
                    .toBundle()
                PendingIntent.getActivity(this, 1001, saveIntent, flags, options)
            } else {
                PendingIntent.getActivity(this, 1001, saveIntent, flags)
            }
            callback.onSuccess(pi.intentSender)
        } else {
            startActivity(saveIntent)
            callback.onSuccess()
        }
    }

    private fun extractFieldValues(
        structure: AssistStructure,
        targets: AutofillTargets<AutofillId>,
    ): Pair<String?, String?> {
        var username: String? = null
        var password: String? = null
        fun walk(node: AssistStructure.ViewNode?) {
            if (node == null) return
            val id = node.autofillId
            val text = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
            if (id != null && !text.isNullOrEmpty()) {
                if (id == targets.username && username == null) username = text
                if (id == targets.password && password == null) password = text
            }
            for (i in 0 until node.childCount) {
                walk(node.getChildAt(i))
            }
        }
        for (i in 0 until structure.windowNodeCount) {
            walk(structure.getWindowNodeAt(i).rootViewNode)
        }
        return username to password
    }
}

private const val TAG = "SafeCodeAutofill"
private const val INLINE_SPEC = "safecode.autofill.inline_spec"
private const val TARGET_PACKAGE = "safecode.autofill.package"
private const val TARGET_DOMAIN = "safecode.autofill.domain"
private const val TARGET_USERNAME = "safecode.autofill.username"
private const val TARGET_PASSWORD = "safecode.autofill.password"

@Suppress("DEPRECATION")
@RequiresApi(Build.VERSION_CODES.O)
private fun suggestionTarget(state: Bundle?): AutofillFormTarget? {
    val pkg = state?.getString(TARGET_PACKAGE) ?: return null
    return AutofillFormTarget(pkg, state.getString(TARGET_DOMAIN), AutofillTargets(
        state.getParcelable<AutofillId>(TARGET_USERNAME),
        state.getParcelable<AutofillId>(TARGET_PASSWORD),
    ))
}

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
    structure: AssistStructure? = null,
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
        structure?.let { putExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, it) }
        clientState?.let { putExtra(AutofillManager.EXTRA_CLIENT_STATE, it) }
        putExtra("autofill_package_name", caller)
        safeDomain?.let { putExtra("autofill_web_domain", it) }
        targets.username?.let { putExtra("autofill_username_id", it) }
        targets.password?.let { putExtra("autofill_password_id", it) }
    }
    val flags =
        PendingIntent.FLAG_UPDATE_CURRENT or
            (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0)
    val pendingIntent = PendingIntent.getActivity(context, 0, authIntent, flags)
    val inline = runCatching {
        if (AutofillUiPreferences.inlineSuggestionsEnabled(context)) {
            inlinePresentation(clientState, pendingIntent)
        } else {
            null
        }
    }.getOrNull()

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
    val state = Bundle(clientState ?: Bundle()).apply {
        putString(TARGET_PACKAGE, caller)
        putString(TARGET_DOMAIN, safeDomain)
        putParcelable(TARGET_USERNAME, targets.username)
        putParcelable(TARGET_PASSWORD, targets.password)
    }
    val responseBuilder = FillResponse.Builder()
        .setClientState(state)
        .addDataset(dataset.setAuthentication(pendingIntent.intentSender).build())

    val saveIds = listOfNotNull(
        targets.password,
        targets.username,
    )
    if (saveIds.isNotEmpty()) {
        var saveTypes = if (targets.password != null) SaveInfo.SAVE_DATA_TYPE_PASSWORD else 0
        if (targets.username != null) {
            saveTypes = saveTypes or SaveInfo.SAVE_DATA_TYPE_USERNAME
        }
        val saveBuilder = SaveInfo.Builder(saveTypes, saveIds.toTypedArray())
            .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            .setDescription(if (safeDomain == null) "应用：$targetLabel" else "网站：$safeDomain")
        responseBuilder.setSaveInfo(saveBuilder.build())
    }

    return responseBuilder.build()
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
