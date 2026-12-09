package com.cl.safecode

import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import androidx.annotation.RequiresApi
import android.os.Build
import java.security.MessageDigest

@RequiresApi(Build.VERSION_CODES.O)
internal object AutofillBrowserTrust {
    private fun prefs(context: Context) =
        context.getSharedPreferences("autofill_browser_trust", Context.MODE_PRIVATE)

    private fun browserIntent() =
        Intent(Intent.ACTION_VIEW, Uri.parse("https://safecode.invalid"))
            .addCategory(Intent.CATEGORY_BROWSABLE)

    @Suppress("DEPRECATION")
    private fun defaultBrowser(context: Context): String? {
        return context.packageManager.resolveActivity(browserIntent(), PackageManager.MATCH_DEFAULT_ONLY)
            ?.activityInfo?.packageName?.takeUnless { it == "android" || it == context.packageName }
    }

    @Suppress("DEPRECATION")
    private fun signingIdentity(context: Context, pkg: String): String? = try {
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val info = context.packageManager.getPackageInfo(pkg, flags)
        val signers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            info.signingInfo?.apkContentsSigners else info.signatures
        signers?.takeIf { it.isNotEmpty() }?.map { cert ->
            MessageDigest.getInstance("SHA-256").digest(cert.toByteArray())
                .joinToString("") { "%02x".format(it) }
        }?.sorted()?.joinToString(",")?.let { "$pkg:$it" }
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }

    fun isDefault(context: Context, pkg: String) = defaultBrowser(context) == pkg

    fun isTrusted(context: Context, pkg: String): Boolean =
        (AutofillFormParser.isKnownBrowser(pkg) || isDefault(context, pkg)) &&
            signingIdentity(context, pkg)?.let { identity ->
                val saved = prefs(context)
                identity == saved.getString("identity:$pkg", null) ||
                    (identity == saved.getString("identity", null) && isDefault(context, pkg))
            } == true

    fun isDefaultTrusted(context: Context): Boolean =
        defaultBrowser(context)?.let { isTrusted(context, it) } == true

    @Suppress("DEPRECATION")
    fun confirm(activity: MainActivity) {
        val pm = activity.packageManager
        val defaultPackage = defaultBrowser(activity)
        val browsers = pm.queryIntentActivities(browserIntent(), PackageManager.MATCH_ALL)
            .filter { it.activityInfo.packageName.let { pkg ->
                pkg == defaultPackage || AutofillFormParser.isKnownBrowser(pkg)
            } }
            .distinctBy { it.activityInfo.packageName }
        val dialog = AlertDialog.Builder(activity)
            .setTitle("网站自动填充")
            .setNegativeButton("取消", null)
        if (browsers.isEmpty()) {
            dialog.setMessage("没有找到支持自动填充的浏览器。")
        } else {
            val labels = browsers.map {
                val status = if (isTrusted(activity, it.activityInfo.packageName)) "已授权" else "尚未授权"
                "${it.loadLabel(pm)} · $status"
            }
            dialog.setItems(labels.toTypedArray()) { _, index ->
                val browser = browsers[index]
                confirmBrowser(activity, browser.activityInfo.packageName, browser.loadLabel(pm))
            }
        }
        dialog.show()
    }

    private fun confirmBrowser(activity: MainActivity, pkg: String, label: CharSequence) {
        val identity = signingIdentity(activity, pkg) ?: return
        AlertDialog.Builder(activity)
            .setTitle("网站自动填充")
            .setMessage("$label（$pkg）。授权后，SafeCode 会核对浏览器签名，并在 HTTPS 地址与条目网址匹配时提供填充。")
            .setNegativeButton("取消", null)
            .setNeutralButton("撤销授权") { _, _ ->
                val saved = prefs(activity)
                saved.edit().remove("identity:$pkg").apply {
                    if (saved.getString("identity", null)?.startsWith("$pkg:") == true) {
                        remove("identity")
                    }
                }.apply()
            }
            .setPositiveButton("授权") { _, _ ->
                if ((AutofillFormParser.isKnownBrowser(pkg) || isDefault(activity, pkg)) &&
                    signingIdentity(activity, pkg) == identity
                ) {
                    prefs(activity).edit().putString("identity:$pkg", identity).apply()
                }
            }
            .show()
    }
}
