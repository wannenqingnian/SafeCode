package com.safecode.safecode

import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import java.security.MessageDigest

internal object AutofillBrowserTrust {
    private fun prefs(context: Context) =
        context.getSharedPreferences("autofill_browser_trust", Context.MODE_PRIVATE)

    @Suppress("DEPRECATION")
    private fun defaultBrowser(context: Context): String? {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://safecode.invalid"))
            .addCategory(Intent.CATEGORY_BROWSABLE)
        return context.packageManager.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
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
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && isDefault(context, pkg) &&
            signingIdentity(context, pkg)?.let { it == prefs(context).getString("identity", null) } == true

    fun confirm(activity: MainActivity) {
        val pkg = defaultBrowser(activity)
        val identity = pkg?.let { signingIdentity(activity, it) }
        val dialog = AlertDialog.Builder(activity).setTitle("网站自动填充")
            .setNeutralButton("撤销授权") { _, _ -> prefs(activity).edit().remove("identity").apply() }
            .setNegativeButton("取消", null)
        if (pkg != null && identity != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val pm = activity.packageManager
            val label = try {
                pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0))
            } catch (_: PackageManager.NameNotFoundException) {
                pkg
            }
            dialog.setMessage("允许默认浏览器 $label（$pkg）提供 HTTPS 网站身份并接收匹配的账号密码？仅授权你信任的浏览器。")
                .setPositiveButton("授权") { _, _ ->
                    if (isDefault(activity, pkg) && signingIdentity(activity, pkg) == identity) {
                        prefs(activity).edit().putString("identity", identity).apply()
                    }
                }
        } else {
            dialog.setMessage("请在系统中设置默认浏览器。网站自动填充需要 Android 9 或更新版本。")
        }
        dialog.show()
    }
}
