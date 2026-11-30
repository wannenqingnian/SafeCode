package com.safecode.safecode.passkey

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.credentials.CredentialManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.util.Log

internal object PasskeyProviderSettings {
    fun status(context: Context): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return "unsupported"
        val manager = context.getSystemService(CredentialManager::class.java) ?: return "unavailable"
        val component = ComponentName(
            context.packageName,
            "com.safecode.safecode.passkey.SafeCodeCredentialProviderService",
        )
        val service = try {
            context.packageManager.getServiceInfo(component, PackageManager.ComponentInfoFlags.of(0L))
        } catch (_: PackageManager.NameNotFoundException) {
            return "unavailable"
        }
        if (!service.enabled) return "unavailable"
        return try {
            if (manager.isEnabledCredentialProviderService(component)) "enabled" else "disabled"
        } catch (error: RuntimeException) {
            Log.w("SafeCodePasskey", "Could not read the credential provider status", error)
            "unknown"
        }
    }

    fun open(activity: Activity): String {
        check(Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
        val app = Uri.fromParts("package", activity.packageName, null)
        // Android 14 and vendor settings may not handle the credential-specific action.
        if (openSystemActivity(activity, Intent(Settings.ACTION_CREDENTIAL_PROVIDER, app))) return "credential"
        if (openSystemActivity(activity, Intent(Settings.ACTION_SETTINGS))) return "settings"
        throw ActivityNotFoundException()
    }

    private fun openSystemActivity(activity: Activity, intent: Intent): Boolean {
        val resolved = activity.packageManager.resolveActivity(
            intent, PackageManager.MATCH_DEFAULT_ONLY or PackageManager.MATCH_SYSTEM_ONLY,
        )?.activityInfo ?: return false
        return try {
            activity.startActivity(intent.setComponent(ComponentName(resolved.packageName, resolved.name)))
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }
}
