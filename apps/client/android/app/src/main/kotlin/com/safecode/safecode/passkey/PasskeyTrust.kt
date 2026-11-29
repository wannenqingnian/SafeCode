package com.safecode.safecode.passkey

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import androidx.credentials.provider.CallingAppInfo
import com.safecode.safecode.R
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.URL
import java.util.Locale
import javax.net.ssl.HttpsURLConnection

internal object PasskeyTrust {
    private const val relation = "delegate_permission/common.get_login_creds"
    private val approvedNativeApps = android.util.LruCache<String, Long>(32)

    @Volatile private var browserAllowlist: String? = null

    fun origin(context: Context, caller: CallingAppInfo, rpId: String, fresh: Boolean = false): String {
        if (caller.isOriginPopulated()) {
            val allowlist = browserAllowlist ?: context.resources.openRawResource(R.raw.passkey_privileged_apps)
                .bufferedReader().use { it.readText() }.also { browserAllowlist = it }
            return verifiedWebOrigin(requireNotNull(caller.getOrigin(allowlist)), rpId)
        }

        val signer = requireNotNull(caller.signingInfoCompat.apkContentsSigners.singleOrNull())
        val digest = sha256(signer.toByteArray())
        val fingerprint = digest.joinToString(":") { "%02X".format(Locale.ROOT, it.toInt() and 255) }
        val cacheKey = "$rpId/${caller.packageName}/$fingerprint"
        val currentTime = SystemClock.elapsedRealtime()
        val cached = approvedNativeApps.get(cacheKey)
        if (fresh || cached == null || cached <= currentTime) {
            checkNativeApp(rpId, caller.packageName, fingerprint)
            approvedNativeApps.put(cacheKey, SystemClock.elapsedRealtime() + 60_000L)
        }
        return "android:apk-key-hash:${base64Url(digest)}"
    }

    private fun checkNativeApp(rpId: String, packageName: String, cert: String) {
        val url = Uri.parse("https://digitalassetlinks.googleapis.com/v1/assetlinks:check").buildUpon()
            .appendQueryParameter("source.web.site", "https://$rpId")
            .appendQueryParameter("relation", relation)
            .appendQueryParameter("target.androidApp.packageName", packageName)
            .appendQueryParameter("target.androidApp.certificate.sha256Fingerprint", cert)
            .build()
        val connection = URL(url.toString()).openConnection() as HttpsURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 2500
            connection.readTimeout = 2500
            connection.setRequestProperty("Accept", "application/json")
            require(connection.responseCode == 200)
            val response = connection.inputStream.use { stream ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(1024)
                val deadline = SystemClock.elapsedRealtime() + 2500L
                while (true) {
                    val size = stream.read(buffer)
                    if (size < 0) break
                    require(SystemClock.elapsedRealtime() <= deadline && out.size() + size <= 8192)
                    out.write(buffer, 0, size)
                }
                out.toString(Charsets.UTF_8.name())
            }
            require(JSONObject(response).optBoolean("linked", false))
        } finally {
            connection.disconnect()
        }
    }
}
