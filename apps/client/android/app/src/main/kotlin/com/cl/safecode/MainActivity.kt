package com.cl.safecode

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.Settings
import android.service.autofill.Dataset
import android.view.SurfaceView
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.core.content.FileProvider
import com.cl.safecode.passkey.PasskeyProviderSettings
import com.cl.safecode.passkey.PasskeyStore
import com.cl.safecode.passkey.SyncablePasskeyRecord
import com.cl.safecode.passkey.passkeyWork
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

open class MainActivity : FlutterFragmentActivity() {
    internal class ApkUpdateCheck(
        val trusted: Boolean,
        val reason: String,
        val installedVersion: String,
        val candidateVersion: String,
    )

    /**
     * 安装前校验更新包，并把失败原因拆成可区分的错误码，避免
     * 「签名不一致 / 包名不同 / 版本更低」被合并成一句模糊提示。
     * 允许同版本重装（系统安装器会提示覆盖），只拦截降级安装。
     */
    @Suppress("DEPRECATION")
    private fun evaluateApkUpdate(file: File): ApkUpdateCheck {
        return try {
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
                PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
            val installed = packageManager.getPackageInfo(packageName, flags)
            val candidate = packageManager.getPackageArchiveInfo(file.path, flags)
            val installedVersion = installed.versionName.orEmpty()
            val candidateVersion = candidate?.versionName.orEmpty()
            if (candidate == null) {
                ApkUpdateCheck(false, "APK_UNREADABLE", installedVersion, "")
            } else if (candidate.packageName != packageName) {
                ApkUpdateCheck(false, "APK_PACKAGE_MISMATCH", installedVersion, candidateVersion)
            } else {
                val currentSigners: Set<Signature>
                val nextSigners: Set<Signature>
                val currentCode: Long
                val nextCode: Long
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    currentSigners = installed.signingInfo?.apkContentsSigners?.toSet().orEmpty()
                    nextSigners = candidate.signingInfo?.apkContentsSigners?.toSet().orEmpty()
                    currentCode = installed.longVersionCode
                    nextCode = candidate.longVersionCode
                } else {
                    currentSigners = installed.signatures?.toSet().orEmpty()
                    nextSigners = candidate.signatures?.toSet().orEmpty()
                    currentCode = installed.versionCode.toLong()
                    nextCode = candidate.versionCode.toLong()
                }
                when {
                    currentSigners.isEmpty() || nextSigners.isEmpty() ->
                        ApkUpdateCheck(
                            false, "APK_SIGNATURE_UNREADABLE", installedVersion, candidateVersion,
                        )
                    currentSigners != nextSigners ->
                        ApkUpdateCheck(
                            false, "APK_SIGNATURE_MISMATCH", installedVersion, candidateVersion,
                        )
                    nextCode < currentCode ->
                        ApkUpdateCheck(
                            false, "APK_VERSION_DOWNGRADE", installedVersion, candidateVersion,
                        )
                    else -> ApkUpdateCheck(true, "OK", installedVersion, candidateVersion)
                }
            }
        } catch (_: Exception) {
            ApkUpdateCheck(false, "APK_UNREADABLE", "", "")
        }
    }

    companion object {
        private const val SECURITY_CHANNEL = "com.cl.safecode/security"
        internal const val ACTION_AUTOFILL = "com.cl.safecode.ACTION_AUTOFILL"
        internal const val ACTION_AUTOFILL_SAVE = "com.cl.safecode.ACTION_AUTOFILL_SAVE"
        private const val WINDOW_PREFS = "safecode_window_prefs"
        private const val PREF_SCREEN_SECURE = "screen_secure"
        private val appQueryExecutor = ThreadPoolExecutor(
            1,
            2,
            15,
            TimeUnit.SECONDS,
            LinkedBlockingQueue(),
        ).apply { allowCoreThreadTimeOut(true) }
    }

    private lateinit var bioCrypto: BiometricCryptoManager
    private var cachedInstalledApps: List<Map<String, Any?>>? = null
    private val iconMemCache = ConcurrentHashMap<String, ByteArray>()
    private var pendingAutofillPackage: String? = null
    private var pendingAutofillDomain: String? = null
    private var pendingUsernameId: AutofillId? = null
    private var pendingPasswordId: AutofillId? = null
    private var pendingAutofillClientState: Bundle? = null
    private var pendingAutofillStructure: AssistStructure? = null
    private var pendingSaveRequest: Map<String, String>? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        requestHighRefreshRate()
        bioCrypto = BiometricCryptoManager(this)
        captureAutofillIntent(intent)
        val secure = getSharedPreferences(WINDOW_PREFS, Context.MODE_PRIVATE)
            .getBoolean(PREF_SCREEN_SECURE, true)
        applyScreenSecureFlag(secure)
    }

    @Suppress("DEPRECATION")
    private fun requestHighRefreshRate() {
        try {
            val activeDisplay = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                display
            } else {
                windowManager.defaultDisplay
            } ?: return
            val currentMode = activeDisplay.mode
            val bestMode = activeDisplay.supportedModes
                .filter {
                    it.physicalWidth == currentMode.physicalWidth &&
                        it.physicalHeight == currentMode.physicalHeight
                }
                .maxByOrNull { it.refreshRate }
                ?: return
            if (bestMode.modeId != currentMode.modeId) {
                val lp = window.attributes
                lp.preferredDisplayModeId = bestMode.modeId
                window.attributes = lp
            }
        } catch (_: Exception) {
            // 部分模拟器或 ROM 不支持动态切换显示模式时静默回退默认刷新率
        }
    }

    private fun applyScreenSecureFlag(enabled: Boolean) {
        getSharedPreferences(WINDOW_PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_SCREEN_SECURE, enabled)
            .apply()
        runOnUiThread {
            if (enabled) {
                window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
            updateSurfaceViewsSecure(window.decorView, enabled)
            try {
                if (window.decorView.isAttachedToWindow) {
                    windowManager.updateViewLayout(window.decorView, window.attributes)
                }
            } catch (_: Exception) {
            }
        }
    }

    private fun updateSurfaceViewsSecure(view: View?, enabled: Boolean) {
        if (view == null) return
        if (view is SurfaceView) {
            try {
                view.setSecure(enabled)
            } catch (_: Exception) {
            }
        }
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                updateSurfaceViewsSecure(view.getChildAt(i), enabled)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureAutofillIntent(intent)
    }

    @Suppress("DEPRECATION")
    private fun captureAutofillIntent(intent: Intent?) {
        if (this is AutofillAuthenticationActivity && intent?.action == ACTION_AUTOFILL_SAVE) {
            val username = intent.getStringExtra("autofill_save_username").orEmpty()
            val pwd = intent.getStringExtra("autofill_save_password").orEmpty()
            if (username.isNotEmpty() || pwd.isNotEmpty()) {
                pendingSaveRequest = mapOf(
                    "packageName" to intent.getStringExtra("autofill_save_package").orEmpty(),
                    "webDomain" to intent.getStringExtra("autofill_save_domain").orEmpty(),
                    "username" to username,
                    "password" to pwd,
                )
            }
            intent.removeExtra("autofill_save_password")
            return
        }
        if (this !is AutofillAuthenticationActivity || intent?.action != ACTION_AUTOFILL) return
        clearPendingAutofill()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val structure = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        } else {
            intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        } ?: return
        val requestedFields = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            AutofillTargets(
                intent.getParcelableExtra("autofill_username_id", AutofillId::class.java),
                intent.getParcelableExtra("autofill_password_id", AutofillId::class.java),
            )
        } else {
            AutofillTargets(
                intent.getParcelableExtra<AutofillId>("autofill_username_id"),
                intent.getParcelableExtra<AutofillId>("autofill_password_id"),
            )
        }
        val current = AutofillFormParser.parse(this, structure, expected = requestedFields) ?: return
        if (current.packageName != intent.getStringExtra("autofill_package_name") ||
            current.webAuthority != intent.getStringExtra("autofill_web_domain")) return

        pendingAutofillPackage = current.packageName
        pendingAutofillDomain = current.webAuthority
        pendingUsernameId = current.fields.username
        pendingPasswordId = current.fields.password
        pendingAutofillClientState = intent.getBundleExtra(AutofillManager.EXTRA_CLIENT_STATE)
        pendingAutofillStructure = structure
    }

    protected fun hasPendingAutofill() = pendingUsernameId != null || pendingPasswordId != null

    private fun isAutofillWebCallerAllowed(caller: String): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return false
        val isBrowser = AutofillFormParser.isKnownBrowser(caller) ||
            AutofillBrowserTrust.isDefault(this, caller)
        return !isBrowser || AutofillBrowserTrust.isTrusted(this, caller)
    }

    protected fun keepAutofillSuggestionOnDismiss() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O || !hasPendingAutofill()) return
        val caller = pendingAutofillPackage ?: return
        val domain = pendingAutofillDomain
        val fields = AutofillTargets(pendingUsernameId, pendingPasswordId)
        val clientState = pendingAutofillClientState
        val structure = pendingAutofillStructure
        clearPendingAutofill()
        if (domain != null && !isAutofillWebCallerAllowed(caller)) return

        // A canceled Android authentication result destroys the current fill session.
        // Replace its response with a fresh selection entry containing no credentials.
        val response = buildAutofillSuggestion(
            this,
            AutofillFormTarget(caller, domain, fields),
            clientState,
            structure,
        )
        setResult(Activity.RESULT_OK, Intent().apply {
            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response)
        })
    }

    private fun writeSensitiveClipboard(text: String, clearAfterMs: Long? = null) {
        val clipboard = applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("SafeCode", text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        clipboard.setPrimaryClip(clip)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && clearAfterMs != null) {
            val timestamp = clipboard.primaryClipDescription?.timestamp
            if (timestamp != null) Handler(Looper.getMainLooper()).postDelayed({
                runCatching {
                    if (clipboard.primaryClipDescription?.timestamp == timestamp) {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) clipboard.clearPrimaryClip()
                        else clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
            }, clearAfterMs)
        }
    }

    private fun clearPendingAutofill() {
        pendingAutofillPackage = null
        pendingAutofillDomain = null
        pendingUsernameId = null
        pendingPasswordId = null
        pendingAutofillClientState = null
        pendingAutofillStructure = null
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, SECURITY_CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "setScreenSecure" -> {
                        val enabled = call.argument<Boolean>("enabled") ?: true
                        applyScreenSecureFlag(enabled)
                        result.success(null)
                    }
                    "copySensitive" -> {
                        val text = call.argument<String>("text") ?: ""
                        writeSensitiveClipboard(text)
                        result.success(null)
                    }
                    "clearClipboard" -> {
                        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            clipboard.clearPrimaryClip()
                        } else {
                            clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                        }
                        result.success(null)
                    }
                    "isBiometricAvailable" -> result.success(bioCrypto.isAvailable())
                    "isBiometricEnrolled" -> result.success(bioCrypto.isEnrolled())
                    "clearBiometric" -> {
                        bioCrypto.clear()
                        result.success(null)
                    }
                    "enrollBiometric" -> {
                        val userKey = call.argument<ByteArray>("userKey") ?: byteArrayOf()
                        bioCrypto.enroll(
                            userKey = userKey,
                            onSuccess = { result.success(true) },
                            onError = { msg -> result.error("BIO_ENROLL_ERR", msg, null) }
                        )
                    }
                    "unlockWithBiometric" -> {
                        bioCrypto.unlock(
                            onSuccess = { key -> result.success(key) },
                            onError = { msg -> result.error("BIO_UNLOCK_ERR", msg, null) }
                        )
                    }
                    "confirmAutofillBrowser" -> {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            AutofillBrowserTrust.confirm(this)
                        }
                        result.success(null)
                    }
                    "setAutofillInlineSuggestions" -> {
                        AutofillUiPreferences.setInlineSuggestionsEnabled(
                            this,
                            call.argument<Boolean>("enabled") ?: true,
                        )
                        result.success(null)
                    }
                    "setAutofillAccessibilityFallback" -> {
                        AutofillUiPreferences.setAccessibilityFallbackEnabled(
                            this,
                            call.argument<Boolean>("enabled") ?: false,
                        )
                        result.success(null)
                    }
                    "openAutofillAccessibilitySettings" -> {
                        startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                        result.success(null)
                    }
                    "getPasskeyProviderStatus" -> result.success(PasskeyProviderSettings.status(this))
                    "isAutofillHost" -> result.success(this is AutofillAuthenticationActivity)
                    "openPasskeyProviderSettings" -> {
                        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                            result.error("PASSKEY_UNSUPPORTED", "通行密钥提供程序需要 Android 14 或更新版本", null)
                            return@setMethodCallHandler
                        }
                        try {
                            result.success(PasskeyProviderSettings.open(this))
                        } catch (_: android.content.ActivityNotFoundException) {
                            result.error("PASSKEY_SETTINGS", "无法打开系统设置，请手动搜索「通行密钥」或「自动填充」", null)
                        }
                    }
                    "listDevicePasskeys", "deleteDevicePasskey", "clearDevicePasskeys",
                    "peekPendingPasskeys", "ackPendingPasskeys", "syncPasskeysFromVault" -> {
                        if (Build.VERSION.SDK_INT < 34) {
                            result.success(null)
                            return@setMethodCallHandler
                        }
                        try {
                            passkeyWork.execute {
                                try {
                                    when (call.method) {
                                        "listDevicePasskeys" -> {
                                            val rows = PasskeyStore.list(this).map {
                                                mapOf(
                                                    "id" to it.id,
                                                    "rpId" to it.rpId,
                                                    "username" to it.username,
                                                    "syncable" to it.syncable,
                                                    "createdAt" to it.createdAt,
                                                )
                                            }
                                            runOnUiThread { result.success(rows) }
                                        }
                                        "peekPendingPasskeys" -> {
                                            val rows = PasskeyStore.peekPendingForVault(this).map {
                                                mapOf(
                                                    "id" to it.id,
                                                    "rpId" to it.rpId,
                                                    "userHandle" to it.userHandle,
                                                    "username" to it.username,
                                                    "privateKeyPkcs8" to it.privateKeyPkcs8,
                                                    "createdAt" to it.createdAt,
                                                )
                                            }
                                            runOnUiThread { result.success(rows) }
                                        }
                                        "ackPendingPasskeys" -> {
                                            val ids = call.argument<List<String>>("ids").orEmpty()
                                            PasskeyStore.ackPendingForVault(this, ids)
                                            runOnUiThread { result.success(null) }
                                        }
                                        "syncPasskeysFromVault" -> {
                                            val rawList = call.argument<List<Map<String, Any?>>>("passkeys").orEmpty()
                                            val records = rawList.mapNotNull { row ->
                                                val id = row["id"] as? String ?: return@mapNotNull null
                                                val rpId = row["rpId"] as? String ?: return@mapNotNull null
                                                val userHandle = row["userHandle"] as? String ?: return@mapNotNull null
                                                val username = row["username"] as? String ?: ""
                                                val pkcs8 = row["privateKeyPkcs8"] as? String ?: return@mapNotNull null
                                                val createdAt = (row["createdAt"] as? Number)?.toLong() ?: 0L
                                                SyncablePasskeyRecord(id, rpId, userHandle, username, pkcs8, createdAt)
                                            }
                                            val synced = PasskeyStore.syncFromVault(this, records)
                                            runOnUiThread { result.success(synced) }
                                        }
                                        "deleteDevicePasskey" -> {
                                            PasskeyStore.delete(this, requireNotNull(call.argument<String>("id")))
                                            runOnUiThread { result.success(null) }
                                        }
                                        else -> {
                                            PasskeyStore.clear(this)
                                            runOnUiThread { result.success(null) }
                                        }
                                    }
                                } catch (_: Exception) {
                                    runOnUiThread {
                                        result.error("PASSKEY_STORAGE", "无法访问本机通行密钥", null)
                                    }
                                }
                            }
                        } catch (_: java.util.concurrent.RejectedExecutionException) {
                            result.error("PASSKEY_BUSY", "通行密钥服务正忙，请重试", null)
                        }
                    }
                    "getAutofillStatus" -> {
                        val manager = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                            getSystemService(AutofillManager::class.java) else null
                        result.success(mapOf(
                            "supported" to (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                                manager?.isAutofillSupported == true),
                            "enabled" to (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                                manager?.hasEnabledAutofillServices() == true),
                            "browserTrusted" to (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                                AutofillBrowserTrust.isDefaultTrusted(this)),
                        ))
                    }
                    "openAutofillSettings" -> {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                                data = Uri.parse("package:$packageName")
                            }
                            try {
                                startActivity(intent)
                            } catch (_: android.content.ActivityNotFoundException) {
                                result.error("AUTOFILL_SETTINGS_UNAVAILABLE", "系统未提供自动填充设置入口", null)
                                return@setMethodCallHandler
                            }
                        }
                        result.success(null)
                    }
                    "openExternalUrl" -> {
                        val url = call.argument<String>("url") ?: ""
                        if (url.isNotEmpty()) {
                            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            startActivity(intent)
                        }
                        result.success(true)
                    }
                    "installApk" -> {
                        val path = call.argument<String>("path") ?: ""
                        val apkFile = try { File(path).canonicalFile } catch (_: Exception) { null }
                        val updates = File(cacheDir, "updates").canonicalFile
                        if (apkFile == null || apkFile.parentFile?.parentFile != updates ||
                            !apkFile.name.endsWith(".apk", ignoreCase = true) ||
                            !apkFile.isFile) {
                            result.error("APK_UNTRUSTED", "安装包不在应用更新目录内或不是 APK 文件", null)
                            return@setMethodCallHandler
                        }
                        val check = evaluateApkUpdate(apkFile)
                        if (!check.trusted) {
                            result.error(
                                check.reason,
                                "安装包校验未通过：已安装 ${check.installedVersion}，" +
                                    "待安装 ${check.candidateVersion}",
                                mapOf(
                                    "installedVersion" to check.installedVersion,
                                    "candidateVersion" to check.candidateVersion,
                                ),
                            )
                            return@setMethodCallHandler
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                            !packageManager.canRequestPackageInstalls()
                        ) {
                            val settingsIntent = Intent(
                                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:$packageName")
                            ).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            startActivity(settingsIntent)
                            result.success("permission_required")
                            return@setMethodCallHandler
                        }
                        try {
                            val uri = FileProvider.getUriForFile(
                                this,
                                "$packageName.fileprovider",
                                apkFile
                            )
                            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                                setDataAndType(uri, "application/vnd.android.package-archive")
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            startActivity(installIntent)
                            result.success("started")
                        } catch (e: Exception) {
                            result.error("INSTALL_APK_ERR", e.message, null)
                        }
                    }
                    "getAppIconsForPackages" -> {
                        val packages = call.argument<List<String>>("packages") ?: emptyList()
                        if (packages.isEmpty()) {
                            result.success(emptyList<Map<String, Any?>>())
                            return@setMethodCallHandler
                        }
                        appQueryExecutor.execute {
                            try {
                                val pm = packageManager
                                val out = ArrayList<Map<String, Any?>>(packages.size)
                                for (rawPkg in packages.distinct()) {
                                    val pkg = rawPkg.trim()
                                    if (pkg.isEmpty()) continue
                                    try {
                                        val ai = pm.getApplicationInfo(pkg, 0)
                                        val label = pm.getApplicationLabel(ai)?.toString()?.trim()
                                            ?.ifEmpty { pkg } ?: pkg
                                        val iconBytes = loadCachedAppIcon(pkg) {
                                            drawableToPngBytes(pm.getApplicationIcon(ai), 64)
                                        }
                                        out.add(
                                            mapOf(
                                                "label" to label,
                                                "packageName" to pkg,
                                                "icon" to iconBytes
                                            )
                                        )
                                    } catch (_: Exception) {
                                        // 未安装或不可见包名跳过
                                    }
                                }
                                runOnUiThread { result.success(out) }
                            } catch (e: Exception) {
                                runOnUiThread {
                                    result.error("APP_ICON_ERR", e.message, null)
                                }
                            }
                        }
                    }
                    "getInstalledApps" -> {
                        val force = call.argument<Boolean>("forceRefresh") ?: false
                        val existing = cachedInstalledApps
                        if (!force && existing != null) {
                            result.success(existing)
                            return@setMethodCallHandler
                        }
                        appQueryExecutor.execute {
                            try {
                                val pm = packageManager
                                val mainIntent = Intent(Intent.ACTION_MAIN, null).apply {
                                    addCategory(Intent.CATEGORY_LAUNCHER)
                                }
                                val resolved = pm.queryIntentActivities(mainIntent, 0)
                                val seen = HashSet<String>()
                                val apps = ArrayList<Map<String, Any?>>()
                                for (ri in resolved) {
                                    val pkg = ri.activityInfo?.packageName ?: continue
                                    if (pkg == packageName || !seen.add(pkg)) continue
                                    val label = ri.loadLabel(pm)?.toString()?.trim()
                                    if (!label.isNullOrEmpty()) {
                                        val iconBytes = try {
                                            loadCachedAppIcon(pkg) {
                                                drawableToPngBytes(ri.loadIcon(pm), 64)
                                            }
                                        } catch (_: Exception) {
                                            null
                                        }
                                        apps.add(
                                            mapOf(
                                                "label" to label,
                                                "packageName" to pkg,
                                                "icon" to iconBytes
                                            )
                                        )
                                    }
                                }
                                apps.sortBy { (it["label"] as? String)?.lowercase() ?: "" }
                                cachedInstalledApps = apps
                                runOnUiThread { result.success(apps) }
                            } catch (e: Exception) {
                                runOnUiThread {
                                    result.error("APP_LIST_ERR", e.message, null)
                                }
                            }
                        }
                    }
                    "getPendingAutofillRequest" -> {
                        if (pendingUsernameId != null || pendingPasswordId != null) {
                            result.success(
                                mapOf(
                                    "packageName" to (pendingAutofillPackage ?: ""),
                                    "webDomain" to (pendingAutofillDomain ?: ""),
                                    "needsUsername" to (pendingUsernameId != null),
                                    "needsPassword" to (pendingPasswordId != null)
                                )
                            )
                        } else {
                            result.success(null)
                        }
                    }
                    "completeAutofill" -> {
                        if (!pendingAutofillDomain.isNullOrEmpty() &&
                            pendingAutofillPackage?.let { isAutofillWebCallerAllowed(it) } != true) {
                            clearPendingAutofill()
                            setResult(Activity.RESULT_CANCELED)
                            result.success(false)
                            finish()
                            return@setMethodCallHandler
                        }
                        val username = call.argument<String>("username") ?: ""
                        val password = call.argument<String>("password") ?: ""
                        val title = call.argument<String>("title") ?: "SafeCode"
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                            (pendingUsernameId != null || pendingPasswordId != null)
                        ) {
                            val presentation = RemoteViews(
                                packageName,
                                android.R.layout.simple_list_item_1
                            ).apply {
                                setTextViewText(android.R.id.text1, title)
                            }
                            @Suppress("DEPRECATION")
                            val datasetBuilder = Dataset.Builder(presentation)
                            var filledAny = false
                            pendingUsernameId?.let { id ->
                                if (username.isNotEmpty()) {
                                    datasetBuilder.setValue(id, AutofillValue.forText(username))
                                    filledAny = true
                                }
                            }
                            pendingPasswordId?.let { id ->
                                if (password.isNotEmpty()) {
                                    datasetBuilder.setValue(id, AutofillValue.forText(password))
                                    filledAny = true
                                }
                            }
                            if (!filledAny) {
                                result.success(false)
                                return@setMethodCallHandler
                            }
                            val replyIntent = Intent().apply {
                                putExtra(
                                    AutofillManager.EXTRA_AUTHENTICATION_RESULT,
                                    datasetBuilder.build()
                                )
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                                    putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true)
                                }
                            }
                            if (pendingPasswordId != null && password.isNotEmpty()) {
                                call.argument<String>("totpCode")?.takeIf {
                                    it.matches(Regex("[0-9]{6,8}"))
                                }?.let { code ->
                                    runCatching {
                                        writeSensitiveClipboard(code, call.argument<Number>("totpClearAfterMs")?.toLong())
                                    }
                                }
                            }
                            clearPendingAutofill()
                            setResult(Activity.RESULT_OK, replyIntent)
                            result.success(true)
                            finish()
                        } else {
                            result.success(false)
                        }
                    }
                    "cancelAutofill" -> {
                        result.success(null)
                        finish()
                    }
                    "takePendingAutofillSaveRequest" -> {
                        val request = pendingSaveRequest
                        pendingSaveRequest = null
                        result.success(request)
                    }
                    "finishAutofillSave" -> {
                        result.success(null)
                        if (this is AutofillAuthenticationActivity && intent?.action == ACTION_AUTOFILL_SAVE) finish()
                    }
                    else -> result.notImplemented()
                }
            }
    }

    protected fun hasPendingAutofillSave(): Boolean = pendingSaveRequest != null

    private fun loadCachedAppIcon(pkg: String, loader: () -> ByteArray?): ByteArray? {
        iconMemCache[pkg]?.let { return it }
        val safeName = pkg.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val iconDir = File(cacheDir, "app_icons")
        val iconFile = File(iconDir, "$safeName.png")
        if (iconFile.exists() && iconFile.length() > 0) {
            try {
                val bytes = iconFile.readBytes()
                iconMemCache[pkg] = bytes
                return bytes
            } catch (_: Exception) {
            }
        }
        val bytes = loader() ?: return null
        iconMemCache[pkg] = bytes
        try {
            if (!iconDir.exists()) iconDir.mkdirs()
            iconFile.writeBytes(bytes)
        } catch (_: Exception) {
        }
        return bytes
    }

    private fun drawableToPngBytes(drawable: Drawable, sizePx: Int): ByteArray? {
        val bitmap = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 75, out)
        bitmap.recycle()
        return out.toByteArray()
    }
}
