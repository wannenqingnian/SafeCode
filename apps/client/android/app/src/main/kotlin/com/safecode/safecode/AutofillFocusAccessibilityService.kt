package com.safecode.safecode

import android.accessibilityservice.AccessibilityService
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Rect
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.TextView

/**
 * 只用于在 Android 关闭同一输入框的候选后重新唤起标准自动填充。
 * 不读取输入内容，也不直接写入账号密码。
 */
class AutofillFocusAccessibilityService : AccessibilityService() {
    private val handler = Handler(Looper.getMainLooper())
    private val windowManager by lazy {
        getSystemService(WINDOW_SERVICE) as WindowManager
    }
    private var overlay: TextView? = null

    override fun onAccessibilityEvent(event: AccessibilityEvent) {
        if (!AutofillUiPreferences.accessibilityFallbackEnabled(this)) {
            hideOverlay()
            return
        }
        val packageName = event.packageName?.toString().orEmpty()
        if (packageName.isEmpty() || packageName == this.packageName) {
            hideOverlay()
            return
        }
        when (event.eventType) {
            AccessibilityEvent.TYPE_VIEW_FOCUSED,
            AccessibilityEvent.TYPE_VIEW_CLICKED,
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
            AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            -> showWhenLoginFormPresent(packageName)
            else -> Unit
        }
    }

    override fun onInterrupt() = hideOverlay()

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        hideOverlay()
        super.onDestroy()
    }

    private fun showWhenLoginFormPresent(expectedPackage: String) {
        val root = rootInActiveWindow ?: run {
            hideOverlay()
            return
        }
        if (root.packageName?.toString() != expectedPackage) {
            hideOverlay()
            return
        }
        val password = findPassword(root) ?: run {
            hideOverlay()
            return
        }
        val bounds = Rect()
        password.getBoundsInScreen(bounds)
        if (bounds.isEmpty) {
            hideOverlay()
            return
        }
        showOverlay(bounds)
    }

    private fun showOverlay(bounds: Rect) {
        val existing = overlay ?: TextView(this).apply {
            text = "SafeCode 填充"
            setTextColor(Color.WHITE)
            textSize = 14f
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(8), dp(16), dp(8))
            elevation = dp(8).toFloat()
            setBackground(GradientDrawable().apply {
                setColor(Color.rgb(72, 73, 115))
                cornerRadius = dp(22).toFloat()
            })
            setOnClickListener { retriggerAutofill() }
            windowManager.addView(this, overlayParams(bounds))
            this@AutofillFocusAccessibilityService.overlay = this
        }
        runCatching { windowManager.updateViewLayout(existing, overlayParams(bounds)) }
    }

    private fun overlayParams(bounds: Rect): WindowManager.LayoutParams {
        val metrics = resources.displayMetrics
        val width = dp(132)
        val height = dp(48)
        return WindowManager.LayoutParams(
            width,
            height,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = (bounds.right - width).coerceIn(dp(8), metrics.widthPixels - width - dp(8))
            y = (bounds.top - height - dp(8)).coerceAtLeast(dp(96))
        }
    }

    private fun retriggerAutofill() {
        hideOverlay()
        val root = rootInActiveWindow ?: return
        val password = findPassword(root) ?: return
        val username = findUsernameBefore(root, password)
        if (username != null) {
            password.performAction(AccessibilityNodeInfo.ACTION_CLEAR_FOCUS)
            username.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
            handler.postDelayed({
                password.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
            }, 180)
        } else {
            password.performAction(AccessibilityNodeInfo.ACTION_CLEAR_FOCUS)
            handler.postDelayed({
                password.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
            }, 180)
        }
    }

    private fun findPassword(root: AccessibilityNodeInfo): AccessibilityNodeInfo? {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        while (queue.isNotEmpty() && visited++ < MAX_NODES) {
            val node = queue.removeFirst()
            if (node.isVisibleToUser && node.isPassword) return node
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let(queue::addLast)
            }
        }
        return null
    }

    private fun findUsernameBefore(
        root: AccessibilityNodeInfo,
        password: AccessibilityNodeInfo,
    ): AccessibilityNodeInfo? {
        val passwordBounds = Rect().also(password::getBoundsInScreen)
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        while (queue.isNotEmpty() && visited++ < MAX_NODES) {
            val node = queue.removeFirst()
            if (node.isVisibleToUser && node.isEditable && !node.isPassword) {
                val bounds = Rect().also(node::getBoundsInScreen)
                if (bounds.top < passwordBounds.top) return node
            }
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let(queue::addLast)
            }
        }
        return null
    }

    private fun hideOverlay() {
        overlay?.let { runCatching { windowManager.removeView(it) } }
        overlay = null
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()
}

private const val MAX_NODES = 600
