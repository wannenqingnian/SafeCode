package com.safecode.safecode

import android.content.Context

internal object AutofillUiPreferences {
    private const val PREFS_NAME = "autofill_ui_prefs"
    private const val PREF_INLINE_SUGGESTIONS = "inline_suggestions"
    private const val PREF_ACCESSIBILITY_FALLBACK = "accessibility_fallback"

    fun inlineSuggestionsEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(PREF_INLINE_SUGGESTIONS, true)

    fun setInlineSuggestionsEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_INLINE_SUGGESTIONS, enabled)
            .apply()
    }

    fun accessibilityFallbackEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(PREF_ACCESSIBILITY_FALLBACK, false)

    fun setAccessibilityFallbackEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_ACCESSIBILITY_FALLBACK, enabled)
            .apply()
    }
}
