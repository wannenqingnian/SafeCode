package com.safecode.safecode

import android.os.Bundle
import io.flutter.embedding.android.FlutterActivityLaunchConfigs

class AutofillAuthenticationActivity : MainActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!hasPendingAutofill() && !hasPendingAutofillSave()) finish()
    }

    override fun finish() {
        keepAutofillSuggestionOnDismiss()
        super.finish()
    }

    override fun getBackgroundMode(): FlutterActivityLaunchConfigs.BackgroundMode {
        return FlutterActivityLaunchConfigs.BackgroundMode.transparent
    }
}
