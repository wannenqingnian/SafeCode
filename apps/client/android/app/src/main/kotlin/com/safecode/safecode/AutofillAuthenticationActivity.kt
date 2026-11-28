package com.safecode.safecode

import io.flutter.embedding.android.FlutterActivityLaunchConfigs

class AutofillAuthenticationActivity : MainActivity() {
    override fun getBackgroundMode(): FlutterActivityLaunchConfigs.BackgroundMode {
        return FlutterActivityLaunchConfigs.BackgroundMode.transparent
    }
}
