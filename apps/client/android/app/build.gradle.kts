import java.security.KeyStore
import java.security.MessageDigest

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

val releaseStore = providers.environmentVariable("SAFECODE_ANDROID_KEYSTORE")
val releaseStorePassword = providers.environmentVariable("SAFECODE_ANDROID_STORE_PASSWORD")
val releaseKeyAlias = providers.environmentVariable("SAFECODE_ANDROID_KEY_ALIAS")
val releaseKeyPassword = providers.environmentVariable("SAFECODE_ANDROID_KEY_PASSWORD")
val rustBetaJni = providers.environmentVariable("SAFECODE_RUST_BETA_JNI_DIR")
val hasReleaseSigning = listOf(
    releaseStore, releaseStorePassword, releaseKeyAlias, releaseKeyPassword
).all { !it.orNull.isNullOrBlank() }

android {
    namespace = "com.safecode.safecode"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // TODO: Specify your own unique Application ID (https://developer.android.com/studio/build/application-id.html).
        applicationId = "com.safecode.safecode"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = 24
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        manifestPlaceholders["safecodeAppName"] = "SafeCode"
    }

    if (rustBetaJni.isPresent) {
        val betaJniDirectory = file(rustBetaJni.get())
        check(betaJniDirectory.resolve("arm64-v8a/libsafecode_core.so").isFile) {
            "SAFECODE_RUST_BETA_JNI_DIR must contain arm64-v8a/libsafecode_core.so."
        }
        sourceSets.getByName("main").jniLibs.setSrcDirs(listOf(betaJniDirectory))
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseStore.get())
                storePassword = releaseStorePassword.get()
                keyAlias = releaseKeyAlias.get()
                keyPassword = releaseKeyPassword.get()
            }
        }
    }

    buildTypes {
        debug {
            if (rustBetaJni.isPresent) {
                applicationIdSuffix = ".rustbeta"
                manifestPlaceholders["safecodeAppName"] = "SafeCode Rust Beta"
            }
        }
        release {
            if (hasReleaseSigning) signingConfig = signingConfigs.getByName("release")
        }
    }
}

val checkReleaseSigning = tasks.register("checkReleaseSigning") {
    doLast {
        check(!rustBetaJni.isPresent) { "Rust beta libraries are for debug builds only." }
        check(hasReleaseSigning) {
            "Set SAFECODE_ANDROID_KEYSTORE, SAFECODE_ANDROID_STORE_PASSWORD, " +
                "SAFECODE_ANDROID_KEY_ALIAS and SAFECODE_ANDROID_KEY_PASSWORD to build a release."
        }
        // Public certificate of the SafeCode release key first used in v0.1.21.
        val expectedSigner = "4e9ed52a8833eadce0f0e075c46eeaef094d276e38461b9d63097a3635dde874"
        val password = releaseStorePassword.get().toCharArray()
        val keyStore = try {
            KeyStore.getInstance(file(releaseStore.get()), password)
        } finally {
            password.fill('\u0000')
        }
        val alias = releaseKeyAlias.get()
        val certificate = keyStore.getCertificate(alias)
        check(keyStore.isKeyEntry(alias) && certificate != null &&
            MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
                .joinToString("") { "%02x".format(it) } == expectedSigner
        ) {
            "The configured Android release signer does not match the SafeCode v0.1.21 certificate."
        }
    }
}
tasks.matching { it.name == "preReleaseBuild" }.configureEach {
    dependsOn(checkReleaseSigning)
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.autofill:autofill:1.1.0")
    implementation("androidx.credentials:credentials:1.5.0")
    implementation("com.google.guava:guava:33.4.0-android")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
