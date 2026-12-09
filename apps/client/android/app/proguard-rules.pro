# Flutter & SafeCode Android R8/ProGuard rules
-keep class io.flutter.app.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.util.** { *; }
-keep class io.flutter.view.** { *; }
-keep class io.flutter.** { *; }
-keep class io.flutter.plugins.** { *; }

# Keep SafeCode Android components (Activities, Autofill, Passkey CredentialProvider, Accessibility)
-keep class com.cl.safecode.** { *; }

# Keep AndroidX Autofill (Inline Suggestions), Biometric & Credential Manager entry points
-keep class androidx.autofill.** { *; }
-keep class androidx.slice.** { *; }
-dontwarn androidx.slice.**
-keep class androidx.biometric.** { *; }
-keep class androidx.credentials.** { *; }

# Suppress optional annotation warnings from Guava / ErrorProne / J2ObjC
-dontwarn com.google.errorprone.annotations.**
-dontwarn com.google.j2objc.annotations.**
-dontwarn org.codehaus.mojo.animal_sniffer.**
-dontwarn javax.annotation.**

# The Flutter engine references Play Core deferred-component classes that are not
# bundled (SafeCode does not use deferred components). Keep R8 quiet about them.
-dontwarn com.google.android.play.core.**
-keep class io.flutter.embedding.engine.deferredcomponents.** { *; }
-dontwarn io.flutter.embedding.engine.deferredcomponents.**
