package com.safecode.safecode

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore 生物识别管理器：
 * 支持两种模式：
 * 1. "system"（默认）：同时支持指纹 + 人脸识别（BIOMETRIC_WEAK | BIOMETRIC_STRONG），
 *    使用 Android Keystore 硬件 AES-256-GCM 密钥封装 UserKey，本地不落明文。
 * 2. "strong"：仅强生物识别（BIOMETRIC_STRONG + CryptoObject 硬件门控，适用于指纹/3D结构光人脸）。
 */
class BiometricCryptoManager(private val activity: FragmentActivity) {
    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS_STRONG = "safecode_biometric_aes_key_v1"
        private const val KEY_ALIAS_COMPAT = "safecode_biometric_compat_key_v1"
        private const val PREFS_NAME = "safecode_bio_crypto_store"
        private const val PREF_IV = "wrapped_iv"
        private const val PREF_CIPHERTEXT = "wrapped_user_key"
        private const val PREF_MODE = "biometric_mode"
    }

    private val prefs by lazy {
        activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    }

    fun isAvailable(): Boolean {
        val manager = BiometricManager.from(activity)
        val weak = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK)
        val strong = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        return weak == BiometricManager.BIOMETRIC_SUCCESS ||
            strong == BiometricManager.BIOMETRIC_SUCCESS
    }

    fun getAvailableTypes(): List<String> {
        val pm = activity.packageManager
        val types = mutableListOf<String>()
        if (pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)) {
            types.add("fingerprint")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            pm.hasSystemFeature(PackageManager.FEATURE_FACE)
        ) {
            types.add("face")
        }
        return types
    }

    fun getEnrolledMode(): String = prefs.getString(PREF_MODE, "system") ?: "system"

    fun isEnrolled(): Boolean {
        val mode = getEnrolledMode()
        val alias = if (mode == "strong") KEY_ALIAS_STRONG else KEY_ALIAS_COMPAT
        return prefs.contains(PREF_CIPHERTEXT) &&
            prefs.contains(PREF_IV) &&
            getSecretKey(alias) != null
    }

    fun clear() {
        prefs.edit().clear().apply()
        try {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS_STRONG)) ks.deleteEntry(KEY_ALIAS_STRONG)
            if (ks.containsAlias(KEY_ALIAS_COMPAT)) ks.deleteEntry(KEY_ALIAS_COMPAT)
        } catch (_: Exception) {
        }
    }

    fun enroll(
        userKeyBase64: String,
        mode: String = "system",
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        if (!isAvailable()) {
            onError("当前设备未录入指纹或人脸生物特征")
            return
        }
        if (mode == "strong") {
            enrollStrong(userKeyBase64, onSuccess, onError)
        } else {
            enrollSystemAll(userKeyBase64, onSuccess, onError)
        }
    }

    private fun enrollSystemAll(
        userKeyBase64: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        try {
            val secretKey = generateCompatKey()
            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        try {
                            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
                            val rawKey = Base64.decode(userKeyBase64, Base64.NO_WRAP)
                            val encrypted = cipher.doFinal(rawKey)
                            rawKey.fill(0)
                            prefs.edit()
                                .putString(PREF_MODE, "system")
                                .putString(PREF_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                                .putString(PREF_CIPHERTEXT, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                                .apply()
                            onSuccess()
                        } catch (e: Exception) {
                            onError("密钥封装失败: ${e.message}")
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        onError(errString.toString())
                    }
                }
            )

            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle("启用指纹 / 人脸解锁")
                .setSubtitle("验证指纹或人脸以绑定本机加密密钥")
                .setNegativeButtonText("取消")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_WEAK)
                .build()

            prompt.authenticate(info)
        } catch (e: Exception) {
            onError("初始化生物识别失败: ${e.message}")
        }
    }

    private fun enrollStrong(
        userKeyBase64: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        try {
            val secretKey = generateStrongKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)

            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        try {
                            val authedCipher = result.cryptoObject?.cipher
                                ?: throw IllegalStateException("缺少 CryptoObject")
                            val rawKey = Base64.decode(userKeyBase64, Base64.NO_WRAP)
                            val encrypted = authedCipher.doFinal(rawKey)
                            rawKey.fill(0)
                            prefs.edit()
                                .putString(PREF_MODE, "strong")
                                .putString(PREF_IV, Base64.encodeToString(authedCipher.iv, Base64.NO_WRAP))
                                .putString(PREF_CIPHERTEXT, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                                .apply()
                            onSuccess()
                        } catch (e: Exception) {
                            onError("密钥绑定加密失败: ${e.message}")
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        onError(errString.toString())
                    }
                }
            )

            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle("启用强生物识别解锁")
                .setSubtitle("将保险库密钥硬件绑定至 Android Keystore")
                .setNegativeButtonText("取消")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()

            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
        } catch (e: Exception) {
            onError("初始化 Keystore 失败: ${e.message}")
        }
    }

    fun unlock(onSuccess: (String) -> Unit, onError: (String) -> Unit) {
        val mode = getEnrolledMode()
        val ivB64 = prefs.getString(PREF_IV, null)
        val ctB64 = prefs.getString(PREF_CIPHERTEXT, null)
        val alias = if (mode == "strong") KEY_ALIAS_STRONG else KEY_ALIAS_COMPAT
        val key = getSecretKey(alias)
        if (ivB64 == null || ctB64 == null || key == null) {
            clear()
            onError("生物识别密钥未配置或已失效，请使用主密码解锁")
            return
        }

        if (mode == "strong") {
            unlockStrong(ivB64, ctB64, key, onSuccess, onError)
        } else {
            unlockSystemAll(ivB64, ctB64, key, onSuccess, onError)
        }
    }

    private fun unlockSystemAll(
        ivB64: String,
        ctB64: String,
        key: SecretKey,
        onSuccess: (String) -> Unit,
        onError: (String) -> Unit
    ) {
        try {
            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        try {
                            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
                            val ct = Base64.decode(ctB64, Base64.NO_WRAP)
                            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                            val plain = cipher.doFinal(ct)
                            val b64 = Base64.encodeToString(plain, Base64.NO_WRAP)
                            plain.fill(0)
                            onSuccess(b64)
                        } catch (e: Exception) {
                            onError("密钥解封失败: ${e.message}")
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        onError(errString.toString())
                    }
                }
            )

            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle("解锁 SafeCode")
                .setSubtitle("请使用指纹或人脸验证")
                .setNegativeButtonText("使用主密码")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_WEAK)
                .build()

            prompt.authenticate(info)
        } catch (e: Exception) {
            onError("生物识别验证失败: ${e.message}")
        }
    }

    private fun unlockStrong(
        ivB64: String,
        ctB64: String,
        key: SecretKey,
        onSuccess: (String) -> Unit,
        onError: (String) -> Unit
    ) {
        try {
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))

            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        try {
                            val authedCipher = result.cryptoObject?.cipher
                                ?: throw IllegalStateException("缺少 CryptoObject")
                            val ct = Base64.decode(ctB64, Base64.NO_WRAP)
                            val plain = authedCipher.doFinal(ct)
                            val b64 = Base64.encodeToString(plain, Base64.NO_WRAP)
                            plain.fill(0)
                            onSuccess(b64)
                        } catch (e: Exception) {
                            onError("密钥解封失败: ${e.message}")
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        onError(errString.toString())
                    }
                }
            )

            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle("解锁 SafeCode")
                .setSubtitle("验证强生物识别以解封本地密钥")
                .setNegativeButtonText("使用主密码")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()

            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
        } catch (e: Exception) {
            clear()
            onError("生物识别密钥已失效，请使用主密码重新解锁: ${e.message}")
        }
    }

    private fun getSecretKey(alias: String): SecretKey? {
        return try {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            ks.getKey(alias, null) as? SecretKey
        } catch (_: Exception) {
            null
        }
    }

    private fun generateCompatKey(): SecretKey {
        clear()
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS_COMPAT,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun generateStrongKey(): SecretKey {
        clear()
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS_STRONG,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG
            )
        }
        keyGen.init(builder.build())
        return keyGen.generateKey()
    }
}
