package com.safecode.safecode

import android.content.Context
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

    init {
        if (prefs.getString(PREF_MODE, null) == "system") clear()
    }

    fun isAvailable(): Boolean =
        BiometricManager.from(activity).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

    fun isEnrolled(): Boolean =
        prefs.getString(PREF_MODE, null) == "strong" &&
            prefs.contains(PREF_CIPHERTEXT) &&
            prefs.contains(PREF_IV) &&
            getSecretKey(KEY_ALIAS_STRONG) != null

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
        userKey: ByteArray,
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        if (userKey.size != 32 || !isAvailable()) {
            userKey.fill(0)
            onError("当前设备未提供可用的强生物识别")
            return
        }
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
                            val encrypted = authedCipher.doFinal(userKey)
                            prefs.edit()
                                .putString(PREF_MODE, "strong")
                                .putString(PREF_IV, Base64.encodeToString(authedCipher.iv, Base64.NO_WRAP))
                                .putString(PREF_CIPHERTEXT, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                                .apply()
                            onSuccess()
                        } catch (e: Exception) {
                            onError("密钥绑定加密失败: ${e.message}")
                        } finally {
                            userKey.fill(0)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        userKey.fill(0)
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
            userKey.fill(0)
            onError("初始化 Keystore 失败: ${e.message}")
        }
    }

    fun unlock(onSuccess: (ByteArray) -> Unit, onError: (String) -> Unit) {
        val ivB64 = prefs.getString(PREF_IV, null)
        val ctB64 = prefs.getString(PREF_CIPHERTEXT, null)
        val key = getSecretKey(KEY_ALIAS_STRONG)
        if (prefs.getString(PREF_MODE, null) != "strong" || ivB64 == null || ctB64 == null || key == null) {
            clear()
            onError("生物识别密钥未配置或已失效，请使用主密码解锁")
            return
        }

        unlockStrong(ivB64, ctB64, key, onSuccess, onError)
    }

    private fun unlockStrong(
        ivB64: String,
        ctB64: String,
        key: SecretKey,
        onSuccess: (ByteArray) -> Unit,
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
                            try {
                                onSuccess(plain)
                            } finally {
                                plain.fill(0)
                            }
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
