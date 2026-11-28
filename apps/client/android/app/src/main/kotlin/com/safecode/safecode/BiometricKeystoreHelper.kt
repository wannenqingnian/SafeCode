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

/**
 * 基于 Android Keystore + BiometricPrompt.CryptoObject 的真密钥绑定生物识别托管。
 * 密钥永不以明文离开硬件/TEE，且系统生物特征变更时密钥自动失效。
 */
class BiometricKeystoreHelper(private val context: Context) {
    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "safecode_biometric_user_key_v1"
        private const val PREFS_NAME = "safecode_bio_keystore"
        private const val KEY_CIPHERTEXT = "wrapped_user_key_ct"
        private const val KEY_IV = "wrapped_user_key_iv"
    }

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun canAuthenticateStrong(): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun hasEnrolledKey(): Boolean {
        return prefs.contains(KEY_CIPHERTEXT) && prefs.contains(KEY_IV) && getSecretKey() != null
    }

    fun clearEnrolledKey() {
        prefs.edit().clear().apply()
        try {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        } catch (_: Exception) {
        }
    }

    fun enrollUserKey(
        activity: FragmentActivity,
        userKeyBytes: ByteArray,
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        try {
            clearEnrolledKey()
            val secretKey = generateBiometricSecretKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, secretKey)
            }
            authenticateWithCipher(
                activity = activity,
                title = "启用生物识别解锁",
                subtitle = "将保险库密钥安全绑定至 Android Keystore",
                cipher = cipher,
                onAuthenticated = { authedCipher ->
                    try {
                        val encrypted = authedCipher.doFinal(userKeyBytes)
                        prefs.edit()
                            .putString(KEY_CIPHERTEXT, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                            .putString(KEY_IV, Base64.encodeToString(authedCipher.iv, Base64.NO_WRAP))
                            .apply()
                        onSuccess()
                    } catch (e: Exception) {
                        onError("生物识别密钥封装失败: ${e.message}")
                    }
                },
                onError = onError
            )
        } catch (e: Exception) {
            onError("无法初始化 Android Keystore: ${e.message}")
        }
    }

    fun unlockUserKey(
        activity: FragmentActivity,
        onSuccess: (ByteArray) -> Unit,
        onError: (String) -> Unit
    ) {
        val ctB64 = prefs.getString(KEY_CIPHERTEXT, null)
        val ivB64 = prefs.getString(KEY_IV, null)
        val secretKey = getSecretKey()
        if (ctB64 == null || ivB64 == null || secretKey == null) {
            onError("尚未启用生物识别解锁或密钥已失效，请使用主密码解锁")
            return
        }
        try {
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            val ct = Base64.decode(ctB64, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            }
            authenticateWithCipher(
                activity = activity,
                title = "生物识别解锁 SafeCode",
                subtitle = "验证身份以解封本地保险库密钥",
                cipher = cipher,
                onAuthenticated = { authedCipher ->
                    try {
                        val rawUserKey = authedCipher.doFinal(ct)
                        onSuccess(rawUserKey)
                    } catch (e: Exception) {
                        clearEnrolledKey()
                        onError("密钥解封失败（可能生物特征已变更），请改用主密码解锁")
                    }
                },
                onError = onError
            )
        } catch (e: Exception) {
            clearEnrolledKey()
            onError("生物识别密钥已失效，请改用主密码解锁")
        }
    }

    private fun authenticateWithCipher(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        cipher: Cipher,
        onAuthenticated: (Cipher) -> Unit,
        onError: (String) -> Unit
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher != null) {
                        onAuthenticated(authedCipher)
                    } else {
                        onError("未获取到受硬件保护的 CryptoObject")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("使用主密码")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun getSecretKey(): SecretKey? {
        return try {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            ks.getKey(KEY_ALIAS, null) as? SecretKey
        } catch (_: Exception) {
            null
        }
    }

    private fun generateBiometricSecretKey(): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            KEYSTORE_PROVIDER
        )
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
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
        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }
}
