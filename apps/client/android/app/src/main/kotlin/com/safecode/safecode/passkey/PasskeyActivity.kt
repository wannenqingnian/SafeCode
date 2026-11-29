package com.safecode.safecode.passkey

import android.app.Activity
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Bundle
import android.os.CancellationSignal
import android.view.WindowManager
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.PendingIntentHandler
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.util.Arrays
import javax.crypto.Cipher

@RequiresApi(34)
class PasskeyActivity : Activity() {
    private val authentication = CancellationSignal()

    private data class Operation(
        val passkey: StoredPasskey,
        val clientData: PasskeyClientData,
        val authData: ByteArray,
        val legacySignature: Signature? = null,
        val unwrapCipher: Cipher? = null,
        val wrappedPrivateKey: ByteArray? = null,
        val creation: PasskeyCreation? = null,
        val registrationPublicKey: PublicKey? = null,
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (savedInstanceState != null || intent.action !in setOf(CREATE_PASSKEY, GET_PASSKEY)) {
            finish()
            return
        }
        try {
            passkeyWork.execute {
                val operation = runCatching {
                    if (intent.action == CREATE_PASSKEY) prepareRegistration() else prepareAssertion()
                }.getOrNull()
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    if (operation == null) {
                        fail(false, "网站或应用身份无法验证，或没有可用的通行密钥")
                    } else {
                        runCatching { authenticate(operation) }.onFailure {
                            fail(false, "请先设置设备锁屏，再使用通行密钥")
                        }
                    }
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            fail(false, "通行密钥服务正忙，请重试")
        }
    }

    private fun checkSelection(rp: String, origin: String, challenge: String) {
        require(rp == intent.getStringExtra(EXPECTED_RP) &&
            origin == intent.getStringExtra(EXPECTED_ORIGIN) &&
            challenge == intent.getStringExtra(EXPECTED_CHALLENGE))
    }

    private fun prepareRegistration(): Operation {
        val request = requireNotNull(PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent))
        val keyRequest = request.callingRequest as CreatePublicKeyCredentialRequest
        val options = PasskeyCreation.parse(keyRequest.requestJson)
        val origin = PasskeyTrust.origin(this, request.callingAppInfo, options.rpId, fresh = true)
        checkSelection(options.rpId, origin, options.challenge)
        require(options.userHandle == intent.getStringExtra(EXPECTED_USER))
        val clientData = PasskeyClientData.make("webauthn.create", options.challenge, origin, keyRequest.clientDataHash)
        val registered = PasskeyStore.list(this)
        require(registered.size < PasskeyStore.maxPasskeys &&
            registered.none { it.rpId == options.rpId && it.id in options.exclude })

        val (id, keys) = PasskeyStore.generateSyncableKey()
        val pkcs8 = keys.private.encoded
        val wrapped = try {
            PasskeyStore.wrapPrivateKey(pkcs8)
        } finally {
            Arrays.fill(pkcs8, 0)
        }
        val unwrapCipher = PasskeyStore.createUnwrapCipher()
        val entry = StoredPasskey(
            id = id,
            rpId = options.rpId,
            userHandle = options.userHandle,
            username = options.username,
            syncable = true,
            createdAt = System.currentTimeMillis(),
        )
        val data = authenticatorData(
            rpId = options.rpId,
            credentialId = decodeBase64Url(id, 32, 32),
            publicKey = keys.public as ECPublicKey,
            syncable = true,
        )
        return Operation(
            passkey = entry,
            clientData = clientData,
            authData = data,
            unwrapCipher = unwrapCipher,
            wrappedPrivateKey = wrapped,
            creation = options,
            registrationPublicKey = keys.public,
        )
    }

    private fun prepareAssertion(): Operation {
        val request = requireNotNull(PendingIntentHandler.retrieveProviderGetCredentialRequest(intent))
        val id = requireNotNull(intent.getStringExtra(EXPECTED_ID))
        val entry = PasskeyStore.list(this).single { it.id == id }
        val (keyRequest, options) = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>()
            .mapNotNull { option ->
                val parsed = runCatching { PasskeyAssertion.parse(option.requestJson) }.getOrNull()
                if (parsed != null && parsed.rpId == entry.rpId &&
                    parsed.challenge == intent.getStringExtra(EXPECTED_CHALLENGE) &&
                    (parsed.allow.isEmpty() || entry.id in parsed.allow)) option to parsed else null
            }.single()
        val origin = PasskeyTrust.origin(this, request.callingAppInfo, options.rpId, fresh = true)
        checkSelection(options.rpId, origin, options.challenge)
        val clientData = PasskeyClientData.make("webauthn.get", options.challenge, origin, keyRequest.clientDataHash)
        val authData = authenticatorData(options.rpId, syncable = entry.syncable)
        return if (entry.syncable) {
            val wrapped = PasskeyStore.readWrappedPrivateKey(this, id)
            val unwrapCipher = PasskeyStore.createUnwrapCipher()
            Operation(
                passkey = entry,
                clientData = clientData,
                authData = authData,
                unwrapCipher = unwrapCipher,
                wrappedPrivateKey = wrapped,
            )
        } else {
            val signature = Signature.getInstance("SHA256withECDSA").apply {
                initSign(PasskeyStore.legacyPrivateKey(id))
            }
            Operation(entry, clientData, authData, legacySignature = signature)
        }
    }

    private fun authenticate(operation: Operation) {
        val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        check(getSystemService(BiometricManager::class.java).canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS)
        val title = if (operation.creation == null) "使用通行密钥登录" else "创建可同步通行密钥"
        val prompt = BiometricPrompt.Builder(this)
            .setTitle(title)
            .setSubtitle(operation.passkey.rpId)
            .setDescription(operation.passkey.username)
            .setAllowedAuthenticators(allowed)
            .setConfirmationRequired(true)
            .build()
        val cryptoObject = operation.unwrapCipher?.let { BiometricPrompt.CryptoObject(it) }
            ?: BiometricPrompt.CryptoObject(requireNotNull(operation.legacySignature))
        prompt.authenticate(cryptoObject, authentication, mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (isFinishing || isDestroyed) return
                    runCatching { complete(operation, result.cryptoObject) }
                        .onFailure { fail(false, "通行密钥不可用，请重新尝试") }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (isFinishing || isDestroyed) return
                    val canceled = errorCode in setOf(BiometricPrompt.BIOMETRIC_ERROR_CANCELED,
                        BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED)
                    fail(canceled, "未完成设备身份验证")
                }
            })
    }

    private fun complete(operation: Operation, authenticatedCrypto: BiometricPrompt.CryptoObject?) {
        val entry = operation.passkey
        val creation = operation.creation
        val reply = Intent()

        if (creation != null) {
            val cipher = requireNotNull(authenticatedCrypto?.cipher)
            val wrapped = requireNotNull(operation.wrappedPrivateKey)
            val pkcs8 = cipher.doFinal(wrapped)
            try {
                // 校验密钥有效后再落盘并返回注册响应
                PasskeyStore.decodeEcPrivateKey(pkcs8)
                PasskeyStore.saveSyncable(this, entry, wrapped, pkcs8, creation.exclude)
            } finally {
                Arrays.fill(pkcs8, 0)
            }
            val response = registrationResponse(
                id = entry.id,
                data = operation.clientData,
                auth = operation.authData,
                publicKey = requireNotNull(operation.registrationPublicKey).encoded,
                reportResidentKey = creation.reportResidentKey,
                syncable = true,
            )
            PendingIntentHandler.setCreateCredentialResponse(reply, CreatePublicKeyCredentialResponse(response))
        } else {
            require(PasskeyStore.list(this).any { it.id == entry.id && it.rpId == entry.rpId })
            val signed = if (entry.syncable) {
                val cipher = requireNotNull(authenticatedCrypto?.cipher)
                val pkcs8 = cipher.doFinal(requireNotNull(operation.wrappedPrivateKey))
                try {
                    val ecPrivate = PasskeyStore.decodeEcPrivateKey(pkcs8)
                    Signature.getInstance("SHA256withECDSA").apply {
                        initSign(ecPrivate)
                        update(operation.authData)
                        update(operation.clientData.hash)
                    }.sign()
                } finally {
                    Arrays.fill(pkcs8, 0)
                }
            } else {
                val authenticated = requireNotNull(authenticatedCrypto?.signature)
                authenticated.update(operation.authData)
                authenticated.update(operation.clientData.hash)
                authenticated.sign()
            }
            val response = assertionResponse(
                id = entry.id,
                userHandle = entry.userHandle,
                data = operation.clientData,
                auth = operation.authData,
                signature = signed,
            )
            PendingIntentHandler.setGetCredentialResponse(reply, GetCredentialResponse(PublicKeyCredential(response)))
        }
        setResult(RESULT_OK, reply)
        finish()
    }

    private fun fail(canceled: Boolean, message: String) {
        val reply = Intent()
        if (intent.action == CREATE_PASSKEY) {
            PendingIntentHandler.setCreateCredentialException(reply, if (canceled)
                CreateCredentialCancellationException(message) else CreateCredentialUnknownException(message))
        } else {
            PendingIntentHandler.setGetCredentialException(reply, if (canceled)
                GetCredentialCancellationException(message) else GetCredentialUnknownException(message))
        }
        setResult(RESULT_OK, reply)
        finish()
    }

    override fun onDestroy() {
        authentication.cancel()
        super.onDestroy()
    }
}
