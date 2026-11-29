package com.safecode.safecode.passkey

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

internal val passkeyWork = ThreadPoolExecutor(1, 2, 15, TimeUnit.SECONDS, ArrayBlockingQueue(8))
    .apply { allowCoreThreadTimeOut(true) }

internal const val CREATE_PASSKEY = "com.safecode.safecode.passkey.CREATE"
internal const val GET_PASSKEY = "com.safecode.safecode.passkey.GET"
internal const val EXPECTED_RP = "rp"
internal const val EXPECTED_ORIGIN = "origin"
internal const val EXPECTED_CHALLENGE = "challenge"
internal const val EXPECTED_USER = "user"
internal const val EXPECTED_ID = "credential"

@RequiresApi(34)
class SafeCodeCredentialProviderService : CredentialProviderService() {
    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        runQuery(cancellationSignal, callback, CreateCredentialUnknownException()) {
            val options = (request as? BeginCreatePublicKeyCredentialRequest)?.let {
                PasskeyCreation.parse(it.requestJson)
            } ?: return@runQuery BeginCreateCredentialResponse(emptyList())
            val origin = PasskeyTrust.origin(this, requireNotNull(request.callingAppInfo), options.rpId)
            val existing = PasskeyStore.list(this)
            val entries = if (existing.size < PasskeyStore.maxPasskeys &&
                existing.none { it.rpId == options.rpId && it.id in options.exclude }) {
                listOf(CreateEntry.Builder("SafeCode", selection(this, CREATE_PASSKEY, options.rpId,
                    origin, options.challenge, user = options.userHandle))
                    .setDescription("保存可同步通行密钥到 SafeCode 保险库")
                    .build())
            } else emptyList()
            BeginCreateCredentialResponse(entries)
        }
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        runQuery(cancellationSignal, callback, GetCredentialUnknownException()) {
            val caller = request.callingAppInfo ?: return@runQuery BeginGetCredentialResponse()
            val entries = request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()
                .take(4).flatMap { option ->
                    if (cancellationSignal.isCanceled) return@flatMap emptyList()
                    val pair = runCatching {
                        val options = PasskeyAssertion.parse(option.requestJson)
                        options to PasskeyTrust.origin(this, caller, options.rpId)
                    }.getOrNull() ?: return@flatMap emptyList()
                    val (options, origin) = pair
                    PasskeyStore.list(this).filter {
                        it.rpId == options.rpId && (options.allow.isEmpty() || it.id in options.allow)
                    }.take(24).map { passkey ->
                        PublicKeyCredentialEntry.Builder(this, passkey.username,
                            selection(this, GET_PASSKEY, options.rpId, origin, options.challenge, id = passkey.id),
                            option)
                            .setDisplayName(options.rpId)
                            .build()
                    }
                }.take(48)
            BeginGetCredentialResponse(credentialEntries = entries)
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        if (!cancellationSignal.isCanceled) callback.onResult(null)
    }

    private fun <Result, Error : Exception> runQuery(
        signal: CancellationSignal,
        callback: OutcomeReceiver<Result, Error>,
        error: Error,
        work: () -> Result,
    ) {
        if (signal.isCanceled) return
        try {
            passkeyWork.execute {
                val result = runCatching(work)
                if (!signal.isCanceled) result.fold(callback::onResult) { callback.onError(error) }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            if (!signal.isCanceled) callback.onError(error)
        }
    }

    private fun selection(
        context: Context,
        action: String,
        rp: String,
        origin: String,
        challenge: String,
        id: String? = null,
        user: String? = null,
    ): PendingIntent {
        val intent = Intent(context, PasskeyActivity::class.java).apply {
            this.action = action
            data = Uri.parse("safecode-passkey://selection/${UUID.randomUUID()}")
            putExtra(EXPECTED_RP, rp)
            putExtra(EXPECTED_ORIGIN, origin)
            putExtra(EXPECTED_CHALLENGE, challenge)
            if (id != null) putExtra(EXPECTED_ID, id)
            if (user != null) putExtra(EXPECTED_USER, user)
        }
        return PendingIntent.getActivity(context, 0, intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT)
    }
}
