package com.safecode.safecode.passkey

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

internal data class StoredPasskey(
    val id: String,
    val rpId: String,
    val userHandle: String,
    val username: String,
    val syncable: Boolean = false,
    val createdAt: Long = 0L,
)

internal data class SyncablePasskeyRecord(
    val id: String,
    val rpId: String,
    val userHandle: String,
    val username: String,
    val privateKeyPkcs8: String,
    val createdAt: Long,
)

internal object PasskeyStore {
    private const val prefName = "safecode_passkeys_v1"
    private const val pendingPrefName = "safecode_passkeys_pending_v1"
    private const val signingPrefix = "safecode.passkey.sign.v1."
    private const val metadataAlias = "safecode.passkey.meta.v1"
    private const val wrapAlias = "safecode.passkey.wrap.v2"
    private const val metadataCipher = "AES/GCM/NoPadding"
    private const val wrapTransformation = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    const val maxPasskeys = 256
    private val random = SecureRandom()

    private fun preferences(context: Context) = context.getSharedPreferences(prefName, Context.MODE_PRIVATE)
    private fun pendingPreferences(context: Context) = context.getSharedPreferences(pendingPrefName, Context.MODE_PRIVATE)
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun aad(id: String) = "$prefName:$id".toByteArray(Charsets.UTF_8)
    private fun pendingAad(id: String) = "$pendingPrefName:$id".toByteArray(Charsets.UTF_8)

    private fun oaepParams(): OAEPParameterSpec = OAEPParameterSpec(
        "SHA-256",
        "MGF1",
        MGF1ParameterSpec.SHA1,
        PSource.PSpecified.DEFAULT,
    )

    private fun ensureMetadataKey(store: KeyStore): SecretKey {
        return (store.getKey(metadataAlias, null) as? SecretKey) ?: KeyGenerator
            .getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply {
                init(KeyGenParameterSpec.Builder(metadataAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
            }.generateKey()
    }

    private fun ensureWrapKeyPair(store: KeyStore) {
        if (store.containsAlias(wrapAlias)) return
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore").apply {
            initialize(KeyGenParameterSpec.Builder(wrapAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(2048)
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                .build())
        }.generateKeyPair()
    }

    /** 生成标准可导出 EC P-256 密钥对，用于可随加密保险库跨设备同步的通行密钥 */
    @Synchronized
    fun generateSyncableKey(): Pair<String, KeyPair> {
        val id = base64Url(ByteArray(32).also(random::nextBytes))
        val key = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        return id to key
    }

    /** 使用硬件封装公钥加密 PKCS#8 私钥（无需生物识别弹窗，支持换机解锁后静默导入） */
    @Synchronized
    fun wrapPrivateKey(pkcs8: ByteArray): ByteArray {
        require(pkcs8.size in 64..190) { "Unsupported PKCS#8 private key length: ${pkcs8.size}" }
        val store = keyStore()
        ensureWrapKeyPair(store)
        val pub = requireNotNull(store.getCertificate(wrapAlias)?.publicKey)
        val cipher = Cipher.getInstance(wrapTransformation)
        cipher.init(Cipher.ENCRYPT_MODE, pub, oaepParams())
        return cipher.doFinal(pkcs8)
    }

    /** 初始化需生物识别/设备锁屏强认证的硬件解封 Cipher（供 BiometricPrompt.CryptoObject 使用） */
    @Synchronized
    fun createUnwrapCipher(): Cipher {
        val store = keyStore()
        ensureWrapKeyPair(store)
        val priv = requireNotNull(store.getKey(wrapAlias, null) as? PrivateKey)
        return Cipher.getInstance(wrapTransformation).apply {
            init(Cipher.DECRYPT_MODE, priv, oaepParams())
        }
    }

    fun decodeEcPrivateKey(pkcs8: ByteArray): ECPrivateKey {
        val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8)) as ECPrivateKey
        require(key.params.curve.field.fieldSize == 256) { "Only P-256 (ES256) passkeys are supported" }
        return key
    }

    /** 读取兼容旧版的本机绑定 AndroidKeyStore EC 私钥 */
    @Synchronized
    fun legacyPrivateKey(id: String): PrivateKey {
        decodeBase64Url(id, 32, 32)
        return keyStore().getKey(signingPrefix + id, null) as PrivateKey
    }

    /** 读取已封装的可同步通行密钥密文（需配合认证后的 unwrapCipher 解密） */
    @Synchronized
    fun readWrappedPrivateKey(context: Context, id: String): ByteArray {
        decodeBase64Url(id, 32, 32)
        val raw = preferences(context).getString(id, null) ?: throw IllegalStateException("Passkey not found")
        val json = decryptRecordJson(keyStore(), id, raw, aad(id))
        val wrapped = json.optString("wrappedKey", "")
        require(wrapped.isNotEmpty()) { "Passkey is not syncable" }
        return decodeBase64Url(wrapped, 128, 512)
    }

    private fun encryptRecordJson(store: KeyStore, json: JSONObject, aadBytes: ByteArray): String {
        val aes = ensureMetadataKey(store)
        val plain = json.toString().toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance(metadataCipher)
        cipher.init(Cipher.ENCRYPT_MODE, aes)
        check(cipher.iv.size == 12)
        cipher.updateAAD(aadBytes)
        return base64Url(cipher.iv + cipher.doFinal(plain))
    }

    private fun decryptRecordJson(store: KeyStore, id: String, encoded: String, aadBytes: ByteArray): JSONObject {
        val aes = store.getKey(metadataAlias, null) as? SecretKey ?: throw IllegalStateException("Missing metadata key")
        val data = decodeBase64Url(encoded, 29, 8192)
        val cipher = Cipher.getInstance(metadataCipher)
        cipher.init(Cipher.DECRYPT_MODE, aes, GCMParameterSpec(128, data.copyOfRange(0, 12)))
        cipher.updateAAD(aadBytes)
        return JSONObject(String(cipher.doFinal(data, 12, data.size - 12), Charsets.UTF_8))
    }

    @Synchronized
    fun list(context: Context): List<StoredPasskey> {
        val stored = preferences(context).all
        check(stored.size <= maxPasskeys)
        if (stored.isEmpty()) return emptyList()
        val store = keyStore()
        return stored.mapNotNull { (id, value) ->
            runCatching {
                decodeBase64Url(id, 32, 32)
                val json = decryptRecordJson(store, id, value as String, aad(id))
                val syncable = json.optBoolean("syncable", false)
                if (!syncable && !store.containsAlias(signingPrefix + id)) return@runCatching null
                if (syncable && json.optString("wrappedKey", "").isEmpty()) return@runCatching null
                StoredPasskey(
                    id = id,
                    rpId = json.getString("rp"),
                    userHandle = json.getString("userHandle"),
                    username = json.getString("username"),
                    syncable = syncable,
                    createdAt = json.optLong("createdAt", 0L),
                )
            }.getOrNull()
        }.sortedWith(compareBy({ it.rpId }, { it.username }, { it.id }))
    }

    /** 保存新创建的可同步通行密钥（同时写入待纳入保险库的临时加密队列） */
    @Synchronized
    fun saveSyncable(
        context: Context,
        entry: StoredPasskey,
        wrappedPrivateKey: ByteArray,
        rawPkcs8ForPendingSync: ByteArray,
        excluded: Set<String>,
    ) {
        val prefs = preferences(context)
        val store = keyStore()
        check(!prefs.contains(entry.id))
        check(prefs.all.size < maxPasskeys && list(context).none { it.rpId == entry.rpId && it.id in excluded })
        val createdAt = if (entry.createdAt > 0L) entry.createdAt else System.currentTimeMillis()
        val recordJson = JSONObject()
            .put("rp", entry.rpId)
            .put("userHandle", entry.userHandle)
            .put("username", entry.username)
            .put("syncable", true)
            .put("createdAt", createdAt)
            .put("wrappedKey", base64Url(wrappedPrivateKey))
        val encryptedRecord = encryptRecordJson(store, recordJson, aad(entry.id))

        val pendingJson = JSONObject()
            .put("rp", entry.rpId)
            .put("userHandle", entry.userHandle)
            .put("username", entry.username)
            .put("createdAt", createdAt)
            .put("pkcs8", base64Url(rawPkcs8ForPendingSync))
        val encryptedPending = encryptRecordJson(store, pendingJson, pendingAad(entry.id))

        check(prefs.edit().putString(entry.id, encryptedRecord).commit())
        check(pendingPreferences(context).edit().putString(entry.id, encryptedPending).commit())
    }

    /** 读取尚未写入加密保险库的新建通行密钥（由 Flutter 解锁后拉取并确认） */
    @Synchronized
    fun peekPendingForVault(context: Context): List<SyncablePasskeyRecord> {
        val pending = pendingPreferences(context).all
        if (pending.isEmpty()) return emptyList()
        val store = keyStore()
        return pending.mapNotNull { (id, value) ->
            runCatching {
                decodeBase64Url(id, 32, 32)
                val json = decryptRecordJson(store, id, value as String, pendingAad(id))
                SyncablePasskeyRecord(
                    id = id,
                    rpId = json.getString("rp"),
                    userHandle = json.getString("userHandle"),
                    username = json.getString("username"),
                    privateKeyPkcs8 = json.getString("pkcs8"),
                    createdAt = json.optLong("createdAt", System.currentTimeMillis()),
                )
            }.getOrNull()
        }
    }

    /** 保险库已安全落盘后，立即清除临时待同步队列中的私钥副本 */
    @Synchronized
    fun ackPendingForVault(context: Context, ids: List<String>) {
        if (ids.isEmpty()) return
        val editor = pendingPreferences(context).edit()
        for (id in ids) {
            runCatching { decodeBase64Url(id, 32, 32) }.onSuccess { editor.remove(id) }
        }
        check(editor.commit())
    }

    /**
     * 将已解锁加密保险库中的可同步通行密钥全量同步到本机系统提供程序：
     * - 换机后自动把云端/备份恢复出的通行密钥用新设备硬件公钥封装落盘；
     * - 自动清理已在其他设备删除的可同步通行密钥（保留旧版仅本机密钥及待上传密钥）。
     */
    @Synchronized
    fun syncFromVault(context: Context, vaultRecords: List<SyncablePasskeyRecord>): Int {
        val prefs = preferences(context)
        val pendingIds = pendingPreferences(context).all.keys
        val store = keyStore()
        val desiredIds = HashSet<String>()
        val editor = prefs.edit()
        var importedCount = 0

        for (record in vaultRecords.take(maxPasskeys)) {
            val valid = runCatching {
                decodeBase64Url(record.id, 32, 32)
                validatedRpId(record.rpId)
                decodeBase64Url(record.userHandle, 1, 64)
                val pkcs8 = decodeBase64Url(record.privateKeyPkcs8, 64, 190)
                try {
                    decodeEcPrivateKey(pkcs8)
                    val wrapped = wrapPrivateKey(pkcs8)
                    val json = JSONObject()
                        .put("rp", validatedRpId(record.rpId))
                        .put("userHandle", record.userHandle)
                        .put("username", record.username)
                        .put("syncable", true)
                        .put("createdAt", record.createdAt)
                        .put("wrappedKey", base64Url(wrapped))
                    val encrypted = encryptRecordJson(store, json, aad(record.id))
                    editor.putString(record.id, encrypted)
                    desiredIds.add(record.id)
                    importedCount++
                } finally {
                    Arrays.fill(pkcs8, 0)
                }
            }.isSuccess
            if (!valid) continue
        }

        // 移除保险库中已不存在的旧同步通行密钥（保留 legacy 本机密钥和尚未上传的新建密钥）
        val existing = list(context)
        for (item in existing) {
            if (item.syncable && item.id !in desiredIds && item.id !in pendingIds) {
                editor.remove(item.id)
            }
        }
        check(editor.commit())
        return importedCount
    }

    @Synchronized
    fun delete(context: Context, id: String) {
        decodeBase64Url(id, 32, 32)
        runCatching { keyStore().deleteEntry(signingPrefix + id) }
        check(preferences(context).edit().remove(id).commit())
        pendingPreferences(context).edit().remove(id).commit()
    }

    @Synchronized
    fun clear(context: Context) {
        val store = keyStore()
        val aliases = store.aliases().toList().filter {
            it.startsWith(signingPrefix) || it == metadataAlias || it == wrapAlias
        }
        aliases.forEach { runCatching { store.deleteEntry(it) } }
        check(preferences(context).edit().clear().commit())
        pendingPreferences(context).edit().clear().commit()
    }
}
