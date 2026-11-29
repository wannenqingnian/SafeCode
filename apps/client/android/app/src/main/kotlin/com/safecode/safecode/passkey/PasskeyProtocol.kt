package com.safecode.safecode.passkey

import com.google.common.net.InternetDomainName
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.URI
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.util.Base64
import java.util.Locale

internal fun sha256(value: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(value)
internal fun base64Url(value: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(value)

internal fun decodeBase64Url(value: String, min: Int, max: Int): ByteArray {
    require(value.length <= (max * 4 + 2) / 3 && value.matches(Regex("[A-Za-z0-9_-]+")))
    return Base64.getUrlDecoder().decode(value).also {
        require(it.size in min..max && base64Url(it) == value)
    }
}

internal fun validatedRpId(value: String): String {
    val rp = value.lowercase(Locale.ROOT)
    require(rp.length <= 253 && rp.contains('.') &&
        rp.split('.').all { it.matches(Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) })
    val domain = InternetDomainName.from(rp)
    require(domain.isUnderPublicSuffix)
    return rp
}

internal fun verifiedWebOrigin(value: String, rpId: String): String {
    val origin = URI(value)
    val host = origin.host?.lowercase(Locale.ROOT) ?: throw IllegalArgumentException()
    require(origin.scheme == "https" && origin.userInfo == null && origin.rawQuery == null &&
        origin.rawFragment == null && origin.rawPath.isEmpty() &&
        (origin.port == -1 || origin.port in 1..65535))
    val port = if (origin.port == -1 || origin.port == 443) "" else ":${origin.port}"
    require(value == "https://$host$port")
    require(host == rpId || host.endsWith(".$rpId"))
    return value
}

private fun optionsJson(raw: String): JSONObject {
    require(raw.length <= 64 * 1024)
    return JSONObject(raw)
}

private fun JSONObject.credentialIds(key: String): Set<String> {
    if (!has(key)) return emptySet()
    val list = getJSONArray(key)
    require(list.length() <= 128)
    return buildSet {
        for (index in 0 until list.length()) {
            val entry = list.getJSONObject(index)
            require(entry.getString("type") == "public-key")
            val id = entry.getString("id")
            decodeBase64Url(id, 1, 1023)
            add(id)
        }
    }
}

internal data class PasskeyCreation(
    val rpId: String,
    val challenge: String,
    val userHandle: String,
    val username: String,
    val exclude: Set<String>,
    val reportResidentKey: Boolean,
) {
    companion object {
        fun parse(raw: String): PasskeyCreation {
            val json = optionsJson(raw)
            val challenge = json.getString("challenge")
            decodeBase64Url(challenge, 16, 1024)
            val rpId = validatedRpId(json.getJSONObject("rp").getString("id"))
            val user = json.getJSONObject("user")
            val userHandle = user.getString("id")
            decodeBase64Url(userHandle, 1, 64)
            val username = user.getString("name")
            require(username.isNotBlank() && username.length <= 256 &&
                username.none { it.isISOControl() || Character.getType(it) == Character.FORMAT.toInt() })
            val algorithms = json.getJSONArray("pubKeyCredParams")
            require(algorithms.length() in 1..64 && (0 until algorithms.length()).any {
                val entry = algorithms.getJSONObject(it)
                entry.getString("type") == "public-key" && entry.getInt("alg") == -7
            })
            val attachment = json.optJSONObject("authenticatorSelection")?.optString("authenticatorAttachment")
            require(attachment.isNullOrEmpty() || attachment == "platform")
            return PasskeyCreation(rpId, challenge, userHandle, username,
                json.credentialIds("excludeCredentials"),
                json.optJSONObject("extensions")?.optBoolean("credProps") == true)
        }
    }
}

internal data class PasskeyAssertion(
    val rpId: String,
    val challenge: String,
    val allow: Set<String>,
) {
    companion object {
        fun parse(raw: String): PasskeyAssertion {
            val json = optionsJson(raw)
            val challenge = json.getString("challenge")
            decodeBase64Url(challenge, 16, 1024)
            return PasskeyAssertion(validatedRpId(json.getString("rpId")), challenge, json.credentialIds("allowCredentials"))
        }
    }
}

internal data class PasskeyClientData(val json: ByteArray, val hash: ByteArray) {
    companion object {
        fun make(type: String, challenge: String, origin: String, browserHash: ByteArray?): PasskeyClientData {
            if (origin.startsWith("https://")) {
                require(browserHash?.size == 32)
                // The privileged browser attaches its original clientDataJSON to the WebAuthn result.
                return PasskeyClientData("{}".toByteArray(), browserHash.copyOf())
            }
            require(origin.startsWith("android:apk-key-hash:") && browserHash == null)
            val json = JSONObject().put("type", type).put("challenge", challenge)
                .put("origin", origin).put("crossOrigin", false).toString().toByteArray(Charsets.UTF_8)
            return PasskeyClientData(json, sha256(json))
        }
    }
}

internal fun authenticatorData(
    rpId: String,
    credentialId: ByteArray? = null,
    publicKey: ECPublicKey? = null,
    syncable: Boolean = false,
): ByteArray {
    require((credentialId == null) == (publicKey == null))
    val out = ByteArrayOutputStream()
    out.write(sha256(rpId.toByteArray(Charsets.UTF_8)))
    // UP (0x01) + UV (0x04); syncable passkeys also set BE (0x08) + BS (0x10) per WebAuthn L3.
    // AT (0x40) is set when attested credential data is appended during registration.
    val baseFlags = if (syncable) 0x1D else 0x05
    out.write(if (publicKey == null) baseFlags else (baseFlags or 0x40))
    out.write(ByteArray(4))
    if (credentialId != null && publicKey != null) {
        require(credentialId.size == 32 && publicKey.params.curve.field.fieldSize == 256)
        out.write(ByteArray(16))
        out.write(byteArrayOf(0, credentialId.size.toByte()))
        out.write(credentialId)
        val x = publicKey.w.affineX.toByteArray().takeLast(32).toByteArray()
        val y = publicKey.w.affineY.toByteArray().takeLast(32).toByteArray()
        val cose = Cbor()
        cose.map(5).integer(1).integer(2).integer(3).integer(-7)
            .integer(-1).integer(1).integer(-2).bytes(ByteArray(32 - x.size) + x)
            .integer(-3).bytes(ByteArray(32 - y.size) + y)
        out.write(cose.result())
    }
    return out.toByteArray()
}

internal fun attestationObject(authData: ByteArray): ByteArray =
    Cbor().map(3).text("fmt").text("none").text("attStmt").map(0).text("authData").bytes(authData).result()

internal fun credentialJson(id: String, response: JSONObject, reportResidentKey: Boolean = false): JSONObject {
    val extensions = JSONObject()
    if (reportResidentKey) extensions.put("credProps", JSONObject().put("rk", true))
    return JSONObject().put("id", id).put("rawId", id).put("type", "public-key")
        .put("authenticatorAttachment", "platform").put("response", response)
        .put("clientExtensionResults", extensions)
}

internal fun registrationResponse(
    id: String,
    data: PasskeyClientData,
    auth: ByteArray,
    publicKey: ByteArray,
    reportResidentKey: Boolean,
    syncable: Boolean = false,
): String {
    val transports = JSONArray().put("internal")
    if (syncable) transports.put("hybrid")
    return credentialJson(id, JSONObject().put("clientDataJSON", base64Url(data.json))
        .put("attestationObject", base64Url(attestationObject(auth)))
        .put("authenticatorData", base64Url(auth))
        .put("publicKey", base64Url(publicKey)).put("publicKeyAlgorithm", -7)
        .put("transports", transports), reportResidentKey).toString()
}

internal fun assertionResponse(id: String, userHandle: String, data: PasskeyClientData, auth: ByteArray, signature: ByteArray) =
    credentialJson(id, JSONObject().put("clientDataJSON", base64Url(data.json))
        .put("authenticatorData", base64Url(auth)).put("signature", base64Url(signature))
        .put("userHandle", userHandle)).toString()

private class Cbor {
    private val out = ByteArrayOutputStream()
    private fun head(type: Int, size: Int) = apply {
        require(size in 0..65535)
        when {
            size < 24 -> out.write(type or size)
            size <= 255 -> { out.write(type or 24); out.write(size) }
            else -> { out.write(type or 25); out.write(size shr 8); out.write(size) }
        }
    }
    fun map(size: Int) = head(0xa0, size)
    fun integer(value: Int) = if (value >= 0) head(0, value) else head(0x20, -1 - value)
    fun bytes(value: ByteArray) = head(0x40, value.size).apply { out.write(value) }
    fun text(value: String) = value.toByteArray(Charsets.UTF_8).let { head(0x60, it.size).apply { out.write(it) } }
    fun result(): ByteArray = out.toByteArray()
}
