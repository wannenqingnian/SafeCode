package com.safecode.safecode.passkey

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

class PasskeyProtocolTest {
    private val challenge = base64Url(ByteArray(32) { 5 })
    private val userHandle = base64Url(ByteArray(16) { 3 })
    private val credentialId = ByteArray(32) { 2 }
    private val id = base64Url(credentialId)
    private val rpId = "example.com"
    private val browserOrigin = "https://accounts.example.com"

    @Test
    fun verifiesHttpsOriginsAndRejectsPublicSuffixesIncludingPrivateRegistries() {
        assertEquals(rpId, validatedRpId("EXAMPLE.COM"))
        assertEquals(browserOrigin, verifiedWebOrigin(browserOrigin, rpId))
        assertEquals("https://accounts.example.com:8443", verifiedWebOrigin("https://accounts.example.com:8443", rpId))
        for (invalid in listOf("github.io", "co.uk", "127.0.0.1", "example.com.")) {
            assertThrows(IllegalArgumentException::class.java) { validatedRpId(invalid) }
        }
        for (invalid in listOf("https://other-example.com", "https://example.com.example.net",
            "http://example.com", "https://alice@example.com", "https://example.com/?other")) {
            assertThrows(IllegalArgumentException::class.java) { verifiedWebOrigin(invalid, rpId) }
        }
    }

    @Test
    fun validatesAlgorithmAndAllowAndExcludeCredentialLists() {
        val descriptor = JSONObject().put("type", "public-key").put("id", id)
        val request = JSONObject().put("challenge", challenge)
            .put("rp", JSONObject().put("id", rpId))
            .put("user", JSONObject().put("id", userHandle).put("name", "fixture-user"))
            .put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key").put("alg", -7)))
            .put("excludeCredentials", JSONArray().put(descriptor))
        assertEquals(setOf(id), PasskeyCreation.parse(request.toString()).exclude)
        request.put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key").put("alg", -257)))
        assertThrows(IllegalArgumentException::class.java) { PasskeyCreation.parse(request.toString()) }

        val get = JSONObject().put("rpId", rpId).put("challenge", challenge)
            .put("allowCredentials", JSONArray().put(descriptor))
        assertEquals(setOf(id), PasskeyAssertion.parse(get.toString()).allow)
        get.remove("allowCredentials")
        assertTrue(PasskeyAssertion.parse(get.toString()).allow.isEmpty())
    }

    @Test
    fun encodesRegistrationFlagsAndSignsTheRpBoundAuthenticatorDataAndChallenge() {
        val keys = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val registration = authenticatorData(rpId, credentialId, keys.public as ECPublicKey)
        val hash = sha256(rpId.toByteArray())
        assertArrayEquals(hash, registration.copyOfRange(0, 32))
        assertEquals(0x45, registration[32].toInt())
        assertArrayEquals(ByteArray(20), registration.copyOfRange(33, 53))
        assertEquals(32, registration[54].toInt())
        assertArrayEquals(credentialId, registration.copyOfRange(55, 87))
        val browserHash = sha256("fixture browser client data".toByteArray())
        val client = PasskeyClientData.make("webauthn.create", challenge, browserOrigin, browserHash)
        assertArrayEquals(browserHash, client.hash)
        assertEquals("{}", String(client.json))
        val response = JSONObject(registrationResponse(id, client, registration, keys.public.encoded, true))
        assertEquals(id, response.getString("id"))
        assertTrue(response.getJSONObject("clientExtensionResults").getJSONObject("credProps").getBoolean("rk"))
        assertEquals(-7, response.getJSONObject("response").getInt("publicKeyAlgorithm"))

        val native = PasskeyClientData.make("webauthn.get", challenge,
            "android:apk-key-hash:${base64Url(ByteArray(32) { 4 })}", null)
        assertEquals(challenge, JSONObject(String(native.json)).getString("challenge"))
        val auth = authenticatorData(rpId)
        assertEquals(37, auth.size)
        assertEquals(0x05, auth[32].toInt())
        val signature = Signature.getInstance("SHA256withECDSA").apply {
            initSign(keys.private)
            update(auth)
            update(native.hash)
        }.sign()
        fun verifies(data: ByteArray, clientHash: ByteArray): Boolean =
            Signature.getInstance("SHA256withECDSA").apply {
                initVerify(keys.public)
                update(data)
                update(clientHash)
            }.verify(signature)
        assertTrue(verifies(auth, native.hash))
        assertFalse(verifies(authenticatorData("another.example"), native.hash))
        assertFalse(verifies(auth, ByteArray(32)))
    }

    @Test
    fun syncablePasskeySetsBackupFlagsAndSignsIdenticallyAfterPkcs8MigrationToNewDevice() {
        // Device A: generates exportable P-256 keypair and creates syncable passkey
        val (credId, deviceAKeys) = PasskeyStore.generateSyncableKey()
        val credBytes = decodeBase64Url(credId, 32, 32)
        val regAuthData = authenticatorData(rpId, credBytes, deviceAKeys.public as ECPublicKey, syncable = true)
        // UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) | AT(0x40) = 0x5D
        assertEquals(0x5D, regAuthData[32].toInt())
        val browserHash = sha256("syncable passkey create".toByteArray())
        val createClient = PasskeyClientData.make("webauthn.create", challenge, browserOrigin, browserHash)
        val regJson = JSONObject(registrationResponse(credId, createClient, regAuthData, deviceAKeys.public.encoded, true, syncable = true))
        val transports = regJson.getJSONObject("response").getJSONArray("transports")
        assertEquals("internal", transports.getString(0))
        assertEquals("hybrid", transports.getString(1))

        // Export PKCS#8 into E2EE vault -> sync to Device B -> reconstruct private key
        val pkcs8Encoded = base64Url(deviceAKeys.private.encoded)
        val deviceBPrivateKey = PasskeyStore.decodeEcPrivateKey(decodeBase64Url(pkcs8Encoded, 64, 190))

        // Device B: asserts with BE=1, BS=1 (0x1D) and signs using migrated private key
        val assertAuthData = authenticatorData(rpId, syncable = true)
        assertEquals(0x1D, assertAuthData[32].toInt())
        val assertClient = PasskeyClientData.make("webauthn.get", challenge, browserOrigin, sha256("device B login".toByteArray()))
        val deviceBSignature = Signature.getInstance("SHA256withECDSA").apply {
            initSign(deviceBPrivateKey)
            update(assertAuthData)
            update(assertClient.hash)
        }.sign()

        // Relying party verifies Device B's signature using Device A's originally registered public key
        val verified = Signature.getInstance("SHA256withECDSA").apply {
            initVerify(deviceAKeys.public)
            update(assertAuthData)
            update(assertClient.hash)
        }.verify(deviceBSignature)
        assertTrue(verified)
    }
}
