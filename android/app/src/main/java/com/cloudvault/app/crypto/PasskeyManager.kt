package com.cloudvault.app.crypto

import android.app.Activity
import android.util.Log
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import kotlinx.coroutines.delay
import org.json.JSONArray
import org.json.JSONObject

/** A passkey that has just been used, with the wrapping key derived from its PRF output. */
/** A passkey that has just been used: its id and the secrets derived from its PRF output. */
class UnlockedPasskey(val credentialId: String, val secret: ProtocolV2.RecoverySecret) {
    fun wipe() = secret.wipe()
}

class PasskeyException(val kind: Kind, cause: Throwable? = null) : Exception(kind.name, cause) {
    enum class Kind {
        /** assetlinks.json is missing on the project's Firebase Hosting domain, or names another certificate. */
        DOMAIN_NOT_LINKED,
        /** The phone or the chosen password manager has no PRF support. */
        UNSUPPORTED,
        /** The passkey lives on this phone only: it would be lost together with the phone. */
        NOT_SYNCED,
        /** This phone's Google account does not hold the vault's passkey. */
        NOT_FOUND,
    }
}

/**
 * Brings the Vault Key to a new phone without anything to write down.
 *
 * A passkey synced (end-to-end encrypted) by the password manager gives the same secret 32 bytes for the
 * same input on every phone it reaches: the WebAuthn PRF extension. A key derived from them wraps VK in
 * the cloud. Neither the server nor Google sees the PRF output. The passkey is not a login here, so no
 * server checks its signature.
 */
class PasskeyManager(private val activity: Activity, private val serverOf: () -> String?) {

    private companion object { const val TAG = "CloudVault" }

    private val manager = CredentialManager.create(activity)
    // The passkey belongs to the server's domain, which serves assetlinks.json for this app
    private val rpId get() = java.net.URL(serverOf() ?: error("No server")).host

    // Part of the protocol: changing it makes every stored vault unrecoverable by passkey.
    private val prfInput = VaultCrypto.toB64u(VaultCrypto.sha256(VaultCrypto.utf8("cloud-vault:prf:v1")))
    private fun prf() = JSONObject().put("prf", JSONObject().put("eval", JSONObject().put("first", prfInput)))
    private fun random(n: Int) = VaultCrypto.toB64u(VaultCrypto.randomBytes(n))

    /** Creates a passkey and immediately uses it, so the vault never relies on one that does not work. */
    suspend fun create(label: String): UnlockedPasskey {
        // Unique user.name too: Google Password Manager may replace/hide an existing passkey with the same (rpId, user.name)
        val suffix = VaultCrypto.toHex(VaultCrypto.randomBytes(3)).uppercase()
        val uniqueName = "$label #$suffix"
        val json = JSONObject()
            .put("challenge", random(32))
            .put("rp", JSONObject().put("id", rpId).put("name", "خزنتي"))
            .put("user", JSONObject().put("id", random(16)).put("name", uniqueName).put("displayName", uniqueName))
            .put("pubKeyCredParams", JSONArray(listOf(-7, -257).map { JSONObject().put("type", "public-key").put("alg", it) }))
            .put("authenticatorSelection", JSONObject()
                .put("authenticatorAttachment", "platform")
                .put("residentKey", "required")
                .put("requireResidentKey", true)
                .put("userVerification", "required"))
            .put("attestation", "none")
            .put("timeout", 120_000)
            .put("extensions", prf())
        val response = try {
            manager.createCredential(
                activity,
                // "Immediately available" = this phone only. Otherwise Android offers NFC/USB keys and other devices.
                CreatePublicKeyCredentialRequest(json.toString(), preferImmediatelyAvailableCredentials = true))
        } catch (e: CreateCredentialCancellationException) {
            throw e
        } catch (e: CreateCredentialException) {
            throw explain(e, PasskeyException.Kind.UNSUPPORTED)
        }
        val created = JSONObject((response as CreatePublicKeyCredentialResponse).registrationResponseJson)
        val id = created.getString("id")
        // A new passkey can take a moment before the password manager offers it
        repeat(3) {
            delay(1200)
            try {
                return use(listOf(id))
            } catch (e: PasskeyException) {
                if (e.kind != PasskeyException.Kind.NOT_FOUND) throw e
            }
        }
        return unlock(created) // some password managers already answer at creation
    }

    /** Asks for one of the given passkeys and derives the wrapping key from it. */
    suspend fun use(credentialIds: List<String>): UnlockedPasskey {
        val json = JSONObject()
            .put("challenge", random(32))
            .put("rpId", rpId)
            .apply {
                if (credentialIds.isNotEmpty()) {
                    put("allowCredentials", JSONArray(credentialIds.map { JSONObject().put("type", "public-key").put("id", it) }))
                }
            }
            .put("userVerification", "required")
            .put("timeout", 120_000)
            .put("extensions", prf())
        Log.i(TAG, "passkey use rpId=$rpId ids=${credentialIds.size}")
        val credential = try {
            manager.getCredential(
                activity, GetCredentialRequest(
                    listOf(GetPublicKeyCredentialOption(json.toString())),
                    preferImmediatelyAvailableCredentials = true,
                )
            ).credential
        } catch (e: GetCredentialCancellationException) {
            Log.i(TAG, "passkey use cancelled: ${e.message}")
            throw e
        } catch (e: NoCredentialException) {
            Log.w(TAG, "no passkey on this phone: ${e.message}")
            throw PasskeyException(PasskeyException.Kind.NOT_FOUND, e)
        } catch (e: GetCredentialException) {
            throw explain(e, PasskeyException.Kind.NOT_FOUND)
        }
        val o = JSONObject((credential as PublicKeyCredential).authenticationResponseJson)
        if (credentialIds.isNotEmpty() && o.getString("id") !in credentialIds) throw PasskeyException(PasskeyException.Kind.NOT_FOUND)
        return unlock(o)
    }

    /** Checks that the passkey is synced and turns its PRF output into the wrapping key. */
    private fun unlock(o: JSONObject): UnlockedPasskey {
        val id = o.getString("id")

        // Authenticator data: 32 bytes RP hash, then flags. 0x08 = may be synced, 0x10 = is synced.
        val data = o.getJSONObject("response").optString("authenticatorData")
        if (data.isEmpty()) throw PasskeyException(PasskeyException.Kind.UNSUPPORTED)
        val flags = VaultCrypto.fromB64u(data.trimEnd('='))[32].toInt()
        Log.i(TAG, "passkey id=${id.take(12)} flags=${flags and 0xff} prf=${o.optJSONObject("clientExtensionResults")?.has("prf")}")
        if (flags and 0x18 != 0x18) throw PasskeyException(PasskeyException.Kind.NOT_SYNCED)

        val output = o.optJSONObject("clientExtensionResults")?.optJSONObject("prf")
            ?.optJSONObject("results")?.optString("first").orEmpty()
        val secret = if (output.isEmpty()) ByteArray(0) else VaultCrypto.fromB64u(output.trimEnd('='))
        if (secret.size != 32) throw PasskeyException(PasskeyException.Kind.UNSUPPORTED)
        try {
            return UnlockedPasskey(id, ProtocolV2.recoverySecret(secret, ProtocolV2.PASSKEY_SALT))
        } finally {
            secret.fill(0)
        }
    }

    private fun explain(e: Exception, otherwise: PasskeyException.Kind): PasskeyException {
        Log.w(TAG, "passkey step failed: ${e.javaClass.simpleName}: ${e.message}") // no secrets in these
        val text = "${e.javaClass.simpleName} ${e.message}"
        val domain = listOf("RP ID", "rpId", "validated", "SecurityError", "asset").any { text.contains(it, ignoreCase = true) }
        return PasskeyException(if (domain) PasskeyException.Kind.DOMAIN_NOT_LINKED else otherwise, e)
    }
}
