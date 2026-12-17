package com.cloudvault.app.crypto

import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.PublicKey

/**
 * Wire formats shared with the browser extension (extension/src/protocol-v2.js), byte for byte.
 * Key operations are passed in, so the same code runs with hardware keys on the phone and with
 * software keys in unit tests.
 */
object ProtocolV2 {
    data class PhoneKey(val id: String, val signPub: String, val ecdhPub: String, val label: String = "") {
        fun toJson(): JSONObject = JSONObject().put("id", id).put("signPub", signPub).put("ecdhPub", ecdhPub).put("label", label)

        companion object {
            fun fromJson(o: JSONObject) = PhoneKey(o.getString("id"), o.getString("signPub"), o.getString("ecdhPub"), o.optString("label"))
        }
    }

    data class Device(
        val id: String, val kind: String, val signPub: String, val ecdhPub: String, val label: String,
        val cert: String, val addedBy: String?, val status: String, val createdAt: Long,
    ) {
        val active get() = status == "active"

        companion object {
            fun fromJson(o: JSONObject) = Device(
                o.getString("id"), o.getString("kind"), o.getString("signPub"), o.getString("ecdhPub"),
                o.getString("label"), o.optString("cert"), o.optString("addedBy").ifEmpty { null }, o.getString("status"),
                o.optLong("createdAt"),
            )
        }
    }

    private fun utf8(s: String) = s.toByteArray(StandardCharsets.UTF_8)
    private fun str(b: ByteArray) = String(b, StandardCharsets.UTF_8)

    fun jsonB64u(o: JSONObject): String = VaultCrypto.toB64u(utf8(o.toString()))
    fun fromJsonB64u(s: String): JSONObject = JSONObject(str(VaultCrypto.fromB64u(s)))

    fun deviceIdOf(signPub: String): String = VaultCrypto.sha256B64u(VaultCrypto.fromB64u(signPub)).take(22)

    fun callTranscript(method: String, path: String, time: Long, nonce: String, bodyHash: String) =
        "cv1|api|$method|$path|$time|$nonce|$bodyHash"

    fun deviceCertTranscript(vaultId: String, kind: String, signPub: String, ecdhPub: String, label: String) =
        "cv2|device|$vaultId|$kind|$signPub|$ecdhPub|$label"

    fun phonesCanon(phones: List<PhoneKey>) = phones.joinToString(",") { "${it.id}:${it.signPub}:${it.ecdhPub}" }

    fun verifyCert(vaultId: String, signerSignPub: String, d: Device): Boolean = try {
        deviceIdOf(d.signPub) == d.id && VaultCrypto.verifyEcdsaRaw(
            VaultCrypto.importEcPublicSpki(VaultCrypto.fromB64u(signerSignPub)),
            VaultCrypto.fromB64u(d.cert),
            utf8(deviceCertTranscript(vaultId, d.kind, d.signPub, d.ecdhPub, d.label)),
        )
    } catch (_: Exception) {
        false
    }

    /**
     * Phones believed by this device: the ones it met in person, and every phone vouched for by a
     * believed phone. Vouching survives the voucher being removed later (a lost phone).
     */
    fun knownPhones(vaultId: String, roots: List<PhoneKey>, devices: List<Device>): Map<String, PhoneKey> {
        val known = LinkedHashMap<String, PhoneKey>()
        roots.forEach { known[it.id] = it }
        var grew = true
        while (grew) {
            grew = false
            for (d in devices) {
                if (d.kind != "phone" || d.id in known || d.cert.isEmpty()) continue
                val signer = known[d.addedBy] ?: continue
                if (verifyCert(vaultId, signer.signPub, d)) {
                    known[d.id] = PhoneKey(d.id, d.signPub, d.ecdhPub, d.label)
                    grew = true
                }
            }
        }
        return known
    }

    /** Active, believed phones: who may answer a browser and whom a new phone should trust. */
    fun trustedPhones(vaultId: String, roots: List<PhoneKey>, devices: List<Device>): List<PhoneKey> {
        val byId = devices.associateBy { it.id }
        return knownPhones(vaultId, roots, devices).values.filter { p ->
            val d = byId[p.id]
            d != null && d.active && d.signPub == p.signPub
        }
    }

    /** A browser is believed if a believed phone signed its certificate. */
    fun isTrustedBrowser(vaultId: String, known: Map<String, PhoneKey>, d: Device): Boolean {
        val signer = known[d.addedBy] ?: return false
        return d.kind == "browser" && d.active && verifyCert(vaultId, signer.signPub, d)
    }

    // ---------------------------------------------------------------- QR codes

    data class PairQr(val pairId: String, val fp: String, val secret: ByteArray)
    data class FillQr(val id: String, val hash: String)

    private val pairRe = Regex("^cv(pair:2|link:1)\\|([0-9a-f]{32})\\|([A-Za-z0-9_-]{43})\\|([A-Za-z0-9_-]{43})$")

    /** Browser pairing code (from the extension). */
    fun parsePairQr(text: String): PairQr? = pairRe.matchEntire(text)?.takeIf { it.groupValues[1] == "pair:2" }
        ?.let { PairQr(it.groupValues[2], it.groupValues[3], VaultCrypto.fromB64u(it.groupValues[4])) }

    /** Phone linking code (shown by the new phone). */
    fun parseLinkQr(text: String): PairQr? = pairRe.matchEntire(text)?.takeIf { it.groupValues[1] == "link:1" }
        ?.let { PairQr(it.groupValues[2], it.groupValues[3], VaultCrypto.fromB64u(it.groupValues[4])) }

    fun linkQrText(pairId: String, fp: String, secret: ByteArray) = "cvlink:1|$pairId|$fp|${VaultCrypto.toB64u(secret)}"

    fun parseFillQr(text: String): FillQr? =
        Regex("^cvfill:2\\|([0-9a-f]{32})\\|([A-Za-z0-9_-]{43})$").matchEntire(text)?.let { FillQr(it.groupValues[1], it.groupValues[2]) }

    fun pairMac(secret: ByteArray, pairId: String, fp: String, vaultId: String, phones: List<PhoneKey>): ByteArray =
        VaultCrypto.hmacSha256(secret, utf8("cv2|pair|$pairId|$fp|$vaultId|${phonesCanon(phones)}"))

    fun linkMac(secret: ByteArray, pairId: String, fp: String, vaultId: String, keyVersion: Int, phones: List<PhoneKey>, ct: ByteArray): ByteArray =
        VaultCrypto.hmacSha256(secret, utf8("cv2|link|$pairId|$fp|$vaultId|$keyVersion|${phonesCanon(phones)}|${VaultCrypto.toB64u(ct)}"))

    // ---------------------------------------------------------------- requests

    class OpenedRequest(
        val id: String, val kind: String, val from: String, val hash: String,
        val payload: JSONObject, val shared: ByteArray, val expiresAt: Long = 0L,
    )

    /**
     * Checks the browser's signature and the QR hash, then opens the envelope with this phone's key.
     * @param agree ECDH with this phone's private key (hardware on the phone)
     */
    fun openRequest(body: String, expectHash: String, phoneId: String, browserSignPub: String, agree: (PublicKey) -> ByteArray): OpenedRequest {
        val outer = fromJsonB64u(body)
        val inner = outer.getString("p")
        val hash = VaultCrypto.sha256B64u(utf8(inner))
        if (hash != expectHash) throw SecurityException("QR request hash mismatch!")
        val sigOk = VaultCrypto.verifyEcdsaRaw(
            VaultCrypto.importEcPublicSpki(VaultCrypto.fromB64u(browserSignPub)),
            VaultCrypto.fromB64u(outer.getString("s")),
            utf8(inner),
        )
        if (!sigOk) throw SecurityException("Request signature verification FAILED!")
        val r = JSONObject(inner)
        val id = r.getString("id")
        val kind = r.getString("kind")
        val shared = agree(VaultCrypto.importEcPublicSpki(VaultCrypto.fromB64u(r.getString("eph"))))
        val wrapped = VaultCrypto.fromB64u(r.getJSONObject("wraps").optString(phoneId).ifEmpty { throw SecurityException("Request not for this phone") })
        val wrapKey = VaultCrypto.hkdfSha256(shared, utf8(id), "cv2|req-wrap|$phoneId", 32)
        val k = try {
            VaultCrypto.aesGcmDecrypt(wrapKey, wrapped.copyOfRange(0, 12), wrapped.copyOfRange(12, wrapped.size), "cv2|req|$id|$phoneId")
        } finally {
            wrapKey.fill(0)
        }
        val payload = try {
            VaultCrypto.unpadFrame(
                VaultCrypto.aesGcmDecrypt(k, VaultCrypto.fromB64u(r.getString("nonce")), VaultCrypto.fromB64u(r.getString("ct")), "cv2|req|$id|$kind")
            )
        } finally {
            k.fill(0)
        }
        return OpenedRequest(id, kind, r.getString("from"), hash, JSONObject(str(payload)), shared, r.optLong("expiresAt", 0L))
    }

    fun sealResponse(req: OpenedRequest, phoneId: String, sign: (ByteArray) -> ByteArray, payload: JSONObject): String {
        val key = VaultCrypto.hkdfSha256(req.shared, utf8(req.id), "cv2|resp|${req.hash}", 32)
        val sealed = try {
            VaultCrypto.aesGcmEncrypt(key, VaultCrypto.padFrame(utf8(payload.toString())), "cv2|resp|${req.id}|${req.hash}")
        } finally {
            key.fill(0)
        }
        val sig = sign(utf8("cv2|respsig|${req.id}|${req.hash}|${VaultCrypto.sha256B64u(sealed.ciphertext)}"))
        return jsonB64u(
            JSONObject().put("phone", phoneId).put("nonce", VaultCrypto.toB64u(sealed.nonce))
                .put("ct", VaultCrypto.toB64u(sealed.ciphertext)).put("sig", VaultCrypto.toB64u(sig))
        )
    }

    // ---------------------------------------------------------------- ways back into the vault

    /** A recovery secret (passkey PRF output or the written key) gives a wrapping key and a proof. */
    class RecoverySecret(val wrapKey: ByteArray, val proof: ByteArray) {
        val proofHash get() = VaultCrypto.sha256B64u(proof)
        fun wipe() {
            wrapKey.fill(0)
            proof.fill(0)
        }
    }

    fun recoverySecret(secret: ByteArray, salt: String) = RecoverySecret(
        VaultCrypto.hkdfSha256(secret, utf8(salt), "wrap", 32),
        VaultCrypto.hkdfSha256(secret, utf8(salt), "proof", 32),
    )

    const val PASSKEY_SALT = "cloud-vault:passkey:v2"
    const val CODE_SALT = "cloud-vault:recovery:v2"

    private fun keyAad(vaultId: String, name: String, keyVersion: Int) = "cv2|key|$vaultId|$name|$keyVersion"

    /** Blob data of a wrapped vault key ("k:passkey:..." or "k:code:..."). */
    fun wrapVaultKey(vaultId: String, name: String, type: String, keyVersion: Int, vk: ByteArray, s: RecoverySecret, credentialId: String?): String {
        val w = VaultCrypto.aesGcmEncrypt(s.wrapKey, vk, keyAad(vaultId, name, keyVersion))
        return jsonB64u(
            JSONObject().put("v", 2).put("type", type).put("keyVersion", keyVersion)
                .put("credentialId", credentialId ?: JSONObject.NULL)
                .put("nonce", VaultCrypto.toB64u(w.nonce)).put("ct", VaultCrypto.toB64u(w.ciphertext))
        )
    }

    class KeyInfo(val type: String, val keyVersion: Int, val credentialId: String?)

    fun keyInfo(data: String): KeyInfo? = runCatching {
        val o = fromJsonB64u(data)
        KeyInfo(o.getString("type"), o.getInt("keyVersion"), o.optString("credentialId").takeIf { it.isNotEmpty() && it != "null" })
    }.getOrNull()

    fun unwrapVaultKey(vaultId: String, name: String, data: String, s: RecoverySecret): Pair<ByteArray, Int> {
        val o = fromJsonB64u(data)
        val version = o.getInt("keyVersion")
        val vk = VaultCrypto.aesGcmDecrypt(s.wrapKey, VaultCrypto.fromB64u(o.getString("nonce")), VaultCrypto.fromB64u(o.getString("ct")), keyAad(vaultId, name, version))
        return vk to version
    }

    fun phonesJson(phones: List<PhoneKey>) = JSONArray(phones.map { it.toJson() })
    fun phonesFrom(a: JSONArray) = List(a.length()) { PhoneKey.fromJson(a.getJSONObject(it)) }
}
