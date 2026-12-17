package com.cloudvault.app.data

import android.os.Build
import com.cloudvault.app.crypto.HardwareKeystoreManager
import com.cloudvault.app.crypto.ProtocolV2
import com.cloudvault.app.crypto.ProtocolV2.PhoneKey
import com.cloudvault.app.crypto.UnlockedPasskey
import com.cloudvault.app.crypto.VaultCrypto
import kotlinx.coroutines.delay
import org.json.JSONArray
import org.json.JSONObject

/** A device that showed its code, checked but not trusted until the user confirms. */
class PendingDevice(
    val kind: String, val qr: ProtocolV2.PairQr, val signPub: String, val ecdhPub: String, val label: String,
)

/** The waiting side of linking a new phone: its code and the secret only that code carries. */
class LinkSession(val pairId: String, val fp: String, val secret: ByteArray, val qrText: String, val expiresAt: Long)

/**
 * Everything the phone does with the server. The server keeps ciphertext only; this class holds the
 * Vault Key (VK) for the length of one call at most, and every key operation of the phone itself
 * happens in hardware (HardwareKeystoreManager).
 */
class VaultService(
    private val keystore: HardwareKeystoreManager,
    private val store: LocalTrustStore,
) {
    private val api = ApiClient({ store.getServer() }, { keystore.signWithPhoneKey(it) })

    companion object {
        private const val CHUNK = 40 // safe for Cloudflare D1 batch limits (~81 statements/batch)
        private const val FETCH_CHUNK = 80 // safe for Cloudflare D1 100 bound SQL variables limit
        private const val MAX_ACCOUNTS_PER_SITE = 20
        private val ZERO_CERT = VaultCrypto.toB64u(ByteArray(64)) // vouched for by nobody: first or recovered phone
    }

    // ---------------------------------------------------------------- identity

    private val signPub get() = VaultCrypto.toB64u(keystore.getPhoneSignPublicSpki())
    private val ecdhPub get() = VaultCrypto.toB64u(keystore.getPhoneEcdhPublicSpki())
    private val myId get() = ProtocolV2.deviceIdOf(signPub)
    private fun me(label: String = phoneLabel()) = PhoneKey(myId, signPub, ecdhPub, label)
    fun phoneLabel(): String = "${Build.MANUFACTURER.replaceFirstChar { it.uppercase() }} ${Build.MODEL}".take(80)
    private fun vaultId() = store.getVaultId() ?: error("No vault on this phone")
    private suspend fun call(method: String, path: String, body: JSONObject? = null) =
        api.call(method, path, body, deviceId = store.getDeviceId() ?: error("No vault on this phone"))

    fun server(): String? = store.getServer()

    suspend fun setServer(raw: String) {
        val url = normalizeServerUrl(raw) ?: throw IllegalArgumentException("Invalid server address")
        val info = api.call("GET", "/v1/info", server = url)
        require(info.optString("service") == "cloud-vault") { "Invalid server address" }
        store.setServer(url)
    }

    /** Checks before creating a passkey whether this personal server already has a vault. */
    suspend fun serverAlreadySetUp(): Boolean = runCatching {
        val info = api.call("GET", "/v1/info")
        !info.optBoolean("open", true) && info.optBoolean("hasVault", false)
    }.getOrDefault(false)

    // ---------------------------------------------------------------- encrypted storage

    private fun encIndex(key: ByteArray, m: ManifestIndex): String {
        val e = VaultCrypto.aesGcmEncrypt(key, VaultCrypto.padFrame(VaultCrypto.utf8(m.toJson())), VaultCrypto.manifestAad(vaultId(), 0, m.globalRev))
        return VaultCrypto.toB64u(e.nonce + e.ciphertext)
    }

    private fun encEntry(key: ByteArray, e: VaultEntry): String {
        val enc = VaultCrypto.encryptVaultEntryJson(key, vaultId(), e.entryId, e.revision, e.toJson())
        return VaultCrypto.toB64u(enc.nonce + enc.ciphertext)
    }

    private fun split(data: String): Pair<ByteArray, ByteArray> = VaultCrypto.fromB64u(data).let { it.copyOfRange(0, 12) to it.copyOfRange(12, it.size) }

    private fun write(name: String, expectRev: Int, data: String, proofHash: String? = null) =
        JSONObject().put("name", name).put("expectRev", expectRev).put("rev", expectRev + 1).put("data", data)
            .apply { if (proofHash != null) put("proofHash", proofHash) }

    private suspend fun commit(writes: List<JSONObject>, deletes: List<String> = emptyList()) {
        call("POST", "/v1/blobs/commit", JSONObject().put("writes", JSONArray(writes)).put("deletes", JSONArray(deletes)))
    }

    private suspend fun getBlobs(names: List<String>): Map<String, JSONObject> =
        names.chunked(FETCH_CHUNK).flatMap { part ->
            val r = call("GET", "/v1/blobs?names=${part.joinToString(",")}").getJSONArray("blobs")
            List(r.length()) { r.getJSONObject(it) }
        }.associateBy { it.getString("name") }

    private fun decIndex(key: ByteArray, data: String, rev: Int, vId: String): ManifestIndex {
        val (nonce, ct) = split(data)
        val m = ManifestIndex.fromJson(
            String(VaultCrypto.unpadFrame(VaultCrypto.aesGcmDecrypt(key, nonce, ct, VaultCrypto.manifestAad(vId, 0, rev))), Charsets.UTF_8)
        )
        require(m.globalRev == rev) { "Manifest inner revision mismatch" }
        return m
    }

    /** The decrypted index. A missing index or one older than seen before is an error, never "empty". */
    suspend fun loadIndex(vk: ByteArray): ManifestIndex {
        val blob = getBlobs(listOf("index"))["index"] ?: error("The vault index is missing on the server.")
        val rev = blob.getInt("rev")
        if (rev < store.getLastSeenGlobalRev()) throw SecurityException("ROLLBACK DETECTED: index $rev < ${store.getLastSeenGlobalRev()}")
        val sub = VaultCrypto.deriveVaultSubkeys(vk)
        try {
            val m = decIndex(sub.manifestKey, blob.getString("data"), rev, vaultId())
            store.setLastSeenGlobalRev(rev)
            return m
        } finally {
            sub.zeroize()
        }
    }

    private suspend fun loadEntries(vk: ByteArray, items: List<ManifestItem>): List<VaultEntry> {
        if (items.isEmpty()) return emptyList()
        val blobs = getBlobs(items.map { "e:${it.entryId}" })
        val sub = VaultCrypto.deriveVaultSubkeys(vk)
        try {
            return items.map { item ->
                val b = blobs["e:${item.entryId}"] ?: error("Entry not found")
                val rev = b.getInt("rev")
                if (rev != item.revision) throw SecurityException("ROLLBACK DETECTED: entry revision $rev, index expects ${item.revision}")
                val (nonce, ct) = split(b.getString("data"))
                VaultEntry.fromJson(item.entryId, rev, VaultCrypto.decryptVaultEntryJson(sub.vaultKey, vaultId(), item.entryId, rev, nonce, ct))
            }
        } finally {
            sub.zeroize()
        }
    }

    /**
     * Adds logins (one saved login, or a whole CSV). Same site + username replaces the password,
     * identical ones are left alone. New records go first: until the index names them they are invisible.
     */
    private suspend fun storeLogins(vk: ByteArray, incoming: List<VaultEntry>): Int {
        var index = loadIndex(vk)
        val known = HashMap<Pair<String, String>, ManifestItem>()
        index.items.filter { it.trashedAt == null }.forEach { item -> item.origins.forEach { known[it to item.username] = item } }
        val matched = incoming.mapNotNull { known[it.origins[0] to it.username] }.distinctBy { it.entryId }
        val stored = loadEntries(vk, matched).associateBy { it.entryId }
        val now = System.currentTimeMillis()
        val added = ArrayList<VaultEntry>()
        val updated = LinkedHashMap<String, VaultEntry>()
        for (login in incoming) {
            val old = known[login.origins[0] to login.username]
            if (old == null) {
                added += login.copy(revision = 1, updatedAt = now)
                continue
            }
            val cur = updated[old.entryId] ?: stored.getValue(old.entryId)
            if (cur.password != login.password) {
                updated[old.entryId] = cur.copy(password = login.password, notes = login.notes.ifBlank { cur.notes }, revision = stored.getValue(old.entryId).revision + 1, updatedAt = now)
            }
        }
        if (added.isEmpty() && updated.isEmpty()) return 0
        val sub = VaultCrypto.deriveVaultSubkeys(vk)
        try {
            added.chunked(CHUNK).forEach { part -> commit(part.map { write("e:${it.entryId}", 0, encEntry(sub.vaultKey, it)) }) }
            val groups = updated.values.toList().chunked(CHUNK).ifEmpty { listOf(emptyList()) }
            groups.forEachIndexed { i, group ->
                val touched = group + if (i == 0) added else emptyList()
                val ids = touched.map { it.entryId }.toSet()
                val next = ManifestIndex(index.globalRev + 1, index.items.filterNot { it.entryId in ids } + touched.map { it.toItem() })
                commit(group.map { write("e:${it.entryId}", it.revision - 1, encEntry(sub.vaultKey, it)) } + write("index", index.globalRev, encIndex(sub.manifestKey, next)))
                store.setLastSeenGlobalRev(next.globalRev)
                index = next
            }
        } finally {
            sub.zeroize()
        }
        return added.size + updated.size
    }

    // ---------------------------------------------------------------- creating a vault

    /** The cloud side of a new vault: this phone, an empty index and the ways back in. */
    suspend fun createVault(vk: ByteArray, code: ByteArray?, passkey: UnlockedPasskey?, setupToken: String = "") {
        require(code != null || passkey != null) { "A vault needs a way back" }
        if (store.getVaultId() == null) {
            val phone = me().toJson().put("cert", ZERO_CERT)
            phone.remove("id")
            val payload = JSONObject().put("phone", phone)
            if (setupToken.isNotBlank()) payload.put("setupToken", setupToken.trim())
            val r = api.call("POST", "/v1/vaults", payload, deviceId = myId)
            store.join(r.getString("vaultId"), r.getString("deviceId"), listOf(me()))
        }
        val sub = VaultCrypto.deriveVaultSubkeys(vk)
        try {
            commit(listOf(write("index", 0, encIndex(sub.manifestKey, ManifestIndex(1, emptyList())))) + keyWrites(vk, 1, code, passkey))
        } finally {
            sub.zeroize()
        }
        store.setKeyVersion(1)
        store.resetLastSeenGlobalRev(1)
    }

    private fun keyWrites(vk: ByteArray, version: Int, code: ByteArray?, passkey: UnlockedPasskey?): List<JSONObject> {
        val out = ArrayList<JSONObject>()
        if (passkey != null) {
            val name = "k:passkey:${VaultCrypto.toHex(VaultCrypto.randomBytes(16))}"
            out += write(name, 0, ProtocolV2.wrapVaultKey(vaultId(), name, "passkey", version, vk, passkey.secret, passkey.credentialId), passkey.secret.proofHash)
        }
        if (code != null) {
            val s = ProtocolV2.recoverySecret(code, ProtocolV2.CODE_SALT)
            try {
                val name = "k:code:${VaultCrypto.toHex(VaultCrypto.randomBytes(16))}"
                out += write(name, 0, ProtocolV2.wrapVaultKey(vaultId(), name, "code", version, vk, s, null), s.proofHash)
            } finally {
                s.wipe()
            }
        }
        return out
    }

    class RecoveryState(val passkeyIds: List<String>, val hasCode: Boolean)

    /** Ways back into the current key of this vault. */
    suspend fun recoveryState(): RecoveryState {
        val blobs = call("GET", "/v1/keys").getJSONArray("blobs")
        val infos = List(blobs.length()) { ProtocolV2.keyInfo(blobs.getJSONObject(it).getString("data")) }
            .filterNotNull().filter { it.keyVersion == store.getKeyVersion() }
        return RecoveryState(infos.filter { it.type == "passkey" }.mapNotNull { it.credentialId }.distinct(), infos.any { it.type == "code" })
    }

    suspend fun addPasskey(vk: ByteArray, p: UnlockedPasskey) = commit(keyWrites(vk, store.getKeyVersion(), null, p))
    suspend fun addCode(vk: ByteArray, code: ByteArray) = commit(keyWrites(vk, store.getKeyVersion(), code, null))

    // ---------------------------------------------------------------- recovery on a new phone

    /**
     * Finds the vault with a proof only the passkey or the written key gives, unwraps the vault key,
     * and adds this phone. The caller then replaces the key (the old phone may be in other hands).
     */
    suspend fun recover(secret: ProtocolV2.RecoverySecret): Pair<ByteArray, Int> {
        val found = api.call("POST", "/v1/recovery/find", JSONObject().put("proof", VaultCrypto.toB64u(secret.proof)).put("withIndex", true))
        val vaultId = found.getString("vaultId")
        require(Regex("^[0-9a-f]{32}$").matches(vaultId)) { "Bad vault id" }
        val blobs = found.getJSONArray("blobs").let { a -> List(a.length()) { a.getJSONObject(it) } }
        val indexBlob = blobs.firstOrNull { it.getString("name") == "index" }
        // Multiple k:* blobs can share proof_hash after a key rotation with the same passkey:
        // sort by keyVersion descending and verify against the encrypted index when present.
        val keyBlobs = blobs
            .filter { it.getString("name").startsWith("k:") }
            .sortedByDescending { ProtocolV2.keyInfo(it.getString("data"))?.keyVersion ?: 0 }
        require(keyBlobs.isNotEmpty()) { "No recovery key blob returned" }
        var unwrapped: Pair<ByteArray, Int>? = null
        var lastError: Exception? = null
        for (kb in keyBlobs) {
            try {
                val (candVk, candVer) = ProtocolV2.unwrapVaultKey(vaultId, kb.getString("name"), kb.getString("data"), secret)
                if (indexBlob != null) {
                    val sub = VaultCrypto.deriveVaultSubkeys(candVk)
                    try {
                        decIndex(sub.manifestKey, indexBlob.getString("data"), indexBlob.getInt("rev"), vaultId)
                    } catch (e: Exception) {
                        candVk.fill(0)
                        lastError = e
                        continue
                    } finally {
                        sub.zeroize()
                    }
                }
                unwrapped = candVk to candVer
                break
            } catch (e: Exception) {
                lastError = e
            }
        }
        val (vk, version) = unwrapped ?: throw (lastError ?: IllegalStateException("Could not unwrap vault key"))
        if (store.getVaultId() != vaultId || store.getDeviceId() == null) {
            val phone = me().toJson().put("cert", ZERO_CERT)
            phone.remove("id")
            val deviceId = try {
                api.call("POST", "/v1/recovery/claim", JSONObject().put("proof", VaultCrypto.toB64u(secret.proof)).put("phone", phone), deviceId = myId)
                    .getString("deviceId")
            } catch (e: ApiException) {
                if (e.code != "device_exists") throw e
                myId // this phone's hardware key is already a device of the vault (app data was cleared)
            }
            store.join(vaultId, deviceId, listOf(me()))
            store.resetLastSeenGlobalRev(0)
        }
        store.setKeyVersion(version)
        return vk to version
    }

    fun codeSecret(code: String) = ProtocolV2.recoverySecret(VaultCrypto.decodeRecoveryKey(code), ProtocolV2.CODE_SALT)

    /**
     * New vault key: every record re-encrypted under a new id, the index switched in one commit, the
     * old records deleted, every other phone and browser removed. Ways back: the given ones only.
     */
    suspend fun rotate(oldVk: ByteArray, newVk: ByteArray, code: ByteArray?, passkey: UnlockedPasskey?): Int {
        require(code != null || passkey != null) { "A vault needs a way back" }
        val index = loadIndex(oldVk)
        val entries = loadEntries(oldVk, index.items)
        val keys = call("GET", "/v1/keys").getJSONArray("blobs")
        val version = 1 + maxOf(store.getKeyVersion(), (0 until keys.length()).maxOfOrNull { ProtocolV2.keyInfo(keys.getJSONObject(it).getString("data"))?.keyVersion ?: 0 } ?: 0)
        val fresh = entries.map { it.copy(entryId = VaultCrypto.toHex(VaultCrypto.randomBytes(16)), revision = 1) }
        val next = ManifestIndex(index.globalRev + 1, fresh.map { it.toItem() })
        val sub = VaultCrypto.deriveVaultSubkeys(newVk)
        try {
            fresh.chunked(CHUNK).forEach { part -> commit(part.map { write("e:${it.entryId}", 0, encEntry(sub.vaultKey, it)) }) }
            store.setKeyVersion(version) // keyWrites below use it
            commit(listOf(write("index", index.globalRev, encIndex(sub.manifestKey, next))) + keyWrites(newVk, version, code, passkey))
        } catch (e: Exception) {
            store.setKeyVersion(version - 1)
            throw e
        } finally {
            sub.zeroize()
        }
        store.setLastSeenGlobalRev(next.globalRev)
        // Clean-up: nothing points to the old records any more
        runCatching { entries.map { "e:${it.entryId}" }.chunked(CHUNK).forEach { commit(emptyList(), it) } }
        for (d in devices().filter { it.id != store.getDeviceId() }) runCatching { revoke(d.id) }
        store.join(vaultId(), store.getDeviceId()!!, listOf(me()))
        return version
    }

    // ---------------------------------------------------------------- devices

    suspend fun devices(): List<ProtocolV2.Device> {
        val a = call("GET", "/v1/devices").getJSONArray("devices")
        return List(a.length()) { ProtocolV2.Device.fromJson(a.getJSONObject(it)) }.filter { it.active }
    }

    private suspend fun allDevices(): List<ProtocolV2.Device> {
        val a = call("GET", "/v1/devices").getJSONArray("devices")
        return List(a.length()) { ProtocolV2.Device.fromJson(a.getJSONObject(it)) }
    }

    suspend fun revoke(id: String) = call("POST", "/v1/devices/$id/revoke")

    private fun cert(kind: String, d: PendingDevice) = VaultCrypto.toB64u(
        keystore.signWithPhoneKey(VaultCrypto.utf8(ProtocolV2.deviceCertTranscript(vaultId(), kind, d.signPub, d.ecdhPub, d.label)))
    )

    /** Reads the device waiting behind a scanned code and checks it is the one the code names. */
    private suspend fun inspect(kind: String, qr: ProtocolV2.PairQr): PendingDevice {
        val box = api.call("GET", "/v1/pairings/${qr.pairId}")
        val d = ProtocolV2.fromJsonB64u(box.getString("payload"))
        val signPub = d.getString("signPub")
        if (d.getString("kind") != kind) throw SecurityException("Wrong kind of code")
        if (VaultCrypto.sha256B64u(VaultCrypto.fromB64u(signPub)) != qr.fp) throw SecurityException("Extension public key fingerprint mismatch!")
        return PendingDevice(kind, qr, signPub, d.getString("ecdhPub"), d.getString("label").take(80))
    }

    suspend fun inspectComputer(qr: ProtocolV2.PairQr) = inspect("browser", qr)
    suspend fun inspectPhone(qr: ProtocolV2.PairQr) = inspect("phone", qr)

    private suspend fun trusted(): List<PhoneKey> = ProtocolV2.trustedPhones(vaultId(), store.getRoots(), allDevices())

    /** After the user confirmed: add the browser and tell it which phones to trust (authenticated by the code's secret). */
    suspend fun approveComputer(p: PendingDevice) {
        call("POST", "/v1/devices", JSONObject().put("kind", "browser").put("signPub", p.signPub).put("ecdhPub", p.ecdhPub).put("label", p.label).put("cert", cert("browser", p)))
        val phones = trusted().ifEmpty { listOf(me()) }
        val mac = ProtocolV2.pairMac(p.qr.secret, p.qr.pairId, p.qr.fp, vaultId(), phones)
        val answer = JSONObject().put("vaultId", vaultId()).put("phones", ProtocolV2.phonesJson(phones)).put("mac", VaultCrypto.toB64u(mac))
        call("POST", "/v1/pairings/${p.qr.pairId}/answer", JSONObject().put("answer", ProtocolV2.jsonB64u(answer)))
    }

    /** After the user confirmed: add the new phone and hand it the vault key, readable by that phone only. */
    suspend fun approvePhone(p: PendingDevice, vk: ByteArray) {
        val shared = keystore.agreeSharedSecretWithPhoneKey(VaultCrypto.importEcPublicSpki(VaultCrypto.fromB64u(p.ecdhPub)))
        val sealed = try {
            val key = VaultCrypto.hkdfSha256(shared, VaultCrypto.utf8(p.qr.pairId), "cv2|link", 32)
            try {
                VaultCrypto.aesGcmEncrypt(key, vk, "cv2|link|${p.qr.pairId}|${vaultId()}")
            } finally {
                key.fill(0)
            }
        } finally {
            shared.fill(0)
        }
        call("POST", "/v1/devices", JSONObject().put("kind", "phone").put("signPub", p.signPub).put("ecdhPub", p.ecdhPub).put("label", p.label).put("cert", cert("phone", p)))
        val phones = trusted().filter { it.signPub != p.signPub }.ifEmpty { listOf(me()) }
        val version = store.getKeyVersion()
        val mac = ProtocolV2.linkMac(p.qr.secret, p.qr.pairId, p.qr.fp, vaultId(), version, phones, sealed.ciphertext)
        val answer = JSONObject().put("vaultId", vaultId()).put("keyVersion", version).put("from", myId)
            .put("phones", ProtocolV2.phonesJson(phones)).put("nonce", VaultCrypto.toB64u(sealed.nonce))
            .put("ct", VaultCrypto.toB64u(sealed.ciphertext)).put("mac", VaultCrypto.toB64u(mac))
        call("POST", "/v1/pairings/${p.qr.pairId}/answer", JSONObject().put("answer", ProtocolV2.jsonB64u(answer)))
    }

    /** New phone: shows a code for a phone that already has the vault. */
    suspend fun startLink(): LinkSession {
        val pairId = VaultCrypto.toHex(VaultCrypto.randomBytes(16))
        val secret = VaultCrypto.randomBytes(32)
        val fp = VaultCrypto.sha256B64u(keystore.getPhoneSignPublicSpki())
        val payload = JSONObject().put("kind", "phone").put("signPub", signPub).put("ecdhPub", ecdhPub).put("label", phoneLabel())
        val r = api.call("PUT", "/v1/pairings/$pairId", JSONObject().put("payload", ProtocolV2.jsonB64u(payload)))
        return LinkSession(pairId, fp, secret, ProtocolV2.linkQrText(pairId, fp, secret), r.getLong("expiresAt"))
    }

    /** Waits for the other phone. Returns the vault key once it arrived and checked out, null on expiry. */
    suspend fun awaitLink(s: LinkSession): Pair<ByteArray, Int>? {
        while (System.currentTimeMillis() < s.expiresAt + 5_000) {
            val box = try {
                api.call("GET", "/v1/pairings/${s.pairId}?wait")
            } catch (e: ApiException) {
                if (e.status == 404) return null else throw e
            }
            val raw = box.optString("answer").takeIf { it.isNotEmpty() && it != "null" }
            if (raw == null) {
                delay(300)
                continue
            }
            val a = ProtocolV2.fromJsonB64u(raw)
            val vaultId = a.getString("vaultId")
            val version = a.getInt("keyVersion")
            val phones = ProtocolV2.phonesFrom(a.getJSONArray("phones"))
            val ct = VaultCrypto.fromB64u(a.getString("ct"))
            val mac = ProtocolV2.linkMac(s.secret, s.pairId, s.fp, vaultId, version, phones, ct)
            // Only the phone that scanned this screen knows the secret: the server cannot swap anything
            if (!VaultCrypto.constantTimeEqual(mac, VaultCrypto.fromB64u(a.getString("mac")))) throw SecurityException("Pairing HMAC verification failed!")
            val from = phones.firstOrNull { it.id == a.getString("from") } ?: throw SecurityException("Unknown phone")
            if (phones.any { ProtocolV2.deviceIdOf(it.signPub) != it.id }) throw SecurityException("Bad phone list")
            val shared = keystore.agreeSharedSecretWithPhoneKey(VaultCrypto.importEcPublicSpki(VaultCrypto.fromB64u(from.ecdhPub)))
            val vk = try {
                val key = VaultCrypto.hkdfSha256(shared, VaultCrypto.utf8(s.pairId), "cv2|link", 32)
                try {
                    VaultCrypto.aesGcmDecrypt(key, VaultCrypto.fromB64u(a.getString("nonce")), ct, "cv2|link|${s.pairId}|$vaultId")
                } finally {
                    key.fill(0)
                }
            } finally {
                shared.fill(0)
            }
            store.join(vaultId, myId, phones + me())
            store.setKeyVersion(version)
            store.resetLastSeenGlobalRev(0)
            return vk to version
        }
        return null
    }

    // ---------------------------------------------------------------- scanning a request

    /** What one scan did. Deliberately carries no site, username or password: the app shows none. */
    sealed interface ScanResult {
        data object Sent : ScanResult
        data object NoAccount : ScanResult
        data class Stored(val count: Int) : ScanResult
        data class Failed(val reason: String) : ScanResult
    }

    /**
     * Carries out a scanned request with the key released by the fingerprint. The browser must be one
     * a trusted phone added, the QR hash pins the exact signed request.
     */
    suspend fun handleScan(vk: ByteArray, qr: ProtocolV2.FillQr): ScanResult {
        val r = call("GET", "/v1/requests/${qr.id}")
        try {
            val all = allDevices()
            val known = ProtocolV2.knownPhones(vaultId(), store.getRoots(), all)
            val browser = all.firstOrNull { it.id == r.getString("fromDevice") }
            if (browser == null || !ProtocolV2.isTrustedBrowser(vaultId(), known, browser)) throw SecurityException("Request from a computer that is NOT in this phone's trusted list!")
            val req = ProtocolV2.openRequest(r.getString("body"), qr.hash, myId, browser.signPub) { keystore.agreeSharedSecretWithPhoneKey(it) }
            try {
                if (req.from != browser.id || req.kind != r.getString("kind")) throw SecurityException("Request hash mismatch")
                // Enforce the browser-signed expiry too so a rogue server cannot replay an expired request
                val graceMs = if (req.kind == "fill") 60_000L else 180_000L
                if (req.expiresAt > 0L && System.currentTimeMillis() > req.expiresAt + graceMs) {
                    throw SecurityException("Request expired")
                }
                return when (req.kind) {
                    "fill" -> answerFill(vk, req)
                    "save" -> ScanResult.Stored(storeLogins(vk, listOf(loginFrom(req.payload)))).also { answer(req.id, "stored") }
                    "import" -> {
                        val a = req.payload.getJSONArray("entries")
                        val logins = List(a.length()) { loginFrom(a.getJSONObject(it)) }.associateBy { it.origins[0] to it.username }.values.toList()
                        ScanResult.Stored(storeLogins(vk, logins)).also { answer(req.id, "stored") }
                    }
                    else -> throw SecurityException("Unknown request type")
                }
            } finally {
                req.shared.fill(0)
            }
        } catch (e: Exception) {
            runCatching { answer(qr.id, "rejected") } // the computer should not wait for the time to run out
            throw e
        }
    }

    private suspend fun answer(id: String, status: String, response: String? = null) {
        call("POST", "/v1/requests/$id/answer", JSONObject().put("status", status).apply { if (response != null) put("response", response) })
    }

    private suspend fun answerFill(vk: ByteArray, req: ProtocolV2.OpenedRequest): ScanResult {
        val origin = VaultCrypto.normalizeHttpsOrigin(req.payload.getString("origin")) ?: throw SecurityException("Non-HTTPS origin rejected")
        val matches = loadIndex(vk).items.filter { item ->
            item.trashedAt == null && item.origins.any { VaultCrypto.originsMatchStrict(it, origin) }
        }.take(MAX_ACCOUNTS_PER_SITE)
        if (matches.isEmpty()) {
            answer(req.id, "rejected")
            return ScanResult.NoAccount
        }
        val accounts = JSONArray()
        for (e in loadEntries(vk, matches)) {
            // The encrypted record, not only the index, must name this site
            require(e.origins.any { VaultCrypto.originsMatchStrict(it, origin) }) { "Entry does not match the exact origin" }
            accounts.put(JSONObject().put("username", e.username).put("password", e.password))
        }
        val response = ProtocolV2.sealResponse(req, myId, { keystore.signWithPhoneKey(it) }, JSONObject().put("origin", origin).put("accounts", accounts))
        answer(req.id, "approved", response)
        return ScanResult.Sent
    }

    private fun loginFrom(o: JSONObject): VaultEntry {
        val origin = VaultCrypto.normalizeHttpsOrigin(o.getString("origin")) ?: throw SecurityException("Non-HTTPS origin rejected")
        val password = o.getString("password")
        require(password.isNotEmpty()) { "Empty password" }
        return VaultEntry(
            entryId = VaultCrypto.toHex(VaultCrypto.randomBytes(16)),
            revision = 0,
            title = o.optString("title").ifBlank { origin.removePrefix("https://") },
            origins = listOf(origin),
            username = o.optString("username"),
            password = password,
            notes = o.optString("notes"),
        )
    }
}
