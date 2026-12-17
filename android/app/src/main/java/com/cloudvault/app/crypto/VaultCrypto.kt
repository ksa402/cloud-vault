package com.cloudvault.app.crypto

import org.json.JSONObject
import java.net.IDN
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cloud Vault — Cross-Platform Cryptographic Core (Kotlin / JCA)
 * Verified byte-for-byte against crypto-spec/vectors.json (WebCrypto interop).
 */
object VaultCrypto {
    private val rng = SecureRandom()
    val BUCKETS = intArrayOf(512, 2048, 8192, 32768)
    private const val CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private val CROCKFORD_MAP: Map<Char, Int> = buildMap {
        CROCKFORD.forEachIndexed { i, c -> put(c, i) }
        put('O', 0)
        put('I', 1)
        put('L', 1)
    }

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }

    fun toB64u(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun fromB64u(str: String): ByteArray {
        require(str.matches(Regex("^[A-Za-z0-9\\-_]*$"))) { "Invalid base64url" }
        return Base64.getUrlDecoder().decode(str)
    }

    fun toHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    fun fromHex(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Invalid hex length" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    fun utf8(s: String): ByteArray = s.toByteArray(StandardCharsets.UTF_8)

    fun constantTimeEqual(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    fun sha256B64u(bytes: ByteArray): String = toB64u(sha256(bytes))

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    // RFC 5869 HKDF-SHA256
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, infoStr: String, lengthBytes: Int = 32): ByteArray {
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSha256(actualSalt, ikm)
        val info = utf8(infoStr)
        val out = ByteArray(lengthBytes)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < lengthBytes) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val take = minOf(t.size, lengthBytes - offset)
            System.arraycopy(t, 0, out, offset, take)
            offset += take
            counter++
        }
        prk.fill(0)
        return out
    }

    data class VaultSubkeys(val vaultKey: ByteArray, val manifestKey: ByteArray) {
        fun zeroize() {
            vaultKey.fill(0)
            manifestKey.fill(0)
        }
    }

    fun deriveVaultSubkeys(vk: ByteArray): VaultSubkeys {
        require(vk.size == 32) { "VK must be 32 bytes" }
        // onStop() wipes the key in place: a coroutine still holding it must fail, not encrypt with zeros
        check(vk.any { it != 0.toByte() }) { "Vault is locked" }
        val salt = utf8("cloud-vault:v1")
        return VaultSubkeys(
            vaultKey = hkdfSha256(vk, salt, "vault-entries", 32),
            manifestKey = hkdfSha256(vk, salt, "vault-manifest", 32),
        )
    }

    // ============================================================
    // 160-bit Crockford Base32 Recovery Key (8x4 + 2 checksum chars)
    // ============================================================

    fun encodeRecoveryKey(raw20: ByteArray): String {
        require(raw20.size == 20) { "Recovery key must be 20 bytes (160 bits)" }
        var bits = 0
        var bitCount = 0
        val sb = StringBuilder(32)
        for (b in raw20) {
            bits = (bits shl 8) or (b.toInt() and 0xff)
            bitCount += 8
            while (bitCount >= 5) {
                bitCount -= 5
                sb.append(CROCKFORD[(bits ushr bitCount) and 31])
            }
        }
        val digest = sha256(raw20)
        val check10 = (((digest[0].toInt() and 0xff) shl 2) or ((digest[1].toInt() and 0xff) ushr 6)) and 0x3ff
        val c1 = CROCKFORD[(check10 ushr 5) and 31]
        val c2 = CROCKFORD[check10 and 31]

        val groups = (0 until 32 step 4).map { sb.substring(it, it + 4) } + "$c1$c2"
        return groups.joinToString("-")
    }

    fun decodeRecoveryKey(formatted: String): ByteArray {
        val cleaned = formatted.replace(Regex("[\\s\\-_]"), "").uppercase()
        require(cleaned.length == 34) { "Expected 34 Crockford chars, got ${cleaned.length}" }
        val vals = IntArray(34) { i ->
            CROCKFORD_MAP[cleaned[i]] ?: throw IllegalArgumentException("Invalid character: ${cleaned[i]}")
        }
        val out = ByteArray(20)
        var bits = 0
        var bitCount = 0
        var idx = 0
        for (i in 0 until 32) {
            bits = (bits shl 5) or vals[i]
            bitCount += 5
            if (bitCount >= 8) {
                bitCount -= 8
                out[idx++] = ((bits ushr bitCount) and 0xff).toByte()
            }
        }
        val expectedCheck = (vals[32] shl 5) or vals[33]
        val digest = sha256(out)
        val actualCheck = (((digest[0].toInt() and 0xff) shl 2) or ((digest[1].toInt() and 0xff) ushr 6)) and 0x3ff
        require(expectedCheck == actualCheck) { "Recovery key checksum mismatch" }
        return out
    }

    data class RecoveryDerived(
        val recoveryWrapKey: ByteArray,
        val recoveryAuth: ByteArray,
        val recoveryAuthHash: ByteArray,
    )

    fun deriveRecoveryKeys(raw20: ByteArray): RecoveryDerived {
        require(raw20.size == 20) { "Recovery key must be 20 bytes" }
        val salt = utf8("cloud-vault:recovery:v1")
        val wrap = hkdfSha256(raw20, salt, "recovery-wrap", 32)
        val auth = hkdfSha256(raw20, salt, "recovery-auth", 32)
        return RecoveryDerived(wrap, auth, sha256(auth))
    }

    // ============================================================
    // Fixed-Bucket Padding & AES-256-GCM with AAD
    // ============================================================

    fun chooseBucket(payloadLen: Int): Int {
        val needed = 4 + payloadLen
        for (b in BUCKETS) if (needed <= b) return b
        return ((needed + 32767) / 32768) * 32768
    }

    fun padFrame(payload: ByteArray, deterministicPadByte: Byte? = null): ByteArray {
        val bucket = chooseBucket(payload.size)
        val out = ByteArray(bucket)
        ByteBuffer.wrap(out, 0, 4).putInt(payload.size)
        System.arraycopy(payload, 0, out, 4, payload.size)
        val padLen = bucket - 4 - payload.size
        if (padLen > 0) {
            if (deterministicPadByte != null) {
                out.fill(deterministicPadByte, 4 + payload.size, bucket)
            } else {
                val pad = randomBytes(padLen)
                System.arraycopy(pad, 0, out, 4 + payload.size, padLen)
            }
        }
        return out
    }

    fun unpadFrame(frame: ByteArray): ByteArray {
        require(frame.size >= 4) { "Malformed padded frame" }
        val len = ByteBuffer.wrap(frame, 0, 4).int
        require(len >= 0 && 4 + len <= frame.size) { "Invalid padded frame length" }
        return frame.copyOfRange(4, 4 + len)
    }

    data class EncryptedBlob(val nonce: ByteArray, val ciphertext: ByteArray)

    fun aesGcmEncrypt(
        key: ByteArray,
        plaintext: ByteArray,
        aadStr: String,
        nonce: ByteArray = randomBytes(12),
    ): EncryptedBlob {
        require(nonce.size == 12) { "AES-GCM nonce must be 12 bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(utf8(aadStr))
        return EncryptedBlob(nonce, cipher.doFinal(plaintext))
    }

    fun aesGcmDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        aadStr: String,
    ): ByteArray {
        require(nonce.size == 12) { "AES-GCM nonce must be 12 bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(utf8(aadStr))
        return cipher.doFinal(ciphertext)
    }

    fun entryAad(uid: String, entryId: String, rev: Int) = "cv1|entry|$uid|$entryId|$rev"
    fun manifestAad(uid: String, shardIndex: Int, globalRev: Int) = "cv1|manifest|$uid|$shardIndex|$globalRev"
    fun recoveryWrapAad(uid: String, keyVersion: Int) = "cv1|recovery|$uid|$keyVersion"

    fun encryptVaultEntryJson(
        vaultKey: ByteArray,
        uid: String,
        entryId: String,
        revision: Int,
        jsonStr: String,
        nonce: ByteArray = randomBytes(12),
        padByte: Byte? = null,
    ): EncryptedBlob {
        val padded = padFrame(utf8(jsonStr), padByte)
        return aesGcmEncrypt(vaultKey, padded, entryAad(uid, entryId, revision), nonce)
    }

    fun decryptVaultEntryJson(
        vaultKey: ByteArray,
        uid: String,
        entryId: String,
        revision: Int,
        nonce: ByteArray,
        ciphertext: ByteArray,
    ): String {
        val padded = aesGcmDecrypt(vaultKey, nonce, ciphertext, entryAad(uid, entryId, revision))
        return String(unpadFrame(padded), StandardCharsets.UTF_8)
    }

    // ============================================================
    // ECDSA P-256: ASN.1 DER <-> IEEE P1363 Raw 64-byte (r || s)
    // ============================================================

    fun rawToDerP256(raw: ByteArray): ByteArray {
        require(raw.size == 64) { "Raw P-256 signature must be 64 bytes" }
        fun encodeInt(slice: ByteArray): ByteArray {
            var i = 0
            while (i < slice.size - 1 && slice[i].toInt() == 0) i++
            var trimmed = slice.copyOfRange(i, slice.size)
            if ((trimmed[0].toInt() and 0x80) != 0) {
                trimmed = byteArrayOf(0) + trimmed
            }
            return byteArrayOf(0x02, trimmed.size.toByte()) + trimmed
        }
        val rEnc = encodeInt(raw.copyOfRange(0, 32))
        val sEnc = encodeInt(raw.copyOfRange(32, 64))
        return byteArrayOf(0x30, (rEnc.size + sEnc.size).toByte()) + rEnc + sEnc
    }

    fun derToRawP256(der: ByteArray): ByteArray {
        require(der.size >= 8 && der[0].toInt() == 0x30) { "Invalid DER signature" }
        var pos = 1
        var seqLen = der[pos++].toInt() and 0xff
        if ((seqLen and 0x80) != 0) {
            val n = seqLen and 0x7f
            require(n == 1 && pos < der.size) { "Invalid DER length" }
            seqLen = der[pos++].toInt() and 0xff
        }
        require(pos + seqLen == der.size) { "DER length mismatch" }

        fun readInt(): ByteArray {
            require(der[pos++].toInt() == 0x02) { "Expected DER INTEGER" }
            val len = der[pos++].toInt() and 0xff
            require(len > 0 && pos + len <= der.size) { "Invalid DER INTEGER length" }
            var slice = der.copyOfRange(pos, pos + len)
            pos += len
            require(slice.size <= 33) { "INTEGER too large for P-256" }
            if (slice.size == 33) {
                require(slice[0].toInt() == 0) { "Invalid DER sign padding" }
                slice = slice.copyOfRange(1, 33)
            }
            val out = ByteArray(32)
            System.arraycopy(slice, 0, out, 32 - slice.size, slice.size)
            return out
        }

        val r = readInt()
        val s = readInt()
        require(pos == der.size) { "Trailing DER bytes" }
        return r + s
    }

    fun importEcPublicSpki(spki: ByteArray): PublicKey =
        KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))

    fun importEcPrivatePkcs8(pkcs8: ByteArray): PrivateKey =
        KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))

    fun signEcdsaRaw(privateKey: PrivateKey, message: ByteArray): ByteArray {
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(message)
        return derToRawP256(sig.sign())
    }

    fun verifyEcdsaRaw(publicKey: PublicKey, rawSig: ByteArray, message: ByteArray): Boolean {
        if (rawSig.size != 64) return false
        return try {
            val der = rawToDerP256(rawSig)
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initVerify(publicKey)
            sig.update(message)
            sig.verify(der)
        } catch (_: Exception) {
            false
        }
    }

    // ============================================================
    // Pairing Protocol & QR Parsing (Strictly Separated!)
    // ============================================================

    fun pairingTranscript(
        uid: String,
        pairingId: String,
        extPubFp: String,
        phoneSignFp: String,
        phoneEcdhFp: String,
    ): String = "cv1|pair|$uid|$pairingId|$extPubFp|$phoneSignFp|$phoneEcdhFp"

    fun computePairingMac(
        secret: ByteArray,
        uid: String,
        pairingId: String,
        extPubFp: String,
        phoneSignFp: String,
        phoneEcdhFp: String,
    ): ByteArray = hmacSha256(secret, utf8(pairingTranscript(uid, pairingId, extPubFp, phoneSignFp, phoneEcdhFp)))

    data class PairingQrData(val pairingId: String, val extPubFp: String, val pairingSecret: ByteArray)
    data class FillQrData(val requestId: String, val reqHash: String)

    fun parsePairingQr(qrText: String): PairingQrData? {
        if (!qrText.startsWith("cvpair:1|")) return null
        val parts = qrText.split("|")
        if (parts.size != 4) return null
        val pairingId = parts[1]
        if (!pairingId.matches(Regex("^[a-f0-9]{32}$"))) return null
        return try {
            val secret = fromB64u(parts[3])
            if (secret.size != 32) null else PairingQrData(pairingId, parts[2], secret)
        } catch (_: Exception) {
            null
        }
    }

    fun parseFillQr(qrText: String): FillQrData? {
        if (!qrText.startsWith("cvfill:1|")) return null
        val parts = qrText.split("|")
        if (parts.size != 3) return null
        val requestId = parts[1]
        if (!requestId.matches(Regex("^[a-f0-9]{32}$")) || parts[2].isEmpty()) return null
        return FillQrData(requestId, parts[2])
    }

    // ============================================================
    // E2EE Fill Protocol (ECDH + HKDF + AES-GCM + ECDSA)
    // ============================================================

    fun deriveEcdhSharedSecret(privateKey: PrivateKey, peerPublicKey: PublicKey): ByteArray {
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(privateKey)
        ka.doPhase(peerPublicKey, true)
        return ka.generateSecret()
    }

    data class FillReqTranscript(val transcript: String, val reqHash: String)

    fun buildFillRequestTranscript(
        uid: String,
        extId: String,
        requestId: String,
        createdAt: Long,
        expiresAt: Long,
        extEphPubSpki: ByteArray,
        encOriginCiphertext: ByteArray,
    ): FillReqTranscript {
        val ephHash = sha256B64u(extEphPubSpki)
        val ctHash = sha256B64u(encOriginCiphertext)
        val tr = "cv1|reqsig|$uid|$extId|$requestId|$createdAt|$expiresAt|$ephHash|$ctHash"
        return FillReqTranscript(tr, sha256B64u(utf8(tr)))
    }

    fun buildFillResponseTranscript(
        uid: String,
        extId: String,
        requestId: String,
        reqHash: String,
        respNonce: ByteArray,
        respCiphertext: ByteArray,
    ): String {
        val nHash = sha256B64u(respNonce)
        val cHash = sha256B64u(respCiphertext)
        return "cv1|respsig|$uid|$extId|$requestId|$reqHash|$nHash|$cHash"
    }

    fun decryptFillRequestOrigin(
        sharedSecret: ByteArray,
        uid: String,
        extId: String,
        requestId: String,
        nonce: ByteArray,
        ciphertext: ByteArray,
    ): String {
        val reqKey = hkdfSha256(sharedSecret, utf8(requestId), "cv1|fill-req|$uid|$extId", 32)
        return try {
            val pt = aesGcmDecrypt(reqKey, nonce, ciphertext, "cv1|req|$uid|$extId|$requestId")
            JSONObject(String(pt, StandardCharsets.UTF_8)).getString("origin")
        } finally {
            reqKey.fill(0)
        }
    }

    fun encryptFillResponseJson(
        sharedSecret: ByteArray,
        uid: String,
        extId: String,
        requestId: String,
        reqHash: String,
        payloadJson: String,
        nonce: ByteArray = randomBytes(12),
        padByte: Byte? = null,
    ): EncryptedBlob {
        val respKey = hkdfSha256(sharedSecret, utf8(requestId), "cv1|fill-resp|$uid|$extId|$reqHash", 32)
        return try {
            val padded = padFrame(utf8(payloadJson), padByte)
            aesGcmEncrypt(respKey, padded, "cv1|resp|$uid|$extId|$requestId|$reqHash", nonce)
        } finally {
            respKey.fill(0)
        }
    }

    fun decryptFillResponseJson(
        sharedSecret: ByteArray,
        uid: String,
        extId: String,
        requestId: String,
        reqHash: String,
        nonce: ByteArray,
        ciphertext: ByteArray,
    ): String {
        val respKey = hkdfSha256(sharedSecret, utf8(requestId), "cv1|fill-resp|$uid|$extId|$reqHash", 32)
        return try {
            val padded = aesGcmDecrypt(respKey, nonce, ciphertext, "cv1|resp|$uid|$extId|$requestId|$reqHash")
            String(unpadFrame(padded), StandardCharsets.UTF_8)
        } finally {
            respKey.fill(0)
        }
    }

    // ============================================================
    // Strict HTTPS Exact Origin Normalization
    // ============================================================

    fun normalizeHttpsOrigin(rawUrl: String): String? {
        return try {
            val trimmed = rawUrl.trim()
            val candidate = if ("://" in trimmed) trimmed else "https://$trimmed"
            val uri = URI(candidate)
            if (!uri.scheme.equals("https", ignoreCase = true)) return null
            val rawHost = uri.host?.lowercase() ?: return null
            val asciiHost = IDN.toASCII(rawHost, IDN.USE_STD3_ASCII_RULES).lowercase().trimEnd('.')
            if (asciiHost.isEmpty()) return null
            val portPart = if (uri.port != -1 && uri.port != 443) ":${uri.port}" else ""
            "https://$asciiHost$portPart"
        } catch (_: Exception) {
            null
        }
    }

    fun originsMatchStrict(a: String, b: String): Boolean {
        val na = normalizeHttpsOrigin(a) ?: return false
        val nb = normalizeHttpsOrigin(b) ?: return false
        return na == nb
    }
}
