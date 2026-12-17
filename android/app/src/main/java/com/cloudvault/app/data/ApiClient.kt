package com.cloudvault.app.data

import com.cloudvault.app.crypto.ProtocolV2
import com.cloudvault.app.crypto.VaultCrypto
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

class ApiException(val status: Int, val code: String) : Exception(code)

/** Accepts https, and plain http only for a server on this machine / the emulator host (tests). */
fun normalizeServerUrl(raw: String): String? = runCatching {
    val u = URL(raw.trim().removeSuffix("/"))
    val local = u.protocol == "http" && u.host in setOf("127.0.0.1", "localhost", "10.0.2.2")
    if ((u.protocol != "https" && !local) || u.userInfo != null || u.query != null || u.ref != null) return null
    if (u.path.isNotEmpty() && u.path != "/") return null
    val port = if (u.port == -1 || u.port == u.defaultPort) "" else ":${u.port}"
    "${u.protocol}://${u.host.lowercase()}$port"
}.getOrNull()

/**
 * Calls to the Cloud Vault server. Signed calls are signed by this phone's hardware key; the server
 * accepts changes to the vault only from its phones.
 */
class ApiClient(private val serverOf: () -> String?, private val sign: (ByteArray) -> ByteArray) {
    @Volatile private var clockOffset = 0L

    suspend fun call(
        method: String,
        path: String,
        body: JSONObject? = null,
        deviceId: String? = null,
        server: String? = serverOf(),
        timeoutMs: Int = 35_000,
    ): JSONObject = withContext(Dispatchers.IO) {
        val base = server ?: throw ApiException(0, "no_server")
        repeat(2) { attempt ->
            val text = body?.toString() ?: ""
            val conn = (URL(base + path).openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = 15_000
                readTimeout = timeoutMs
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("content-type", "application/json")
            }
            if (deviceId != null) {
                val time = System.currentTimeMillis() + clockOffset
                val nonce = VaultCrypto.toB64u(VaultCrypto.randomBytes(16))
                val bodyHash = VaultCrypto.sha256B64u(text.toByteArray(StandardCharsets.UTF_8))
                val sig = sign(ProtocolV2.callTranscript(method, path, time, nonce, bodyHash).toByteArray(StandardCharsets.UTF_8))
                conn.setRequestProperty("x-cv-device", deviceId)
                conn.setRequestProperty("x-cv-time", time.toString())
                conn.setRequestProperty("x-cv-nonce", nonce)
                conn.setRequestProperty("x-cv-sig", VaultCrypto.toB64u(sig))
            }
            try {
                if (text.isNotEmpty()) {
                    conn.doOutput = true
                    conn.outputStream.use { it.write(text.toByteArray(StandardCharsets.UTF_8)) }
                }
                val status = conn.responseCode
                conn.getHeaderFieldDate("date", 0L).takeIf { it > 0 }?.let { serverTime ->
                    val offset = serverTime - System.currentTimeMillis()
                    clockOffset = if (kotlin.math.abs(offset) < 3000) 0 else offset
                }
                val stream = if (status in 200..299) conn.inputStream else conn.errorStream
                val raw = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
                val json = runCatching { JSONObject(raw) }.getOrDefault(JSONObject())
                if (status in 200..299) return@withContext json
                val code = json.optString("error", "http_$status")
                // A wrong clock: the server's Date header has just corrected it, try once more
                if (code == "clock_skew" && attempt == 0) return@repeat
                throw ApiException(status, code)
            } finally {
                conn.disconnect()
            }
        }
        throw ApiException(401, "clock_skew")
    }
}
