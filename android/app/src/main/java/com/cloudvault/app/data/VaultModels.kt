package com.cloudvault.app.data

import org.json.JSONArray
import org.json.JSONObject

data class VaultEntry(
    val entryId: String,
    val revision: Int,
    val title: String,
    val origins: List<String>,
    val username: String,
    val password: String,
    val notes: String = "",
    val tags: List<String> = emptyList(),
    val updatedAt: Long = System.currentTimeMillis(),
    val trashedAt: Long? = null,
) {
    fun toJson(): String = JSONObject().apply {
        put("title", title)
        put("origins", JSONArray(origins))
        put("username", username)
        put("password", password)
        put("notes", notes)
        put("tags", JSONArray(tags))
        put("updatedAt", updatedAt)
        if (trashedAt != null) put("trashedAt", trashedAt)
    }.toString()

    fun toItem() = ManifestItem(entryId, revision, title, origins, username, trashedAt)

    companion object {
        fun fromJson(entryId: String, revision: Int, raw: String): VaultEntry {
            val o = JSONObject(raw)
            val originsArr = o.optJSONArray("origins") ?: JSONArray()
            val tagsArr = o.optJSONArray("tags") ?: JSONArray()
            return VaultEntry(
                entryId = entryId,
                revision = revision,
                title = o.optString("title"),
                origins = List(originsArr.length()) { originsArr.getString(it) },
                username = o.optString("username"),
                password = o.optString("password"),
                notes = o.optString("notes"),
                tags = List(tagsArr.length()) { tagsArr.getString(it) },
                updatedAt = o.optLong("updatedAt", 0L),
                trashedAt = if (o.has("trashedAt") && !o.isNull("trashedAt")) o.getLong("trashedAt") else null,
            )
        }
    }
}

data class ManifestItem(
    val entryId: String,
    val revision: Int,
    val title: String,
    val origins: List<String>,
    val username: String,
    val trashedAt: Long? = null,
) {
    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("entryId", entryId)
        put("rev", revision)
        put("title", title)
        put("origins", JSONArray(origins))
        put("username", username)
        if (trashedAt != null) put("trashedAt", trashedAt)
    }

    companion object {
        fun fromJsonObject(o: JSONObject): ManifestItem {
            val originsArr = o.optJSONArray("origins") ?: JSONArray()
            return ManifestItem(
                entryId = o.getString("entryId"),
                revision = o.getInt("rev"),
                title = o.optString("title"),
                origins = List(originsArr.length()) { originsArr.getString(it) },
                username = o.optString("username"),
                trashedAt = if (o.has("trashedAt") && !o.isNull("trashedAt")) o.getLong("trashedAt") else null,
            )
        }
    }
}

data class ManifestIndex(
    val globalRev: Int,
    val items: List<ManifestItem>,
) {
    fun toJson(): String = JSONObject().apply {
        put("version", 1)
        put("globalRev", globalRev)
        put("items", JSONArray(items.map { it.toJsonObject() }))
    }.toString()

    companion object {
        fun fromJson(raw: String): ManifestIndex {
            val o = JSONObject(raw)
            val arr = o.optJSONArray("items") ?: JSONArray()
            return ManifestIndex(
                globalRev = o.getInt("globalRev"),
                items = List(arr.length()) { ManifestItem.fromJsonObject(arr.getJSONObject(it)) },
            )
        }
    }
}

data class TrustedExtension(
    val extId: String,
    val pubKeySpkiB64u: String,
    val pubKeyFp: String,
    val label: String,
    val pairedAt: Long,
)

/** A scanned pairing QR that has been checked but NOT trusted yet: the user must confirm it. */
class PendingPairing(
    val qr: com.cloudvault.app.crypto.VaultCrypto.PairingQrData,
    val extId: String,
    val extPubSpkiB64u: String,
    val label: String,
    val expiresAt: Long,
)
