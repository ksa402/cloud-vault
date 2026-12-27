package com.cloudvault.app.data

import android.content.Context
import com.cloudvault.app.crypto.ProtocolV2
import com.cloudvault.app.crypto.VaultCrypto
import org.json.JSONArray

/**
 * Local, non-secret settings. NEVER a password, username or site:
 *  - the server, this vault's id and this phone's device id;
 *  - the Vault Key wrapped by a hardware key that only opens with a strong biometric;
 *  - the phones this phone met in person (roots of trust for checking other devices);
 *  - the last index revision seen (rollback detection), UI preferences.
 */
class LocalTrustStore(context: Context) {
    private val prefs = context.getSharedPreferences("cloud_vault_v2", Context.MODE_PRIVATE)

    fun getServer(): String? = prefs.getString("server", null)
    fun setServer(url: String?) = prefs.edit().apply { if (url == null) remove("server") else putString("server", url) }.commit()

    fun getSetupToken(): String = prefs.getString("setup_token", "") ?: ""
    fun setSetupToken(token: String) = prefs.edit().apply {
        if (token.isBlank()) remove("setup_token") else putString("setup_token", token.trim())
    }.commit()

    fun getVaultId(): String? = prefs.getString("vault_id", null)
    fun getDeviceId(): String? = prefs.getString("device_id", null)

    /** Becomes a member of a vault: the vault, this device's id and the phones to trust from now on. */
    fun join(vaultId: String, deviceId: String, roots: List<ProtocolV2.PhoneKey>) {
        prefs.edit()
            .putString("vault_id", vaultId)
            .putString("device_id", deviceId)
            .putString("roots", ProtocolV2.phonesJson(roots).toString())
            .commit()
    }

    fun getRoots(): List<ProtocolV2.PhoneKey> = ProtocolV2.phonesFrom(JSONArray(prefs.getString("roots", "[]")))

    fun hasWrappedVk(): Boolean = prefs.contains("vk_ct") && prefs.contains("vk_iv") && getVaultId() != null

    fun saveWrappedVk(alias: String, iv: ByteArray, ciphertext: ByteArray, keyVersion: Int) {
        prefs.edit()
            .putString("vk_alias", alias)
            .putString("vk_iv", VaultCrypto.toB64u(iv))
            .putString("vk_ct", VaultCrypto.toB64u(ciphertext))
            .putInt("key_version", keyVersion)
            .commit() // the old wrapping key is deleted right after this: it must be on disk first
    }

    fun getVkAlias(): String = prefs.getString("vk_alias", null) ?: "cv_vk_kek_biometric_v1"

    fun loadWrappedVk(): Pair<ByteArray, ByteArray>? {
        val iv = prefs.getString("vk_iv", null) ?: return null
        val ct = prefs.getString("vk_ct", null) ?: return null
        return VaultCrypto.fromB64u(iv) to VaultCrypto.fromB64u(ct)
    }

    fun getKeyVersion(): Int = prefs.getInt("key_version", 1)
    fun setKeyVersion(v: Int) = prefs.edit().putInt("key_version", v).commit()

    /** Set after restoring on a NEW phone: the lost phone knows the old key, so it must be replaced. */
    fun mustRotateKey(): Boolean = prefs.getBoolean("must_rotate", false)
    fun setMustRotateKey(v: Boolean) { prefs.edit().putBoolean("must_rotate", v).commit() }

    // Rollback detection
    fun getLastSeenGlobalRev(): Int = prefs.getInt("last_global_rev", 0)
    fun setLastSeenGlobalRev(rev: Int) {
        if (rev > getLastSeenGlobalRev()) prefs.edit().putInt("last_global_rev", rev).apply()
    }

    /** Only when this phone (re)joins a vault: everywhere else the counter never goes down. */
    fun resetLastSeenGlobalRev(rev: Int) = prefs.edit().putInt("last_global_rev", rev).apply()

    /** Leaves the vault on this phone (after a failed start, or when starting over). */
    fun forgetVault() {
        prefs.edit().remove("vault_id").remove("device_id").remove("roots").remove("vk_iv").remove("vk_ct")
            .remove("must_rotate").remove("last_global_rev").remove("key_version").commit()
    }

    // UI Prefs
    fun getLanguage(): String = prefs.getString("lang", "ar") ?: "ar"
    fun setLanguage(lang: String) = prefs.edit().putString("lang", lang).apply()

    fun checksForUpdates(): Boolean = prefs.getBoolean("check_updates", true)
    fun setChecksForUpdates(on: Boolean) = prefs.edit().putBoolean("check_updates", on).apply()

    fun isDarkTheme(): Boolean = prefs.getBoolean("dark_theme", true)
    fun setDarkTheme(dark: Boolean) = prefs.edit().putBoolean("dark_theme", dark).apply()
}
