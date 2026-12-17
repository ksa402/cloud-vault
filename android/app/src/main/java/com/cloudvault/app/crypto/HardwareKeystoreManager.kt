package com.cloudvault.app.crypto

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Cloud Vault — Android Hardware Keystore Manager (API 31+ / Android 12+)
 *
 * Security invariants:
 *  - Vault Key (VK) is wrapped with an Android Keystore AES-256-GCM key (StrongBox if available, TEE fallback).
 *  - Wrapping key enforces BIOMETRIC_STRONG + per-use authentication (0s timeout) + CryptoObject.
 *  - setInvalidatedByBiometricEnrollment(true): adding a new fingerprint permanently invalidates the key,
 *    requiring Recovery Key verification to re-wrap VK.
 *  - Hardware-backed non-extractable ECDSA P-256 signing key and ECDH P-256 key agreement key.
 */
class HardwareKeystoreManager(private val context: Context) {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ALIAS_VK_KEK = "cv_vk_kek_biometric_v1"
        private const val ALIAS_PHONE_SIGN = "cv_phone_ecdsa_sign_v1"
        private const val ALIAS_PHONE_ECDH = "cv_phone_ecdh_agree_v1"
    }

    enum class BiometricStatus {
        READY_STRONG,
        NOT_ENROLLED,
        UNAVAILABLE_OR_WEAK_ONLY,
    }

    fun checkBiometricStrongStatus(): BiometricStatus {
        val bm = BiometricManager.from(context)
        return when (bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> BiometricStatus.READY_STRONG
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> BiometricStatus.NOT_ENROLLED
            else -> BiometricStatus.UNAVAILABLE_OR_WEAK_ONLY
        }
    }

    fun hasStrongBox(): Boolean =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    /**
     * Creates a fresh hardware AES-256-GCM wrapping key for VK under its own alias. The previous key is
     * only deleted (deleteOtherWrappingKeys) once the new one really holds the VK, so cancelling the
     * biometric prompt never locks the user out.
     */
    fun newVkWrappingKey(): String {
        val alias = "${ALIAS_VK_KEK}_${System.currentTimeMillis()}"

        fun buildSpec(useStrongBox: Boolean): KeyGenParameterSpec =
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .apply {
                    if (useStrongBox) setIsStrongBoxBacked(true)
                }
                .build()

        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        if (hasStrongBox()) {
            try {
                kg.init(buildSpec(useStrongBox = true))
                kg.generateKey()
                return alias
            } catch (_: StrongBoxUnavailableException) {
                // Fall back to hardware TEE Keystore cleanly
            }
        }
        kg.init(buildSpec(useStrongBox = false))
        kg.generateKey()
        return alias
    }

    /**
     * Prepares a BiometricPrompt.CryptoObject for ENCRYPTING (wrapping) a newly created/recovered VK.
     */
    fun createWrapCryptoObject(alias: String): BiometricPrompt.CryptoObject {
        val key = keyStore().getKey(alias, null) as SecretKey
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return BiometricPrompt.CryptoObject(cipher)
    }

    fun deleteOtherWrappingKeys(keepAlias: String) {
        val ks = keyStore()
        ks.aliases().toList()
            .filter { it.startsWith(ALIAS_VK_KEK) && it != keepAlias }
            .forEach { ks.deleteEntry(it) }
    }

    /**
     * Prepares a BiometricPrompt.CryptoObject for DECRYPTING (unwrapping) VK.
     * Throws KeyPermanentlyInvalidatedException if user enrolled a new biometric — app must ask for Recovery Key.
     */
    @Throws(KeyPermanentlyInvalidatedException::class)
    fun createUnwrapCryptoObject(alias: String, iv: ByteArray): BiometricPrompt.CryptoObject {
        // A key the system has dropped is the same case for the user: the Recovery Key is needed
        val key = keyStore().getKey(alias, null) as? SecretKey ?: throw KeyPermanentlyInvalidatedException()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return BiometricPrompt.CryptoObject(cipher)
    }

    /**
     * Hardware-backed ECDSA P-256 signing key (used to sign fill responses).
     */
    fun ensurePhoneSignKey() {
        val ks = keyStore()
        if (ks.containsAlias(ALIAS_PHONE_SIGN)) return
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(ALIAS_PHONE_SIGN, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        kpg.initialize(spec)
        kpg.generateKeyPair()
    }

    /**
     * Hardware-backed ECDH P-256 key agreement key (API 31+ PURPOSE_AGREE_KEY).
     */
    fun ensurePhoneEcdhKey() {
        val ks = keyStore()
        if (ks.containsAlias(ALIAS_PHONE_ECDH)) return
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(ALIAS_PHONE_ECDH, KeyProperties.PURPOSE_AGREE_KEY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .build()
        kpg.initialize(spec)
        kpg.generateKeyPair()
    }

    fun getPhoneSignPublicSpki(): ByteArray {
        ensurePhoneSignKey()
        return keyStore().getCertificate(ALIAS_PHONE_SIGN).publicKey.encoded
    }

    fun getPhoneEcdhPublicSpki(): ByteArray {
        ensurePhoneEcdhKey()
        return keyStore().getCertificate(ALIAS_PHONE_ECDH).publicKey.encoded
    }

    fun signWithPhoneKey(message: ByteArray): ByteArray {
        ensurePhoneSignKey()
        val priv = keyStore().getKey(ALIAS_PHONE_SIGN, null) as PrivateKey
        return VaultCrypto.signEcdsaRaw(priv, message)
    }

    fun agreeSharedSecretWithPhoneKey(peerPublicKey: PublicKey): ByteArray {
        ensurePhoneEcdhKey()
        val priv = keyStore().getKey(ALIAS_PHONE_ECDH, null) as PrivateKey
        return VaultCrypto.deriveEcdhSharedSecret(priv, peerPublicKey)
    }
}
