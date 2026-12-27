package com.cloudvault.app

import android.os.Bundle
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.cloudvault.app.crypto.HardwareKeystoreManager
import com.cloudvault.app.crypto.PasskeyManager
import com.cloudvault.app.data.LocalTrustStore
import com.cloudvault.app.data.Updater
import com.cloudvault.app.data.VaultService
import com.cloudvault.app.ui.CloudVaultApp
import com.cloudvault.app.ui.Words

/**
 * Cloud Vault MainActivity:
 *  - Sets FLAG_SECURE to block screenshots and recent-apps previews.
 *  - Zeroizes and clears volatile Vault Key (VK) in onStop() so every resume requires BIOMETRIC_STRONG.
 *  - Uses real BiometricPrompt.CryptoObject bound to Android Keystore AES-256-GCM (never boolean true/false).
 */
class MainActivity : FragmentActivity() {

    private companion object {
        val CANCELLED = setOf(
            BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
            BiometricPrompt.ERROR_CANCELED,
        )
    }

    private lateinit var keystore: HardwareKeystoreManager
    private lateinit var trustStore: LocalTrustStore
    private lateinit var service: VaultService
    private val words get() = Words(trustStore.getLanguage())
    private val unlockedVkState = mutableStateOf<ByteArray?>(null)

    /** VK released for ONE approval. It never opens the vault UI and is wiped when done or in onStop(). */
    private var oneShotVk: ByteArray? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        // Prevent screenshots, screen recording, and recent-apps thumbnails
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )

        keystore = HardwareKeystoreManager(this)
        trustStore = LocalTrustStore(this)
        service = VaultService(keystore, trustStore)

        val passkeys = PasskeyManager(this) { trustStore.getServer() }

        setContent {
            CloudVaultApp(
                service = service,
                keystore = keystore,
                trustStore = trustStore,
                updater = Updater.get(this),
                unlockedVk = unlockedVkState.value,
                onRequestBiometricUnlock = ::promptBiometricUnwrapVk,
                onRequestOneShotVk = ::promptOneShotVk,
                onWipeOneShotVk = ::wipeOneShotVk,
                onRequestBiometricWrapVk = ::promptBiometricWrapVk,
                onCreatePasskey = { passkeys.create(service.phoneLabel()) },
                onUsePasskey = { passkeys.use(it) },
                onLockVault = ::lockAndZeroizeVk,
            )
        }
    }

    override fun onStop() {
        super.onStop()
        // Mandatory biometric lock every time the app leaves foreground
        lockAndZeroizeVk()
        wipeOneShotVk()
    }

    private fun wipeOneShotVk() {
        oneShotVk?.fill(0)
        oneShotVk = null
    }

    private fun lockAndZeroizeVk() {
        unlockedVkState.value?.fill(0)
        unlockedVkState.value = null
    }

    private fun promptBiometricWrapVk(
        vk: ByteArray,
        keyVersion: Int,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val alias: String
        val cryptoObject = try {
            alias = keystore.newVkWrappingKey()
            keystore.createWrapCryptoObject(alias)
        } catch (e: Exception) {
            onError(words.error(e))
            return
        }

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val cipher = result.cryptoObject?.cipher ?: error("Missing CryptoObject cipher")
                        val wrapped = cipher.doFinal(vk)
                        trustStore.saveWrappedVk(alias, cipher.iv, wrapped, keyVersion)
                        keystore.deleteOtherWrappingKeys(alias)
                        lockAndZeroizeVk()
                        unlockedVkState.value = vk.copyOf()
                        onSuccess()
                    } catch (e: Exception) {
                        onError(words.error(e))
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    // Closing the prompt is a decision, not an error
                    onError(if (errorCode in CANCELLED) "" else errString.toString())
                }
            },
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(words("اربط الخزنة ببصمتك", "Lock the vault with your fingerprint"))
            .setNegativeButtonText(words("إلغاء", "Cancel"))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(info, cryptoObject)
    }

    /** Opens the whole vault (normal unlock). */
    private fun promptBiometricUnwrapVk(
        onSuccess: (ByteArray) -> Unit,
        onInvalidated: () -> Unit,
        onError: (String) -> Unit,
    ) = promptUnwrap(words("فتح الخزنة", "Open the vault"), null, { vk ->
        lockAndZeroizeVk()
        unlockedVkState.value = vk
        onSuccess(vk)
    }, onInvalidated, onError)

    /** One biometric = one approved action (fill, save, pairing), even while the vault is open. */
    private fun promptOneShotVk(
        subtitle: String,
        onSuccess: (ByteArray) -> Unit,
        onInvalidated: () -> Unit,
        onError: (String) -> Unit,
    ) = promptUnwrap(words("تأكيد", "Confirm"), subtitle, { vk ->
        wipeOneShotVk()
        oneShotVk = vk
        onSuccess(vk)
    }, onInvalidated, onError)

    private fun promptUnwrap(
        title: String,
        subtitle: String?,
        onVk: (ByteArray) -> Unit,
        onInvalidated: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val wrappedPair = trustStore.loadWrappedVk()
        if (wrappedPair == null) {
            onInvalidated()
            return
        }
        val (iv, ciphertext) = wrappedPair
        val cryptoObject = try {
            keystore.createUnwrapCryptoObject(trustStore.getVkAlias(), iv)
        } catch (_: KeyPermanentlyInvalidatedException) {
            onInvalidated()
            return
        } catch (e: Exception) {
            onError(words.error(e))
            return
        }

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val cipher = result.cryptoObject?.cipher ?: error("Missing CryptoObject cipher")
                        onVk(cipher.doFinal(ciphertext))
                    } catch (e: Exception) {
                        onError(words.error(e))
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    // Closing the prompt is a decision, not an error
                    onError(if (errorCode in CANCELLED) "" else errString.toString())
                }
            },
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText(words("إلغاء", "Cancel"))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(info, cryptoObject)
    }
}
