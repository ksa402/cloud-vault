package com.cloudvault.app.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.withResumed
import com.cloudvault.app.BuildConfig
import com.cloudvault.app.crypto.HardwareKeystoreManager
import com.cloudvault.app.crypto.ProtocolV2
import com.cloudvault.app.crypto.UnlockedPasskey
import com.cloudvault.app.crypto.VaultCrypto
import com.cloudvault.app.data.*
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** A prompt was closed or refused. The message (possibly empty) is already meant for the user. */
internal class StepStopped(message: String) : Exception(message)

private enum class Tab { SCAN, DEVICES, SETTINGS }

/** Screens before this phone holds the vault. */
private enum class Setup { START, HAVE_VAULT, LINK, CODE_RESTORE, CREATE_WITH_CODE }

/**
 * State and actions of the whole app; the screens themselves are in Screens.kt.
 * No site, username or password ever reaches this layer: the phone only scans and confirms.
 */
@Composable
fun CloudVaultApp(
    service: VaultService,
    keystore: HardwareKeystoreManager,
    trustStore: LocalTrustStore,
    updater: Updater,
    unlockedVk: ByteArray?,
    onRequestBiometricUnlock: (onSuccess: (ByteArray) -> Unit, onInvalidated: () -> Unit, onError: (String) -> Unit) -> Unit,
    onRequestOneShotVk: (subtitle: String, onSuccess: (ByteArray) -> Unit, onInvalidated: () -> Unit, onError: (String) -> Unit) -> Unit,
    onWipeOneShotVk: () -> Unit,
    onRequestBiometricWrapVk: (vk: ByteArray, keyVersion: Int, onSuccess: () -> Unit, onError: (String) -> Unit) -> Unit,
    onCreatePasskey: suspend () -> UnlockedPasskey,
    onUsePasskey: suspend (ids: List<String>) -> UnlockedPasskey,
    onLockVault: () -> Unit,
) {
    var lang by remember { mutableStateOf(trustStore.getLanguage()) }
    var darkTheme by remember { mutableStateOf(trustStore.isDarkTheme()) }
    val t = remember(lang) { Words(lang) }
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }

    var server by remember { mutableStateOf(trustStore.getServer()) }
    var setupToken by remember { mutableStateOf(trustStore.getSetupToken()) }
    var hasVault by remember { mutableStateOf(trustStore.hasWrappedVk()) }
    var setup by remember { mutableStateOf(Setup.START) }
    var restoring by remember { mutableStateOf(false) }   // biometrics changed on this phone
    var rotateKey by remember { mutableStateOf(trustStore.mustRotateKey()) }
    var editingCode by remember { mutableStateOf(false) }
    var useCode by remember { mutableStateOf(false) }
    var passkeyFailed by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var tab by remember { mutableStateOf(Tab.SCAN) }
    var reloadTick by remember { mutableIntStateOf(0) }

    var recovery by remember { mutableStateOf<VaultService.RecoveryState?>(null) }
    var devices by remember { mutableStateOf<List<ProtocolV2.Device>?>(null) }
    var result by remember { mutableStateOf<VaultService.ScanResult?>(null) }
    var pending by remember { mutableStateOf<PendingDevice?>(null) }
    var scanMode by remember { mutableStateOf<QrScanMode?>(null) }
    var link by remember { mutableStateOf<LinkSession?>(null) }
    var linkJob by remember { mutableStateOf<Job?>(null) }

    fun say(message: String) {
        if (message.isBlank()) return
        scope.launch {
            snackbar.currentSnackbarData?.dismiss()
            snackbar.showSnackbar(message)
        }
    }

    fun run(block: suspend () -> Unit) {
        scope.launch { runCatching { block() }.onFailure { say(t.error(it)) } }
    }

    /** For long actions that must not be started twice. */
    fun runOnce(block: suspend () -> Unit) {
        if (busy) return
        busy = true
        scope.launch {
            runCatching { block() }.onFailure { say(t.error(it)) }
            busy = false
        }
    }

    val onKeyInvalidated = {
        say(t("تغيّرت البصمات على هذا الجوال. استرجع خزنتك.", "Biometrics changed on this phone. Restore your vault."))
        restoring = true
    }

    fun biometricReady(): Boolean {
        val ok = keystore.checkBiometricStrongStatus() == HardwareKeystoreManager.BiometricStatus.READY_STRONG
        if (!ok) say(t("أضف بصمة إصبع من إعدادات الجوال أولاً.", "Add a fingerprint in the phone's settings first."))
        return ok
    }

    // ---- Biometric prompts as suspending steps. A system window (password manager) may have covered
    // the app a moment ago, so each one first waits until the app is in front again.
    val lifecycle = LocalLifecycleOwner.current.lifecycle

    suspend fun wrapVk(vk: ByteArray, version: Int) {
        lifecycle.withResumed { }
        suspendCancellableCoroutine { c ->
            onRequestBiometricWrapVk(vk, version, { c.resume(Unit) }, { c.resumeWithException(StepStopped(it)) })
        }
    }

    suspend fun oneShotVk(reason: String): ByteArray {
        lifecycle.withResumed { }
        return suspendCancellableCoroutine { c ->
            onRequestOneShotVk(reason, { c.resume(it) }, {
                onKeyInvalidated()
                c.resumeWithException(StepStopped(""))
            }, { c.resumeWithException(StepStopped(it)) })
        }
    }

    /** Passkey steps may fail for reasons the user cannot fix: then the written key is offered. */
    suspend fun passkey(block: suspend () -> UnlockedPasskey): UnlockedPasskey = try {
        block()
    } catch (e: Exception) {
        passkeyFailed = true
        throw e
    }

    /** Binds a vault key that arrived on this phone to its fingerprint; on a new phone, replaces it first. */
    suspend fun adopt(vk: ByteArray, version: Int, replace: Boolean, pk: UnlockedPasskey?) {
        try {
            if (replace && pk != null) {
                // The lost phone knows the old key: a new one, and every other device removed
                val newVk = VaultCrypto.randomBytes(32)
                try {
                    val v = service.rotate(vk, newVk, null, pk)
                    wrapVk(newVk, v)
                } finally {
                    newVk.fill(0)
                }
            } else {
                if (replace) trustStore.setMustRotateKey(true) // written key: a new one is shown next
                wrapVk(vk, version)
            }
        } finally {
            vk.fill(0)
        }
        rotateKey = trustStore.mustRotateKey()
        hasVault = true
        restoring = false
        setup = Setup.START
    }

    fun createVault(code: ByteArray?) {
        if (biometricReady()) runOnce {
            if (service.serverAlreadySetUp()) {
                setup = Setup.HAVE_VAULT
                throw IllegalStateException("This personal server already has a vault. Restore it instead.")
            }
            val pk = if (code == null) passkey { onCreatePasskey() } else null
            val vk = VaultCrypto.randomBytes(32)
            try {
                service.createVault(vk, code, pk, setupToken)
                setupToken = ""
                trustStore.setSetupToken("")
                useCode = false
                passkeyFailed = false
                wrapVk(vk, 1)
                hasVault = true
            } finally {
                vk.fill(0)
                pk?.wipe()
            }
        }
    }

    fun restoreWithPasskey() {
        if (biometricReady()) runOnce {
            val pk = passkey { onUsePasskey(emptyList()) }
            try {
                val (vk, version) = service.recover(pk.secret)
                adopt(vk, version, replace = !hasVault, pk = pk)
            } finally {
                pk.wipe()
            }
        }
    }

    fun restoreWithCode(code: String) {
        if (biometricReady()) runOnce {
            val s = service.codeSecret(code)
            try {
                val (vk, version) = service.recover(s)
                adopt(vk, version, replace = !hasVault, pk = null)
                useCode = false
            } finally {
                s.wipe()
            }
        }
    }

    fun startLink() {
        if (!biometricReady()) return
        setup = Setup.LINK
        link = null
        linkJob?.cancel()
        linkJob = scope.launch {
            runCatching {
                val s = service.startLink()
                link = s
                val got = service.awaitLink(s)
                if (got == null) {
                    say(t("انتهى وقت الباركود. حاول مرة ثانية.", "The code expired. Try again."))
                    setup = Setup.HAVE_VAULT
                } else {
                    adopt(got.first, got.second, replace = false, pk = null)
                }
            }.onFailure {
                say(t.error(it))
                setup = Setup.HAVE_VAULT
            }
            link = null
        }
    }

    /** New vault key. The old phones and the old written key stop working; computers pair again. */
    fun replaceKey(code: ByteArray?) {
        if (biometricReady()) runOnce {
            val ids = recovery?.passkeyIds.orEmpty()
            val pk = when {
                code == null -> passkey { if (ids.isEmpty()) onCreatePasskey() else onUsePasskey(ids) }
                ids.isEmpty() -> null
                else -> runCatching { onUsePasskey(ids) }.getOrNull()
            }
            val newVk = VaultCrypto.randomBytes(32)
            try {
                val old = oneShotVk(t("تأمين الخزنة", "Secure the vault"))
                val version = service.rotate(old, newVk, code, pk)
                onWipeOneShotVk()
                trustStore.setMustRotateKey(false)
                rotateKey = false
                editingCode = false
                useCode = false
                restoring = true // until the new key is bound to this phone, the old one here opens nothing
                wrapVk(newVk, version)
                restoring = false
                reloadTick++
                say(t("تم", "Done"))
            } finally {
                newVk.fill(0)
                pk?.wipe()
                onWipeOneShotVk()
            }
        }
    }

    fun enablePasskey() = runOnce {
        val pk = passkey { onCreatePasskey() }
        try {
            service.addPasskey(oneShotVk(t("الاسترجاع بحساب قوقل", "Recovery with Google")), pk)
            reloadTick++
            say(t("تم التفعيل", "Turned on"))
        } finally {
            pk.wipe()
            onWipeOneShotVk()
        }
    }

    fun addCode(code: ByteArray) = runOnce {
        try {
            service.addCode(oneShotVk(t("مفتاح طوارئ", "Emergency key")), code)
            editingCode = false
            reloadTick++
            say(t("تم الحفظ", "Saved"))
        } finally {
            onWipeOneShotVk()
        }
    }

    /** One fingerprint = one scan: the key is wiped as soon as the request has been carried out. */
    fun scanned(qr: ProtocolV2.FillQr) {
        val vk = unlockedVk ?: return
        runOnce {
            try {
                result = service.handleScan(vk, qr)
            } catch (e: Exception) {
                // Stays on screen: a short notice is easy to miss while looking at the computer
                result = VaultService.ScanResult.Failed(t.error(e))
            } finally {
                onLockVault()
            }
        }
    }

    // ---- New versions of the app
    var checkUpdates by remember { mutableStateOf(trustStore.checksForUpdates()) }
    val installPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (updater.mayInstall()) updater.install()
    }
    fun update() {
        if (updater.mayInstall()) return updater.install()
        say(t("فعّل السماح لخزنتي، ثم ارجع.", "Allow it for Cloud Vault, then come back."))
        installPermission.launch(updater.permissionScreen())
    }
    LifecycleStartEffect(checkUpdates) {
        if (checkUpdates) scope.launch { updater.checkQuietly() }
        onStopOrDispose { }
    }
    LaunchedEffect(updater.failure) {
        updater.failure?.let {
            say(t.error(it))
            updater.clearFailure()
        }
    }

    // Coming back to the app starts with a new scan, not with the previous result
    LifecycleStartEffect(Unit) { onStopOrDispose { result = null } }

    // An unlocked phone left on a table should not stay ready to scan
    LaunchedEffect(unlockedVk, tab, busy, pending) {
        if (unlockedVk == null || busy || rotateKey) return@LaunchedEffect
        delay(120_000)
        scanMode = null
        onLockVault()
    }

    LaunchedEffect(hasVault, tab, reloadTick, unlockedVk, rotateKey) {
        if (!hasVault) return@LaunchedEffect
        if (tab == Tab.SETTINGS || rotateKey) {
            runCatching { recovery = service.recoveryState() }.onFailure { say(t.error(it)) }
        }
        if (tab == Tab.DEVICES || tab == Tab.SCAN) {
            runCatching { devices = service.devices() }.onFailure { say(t.error(it)) }
        }
    }

    CloudVaultTheme(darkTheme) {
        CompositionLocalProvider(LocalLayoutDirection provides if (lang == "ar") LayoutDirection.Rtl else LayoutDirection.Ltr) {
            val ready = server != null && hasVault && !restoring && !rotateKey && !editingCode
            Scaffold(
                containerColor = MaterialTheme.colorScheme.background,
                snackbarHost = { SnackbarHost(snackbar) },
                bottomBar = {
                    if (ready) NavigationBar {
                        listOf(
                            Triple(Tab.SCAN, Icons.Default.QrCodeScanner, t("المسح", "Scan")),
                            Triple(Tab.DEVICES, Icons.Default.Devices, t("الأجهزة", "Devices")),
                            Triple(Tab.SETTINGS, Icons.Default.Settings, t("الإعدادات", "Settings")),
                        ).forEach { (id, icon, label) ->
                            NavigationBarItem(selected = tab == id, onClick = { tab = id }, icon = { Icon(icon, null) }, label = { Text(label) })
                        }
                    }
                },
            ) { padding ->
                Column(Modifier.fillMaxSize().padding(padding)) {
                updater.available?.let { UpdateBanner(t, it.version, updater.step, updater.progress, ::update) }
                Box(Modifier.weight(1f)) {
                    val vk = unlockedVk
                    val unlock = { onRequestBiometricUnlock({ }, onKeyInvalidated, ::say) }
                    when {
                        server == null -> ServerScreen(t, busy) { url, token ->
                            runOnce {
                                service.setServer(url)
                                setupToken = token
                                trustStore.setSetupToken(token)
                                server = trustStore.getServer()
                            }
                        }

                        // ---- this phone does not hold the vault (yet), or its fingerprint key was invalidated
                        (!hasVault || restoring) && setup == Setup.LINK -> LinkScreen(t, link?.qrText) {
                            linkJob?.cancel()
                            setup = Setup.HAVE_VAULT
                        }

                        (!hasVault || restoring) && setup == Setup.CODE_RESTORE -> RestoreScreen(
                            t, busy,
                            onCancel = { setup = Setup.HAVE_VAULT },
                            onStartOver = { setup = Setup.START },
                            onRestore = ::restoreWithCode,
                        )

                        !hasVault && setup == Setup.CREATE_WITH_CODE ->
                            RecoveryKeyScreen(t, busy, note = null, onCancel = { setup = Setup.START }) { createVault(it) }

                        restoring || (!hasVault && setup == Setup.HAVE_VAULT) -> HaveVaultScreen(
                            t, busy,
                            onOtherPhone = ::startLink,
                            onPasskey = ::restoreWithPasskey,
                            onCode = { setup = Setup.CODE_RESTORE },
                            onBack = { if (restoring) restoring = false else setup = Setup.START },
                        )

                        !hasVault -> if (passkeyFailed) SimpleStepScreen(
                            t,
                            title = t("جهّز خزنتك", "Set up your vault"),
                            text = t("ما اشتغل مفتاح المرور على هذا الجوال. أكمل بمفتاح مكتوب.", "The passkey did not work on this phone. Continue with a written key."),
                            action = t("حاول مرة ثانية", "Try again"),
                            busy = busy,
                            onAction = { createVault(null) },
                            other = t("أكمل بمفتاح مكتوب", "Continue with a written key"),
                            onOther = { setup = Setup.CREATE_WITH_CODE },
                        ) else StartScreen(
                            t,
                            onCreate = { createVault(null) },
                            onHaveVault = { setup = Setup.HAVE_VAULT },
                            onChangeServer = {
                                trustStore.setServer(null)
                                server = null
                            },
                        )

                        // ---- after restoring with a written key on a new phone: a new key and a new way back
                        rotateKey && useCode -> RecoveryKeyScreen(t, busy, note = null, onCancel = { useCode = false }) { replaceKey(it) }

                        rotateKey -> SimpleStepScreen(
                            t,
                            title = t("أوقف جوالك القديم", "Turn off your old phone"),
                            text = t(
                                "نغيّر مفتاح الخزنة حتى لا يفتحها الجوال القديم. بعدها اربط كمبيوتراتك من جديد.",
                                "The vault key is replaced so the old phone cannot open it. Pair your computers again afterwards.",
                            ),
                            action = t("متابعة", "Continue"),
                            busy = busy || recovery == null,
                            onAction = { replaceKey(null) },
                            other = if (passkeyFailed) t("أكمل بمفتاح مكتوب", "Continue with a written key") else null,
                            onOther = { useCode = true },
                        )

                        editingCode -> RecoveryKeyScreen(
                            t, busy,
                            note = if (recovery?.hasCode == true) t(
                                "المفتاح القديم يتوقف، وتربط كمبيوتراتك من جديد.",
                                "The old key stops working, and you pair your computers again.",
                            ) else t(
                                "احتياط لو ضاعت كل أجهزتك ولم يشتغل حساب قوقل. احفظه بعيداً عن جوالك.",
                                "For when all your devices are gone and Google recovery fails. Keep it away from your phone.",
                            ),
                            onCancel = { editingCode = false },
                        ) { if (recovery?.hasCode == true) replaceKey(it) else addCode(it) }

                        tab == Tab.SCAN && result != null -> ResultScreen(t, result!!) { result = null }

                        // Nothing but the result of the last scan is visible without the fingerprint
                        vk == null -> GateScreen(t, loading = busy, onUnlock = unlock)

                        tab == Tab.SCAN -> ScanScreen(
                            t, busy,
                            hasComputers = devices?.any { it.kind == "browser" } ?: true,
                            onScan = { scanMode = QrScanMode.FILL_ONLY },
                            onAddComputer = { tab = Tab.DEVICES },
                        )

                        tab == Tab.DEVICES -> DevicesScreen(
                            t, devices, trustStore.getDeviceId(),
                            onAddComputer = { scanMode = QrScanMode.PAIRING_ONLY },
                            onAddPhone = { scanMode = QrScanMode.LINK_ONLY },
                            onRemove = { d ->
                                run {
                                    service.revoke(d.id)
                                    devices = service.devices()
                                }
                            },
                        )

                        else -> SettingsScreen(
                            t,
                            server = server.orEmpty(),
                            darkTheme = darkTheme,
                            onDarkTheme = {
                                darkTheme = it
                                trustStore.setDarkTheme(it)
                            },
                            onLanguage = {
                                lang = it
                                trustStore.setLanguage(it)
                            },
                            busy = busy,
                            googleRecovery = recovery?.let { it.passkeyIds.isNotEmpty() },
                            hasCode = recovery?.hasCode == true,
                            onGoogleRecovery = { enablePasskey() },
                            onCode = { editingCode = true },
                            onReplaceKey = { replaceKey(null) },
                            onLock = {
                                tab = Tab.SCAN
                                onLockVault()
                            },
                            version = BuildConfig.VERSION_NAME,
                            autoUpdate = checkUpdates,
                            onAutoUpdate = {
                                checkUpdates = it
                                trustStore.setChecksForUpdates(it)
                            },
                            onCheckUpdate = {
                                runOnce {
                                    say(
                                        if (updater.check()) t("فيه إصدار جديد. اضغط «تحديث» فوق.", "There is a new version. Tap Update above.")
                                        else t("عندك آخر إصدار.", "You have the latest version."),
                                    )
                                }
                            },
                        )
                    }
                }
                }
            }

            // "Add a computer / phone": nothing is trusted before this confirmation AND a biometric
            pending?.let { p ->
                PairingDialog(
                    t, p,
                    onConfirm = {
                        pending = null
                        runOnce {
                            val vk = oneShotVk(p.label)
                            try {
                                if (p.kind == "phone") service.approvePhone(p, vk) else service.approveComputer(p)
                            } finally {
                                onWipeOneShotVk()
                            }
                            devices = service.devices()
                            say(if (p.kind == "phone") t("تم ربط الجوال", "Phone added") else t("تم ربط الكمبيوتر", "Computer added"))
                        }
                    },
                    onCancel = { pending = null },
                )
            }

            scanMode?.let { mode ->
                QrScannerDialog(
                    mode = mode,
                    title = when (mode) {
                        QrScanMode.FILL_ONLY -> t("امسح الباركود من الكمبيوتر", "Scan the code on the computer")
                        QrScanMode.PAIRING_ONLY -> t("امسح باركود الإضافة", "Scan the code in the extension")
                        QrScanMode.LINK_ONLY -> t("امسح الباركود من الجوال الجديد", "Scan the code on the new phone")
                    },
                    permissionText = t("اسمح باستخدام الكاميرا لمسح الباركود.", "Allow the camera to scan the code."),
                    permissionLabel = t("السماح", "Allow"),
                    cancelLabel = t("إلغاء", "Cancel"),
                    zoomLabel = t("تقريب الكاميرا", "Camera zoom"),
                    onResult = { text ->
                        scanMode = null
                        val fill = ProtocolV2.parseFillQr(text)
                        val pair = ProtocolV2.parsePairQr(text)
                        val phone = ProtocolV2.parseLinkQr(text)
                        when {
                            mode == QrScanMode.FILL_ONLY && fill != null -> scanned(fill)
                            mode == QrScanMode.PAIRING_ONLY && pair != null -> run { pending = service.inspectComputer(pair) }
                            mode == QrScanMode.LINK_ONLY && phone != null -> run { pending = service.inspectPhone(phone) }
                            // A pairing code is never accepted as a sign-in, so it cannot be slipped in
                            pair != null || phone != null -> say(t("هذا باركود ربط. استخدمه من صفحة الأجهزة فقط.", "That is a pairing code. Only use it from Devices."))
                            else -> say(t("هذا الباركود ليس من خزنتي.", "That code is not from this app."))
                        }
                    },
                    onDismiss = { scanMode = null },
                )
            }
        }
    }
}
