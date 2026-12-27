package com.cloudvault.app.data

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.core.content.IntentCompat
import com.cloudvault.app.BuildConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/** A published version of the app. `sha256` is what GitHub says the file must hash to. */
data class AppRelease(val version: String, val url: String, val size: Long, val sha256: String?)

class UpdateException(val kind: Kind) : Exception(kind.name) {
    enum class Kind { OFFLINE, BAD_FILE, OTHER_KEY, INSTALL_FAILED }
}

/** "v1.10.0" is newer than "1.9.3". Anything that is not a plain version is never newer. */
fun isNewerVersion(candidate: String, installed: String): Boolean {
    fun parts(v: String) = v.removePrefix("v").takeIf { it.matches(Regex("""\d{1,6}(\.\d{1,6}){0,3}""")) }?.split('.')?.map { it.toInt() }
    val a = parts(candidate) ?: return false
    val b = parts(installed) ?: return false
    for (i in 0 until maxOf(a.size, b.size)) {
        val d = a.getOrElse(i) { 0 }.compareTo(b.getOrElse(i) { 0 })
        if (d != 0) return d > 0
    }
    return false
}

/** Reads GitHub's "latest release" answer; null when it has no app file from this project. */
fun parseRelease(json: JSONObject): AppRelease? {
    if (json.optBoolean("draft") || json.optBoolean("prerelease")) return null
    val assets = json.optJSONArray("assets") ?: return null
    for (i in 0 until assets.length()) {
        val a = assets.getJSONObject(i)
        val url = a.optString("browser_download_url")
        if (!a.optString("name").matches(Regex("""cloud-vault-android-v[\d.]+\.apk""")) || !url.startsWith(Updater.DOWNLOADS)) continue
        val sha = a.optString("digest").removePrefix("sha256:").lowercase().takeIf { it.matches(Regex("[0-9a-f]{64}")) }
        return AppRelease(json.optString("tag_name").removePrefix("v"), url, a.optLong("size"), sha)
    }
    return null
}

/**
 * Finds new versions on the project's GitHub releases and installs them when the user says so.
 *
 * Nothing about the vault is sent. A file is offered to Android only if it is this app, newer, and signed
 * with the key that signed the installed app; Android checks the same again and asks the user.
 * One instance per process, so turning the screen does not interrupt a download.
 */
class Updater private constructor(private val context: Context) {
    companion object {
        const val LATEST = "https://api.github.com/repos/ksa402/cloud-vault/releases/latest"
        const val DOWNLOADS = "https://github.com/ksa402/cloud-vault/releases/download/"
        private const val MAX_APK = 150L * 1024 * 1024
        private const val RECHECK_MS = 12 * 60 * 60_000L
        private const val ACTION = "com.cloudvault.app.INSTALL_STATUS"

        @Volatile private var instance: Updater? = null
        fun get(context: Context): Updater = instance ?: synchronized(this) {
            instance ?: Updater(context.applicationContext).also { instance = it }
        }
    }

    enum class Step { IDLE, DOWNLOADING, INSTALLING }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var job: Job? = null
    private var checkedAt = 0L

    var available by mutableStateOf<AppRelease?>(null)
        private set
    var step by mutableStateOf(Step.IDLE)
        private set
    var progress by mutableStateOf(0f)
        private set
    var failure by mutableStateOf<UpdateException?>(null)
        private set

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, intent: Intent) {
            when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
                PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                    // Android's own "update this app?" window
                    val confirm = intent.let { IntentCompat.getParcelableExtra(it, Intent.EXTRA_INTENT, Intent::class.java) } ?: return
                    runCatching { context.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                        .onFailure { step = Step.IDLE }
                }
                PackageInstaller.STATUS_SUCCESS, PackageInstaller.STATUS_FAILURE_ABORTED -> step = Step.IDLE
                PackageInstaller.STATUS_FAILURE_CONFLICT, PackageInstaller.STATUS_FAILURE_INCOMPATIBLE ->
                    fail(UpdateException(UpdateException.Kind.OTHER_KEY))
                else -> fail(UpdateException(UpdateException.Kind.INSTALL_FAILED))
            }
        }
    }

    init {
        ContextCompat.registerReceiver(context, statusReceiver, IntentFilter(ACTION), ContextCompat.RECEIVER_NOT_EXPORTED)
        apkFile().delete() // left over from the previous version
    }

    private fun apkFile() = File(context.cacheDir, "update.apk")

    private fun fail(e: UpdateException) {
        step = Step.IDLE
        failure = e
    }

    fun clearFailure() { failure = null }

    /** Quiet check when the app comes to the front; at most every 12 hours while it stays open. */
    suspend fun checkQuietly() {
        if (checkedAt != 0L && System.currentTimeMillis() - checkedAt in 0 until RECHECK_MS) return
        runCatching { check() }
    }

    /** True when there is a newer version. */
    suspend fun check(): Boolean {
        val release = withContext(Dispatchers.IO) {
            try {
                val conn = open(LATEST, "application/vnd.github+json")
                try {
                    when (conn.responseCode) {
                        200 -> parseRelease(JSONObject(conn.inputStream.bufferedReader().use { it.readText() }))
                        404 -> null // nothing published
                        else -> throw UpdateException(UpdateException.Kind.OFFLINE)
                    }
                } finally {
                    conn.disconnect()
                }
            } catch (e: Exception) {
                throw e as? UpdateException ?: UpdateException(UpdateException.Kind.OFFLINE)
            }
        }
        checkedAt = System.currentTimeMillis()
        available = release?.takeIf { isNewerVersion(it.version, BuildConfig.VERSION_NAME) }
        return available != null
    }

    fun mayInstall() = context.packageManager.canRequestPackageInstalls()

    /** Android's switch "allow this app to install updates". */
    fun permissionScreen() = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}"))

    fun install() {
        val release = available ?: return
        if (job?.isActive == true) return
        failure = null
        progress = 0f
        step = Step.DOWNLOADING
        job = scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val file = apkFile()
                    download(release, file)
                    verify(file)
                    withContext(Dispatchers.Main) { step = Step.INSTALLING }
                    handToAndroid(file)
                    file.delete()
                }
            } catch (e: Exception) {
                apkFile().delete()
                fail(e as? UpdateException ?: UpdateException(UpdateException.Kind.OFFLINE))
            }
        }
    }

    private fun open(url: String, accept: String) = (URL(url).openConnection() as HttpURLConnection).apply {
        connectTimeout = 15_000
        readTimeout = 30_000
        useCaches = false
        setRequestProperty("accept", accept)
        setRequestProperty("user-agent", "cloud-vault-app") // GitHub refuses calls without one
    }

    private suspend fun download(release: AppRelease, file: File) {
        val conn = open(release.url, "application/octet-stream")
        try {
            if (conn.responseCode != 200) throw UpdateException(UpdateException.Kind.OFFLINE)
            val total = conn.contentLengthLong.takeIf { it > 0 } ?: release.size
            val digest = MessageDigest.getInstance("SHA-256")
            var done = 0L
            var shown = 0
            conn.inputStream.use { input ->
                file.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        done += n
                        if (done > MAX_APK) throw UpdateException(UpdateException.Kind.BAD_FILE)
                        digest.update(buf, 0, n)
                        out.write(buf, 0, n)
                        val percent = if (total > 0) (done * 100 / total).toInt().coerceAtMost(100) else 0
                        if (percent != shown) {
                            shown = percent
                            withContext(Dispatchers.Main) { progress = percent / 100f }
                        }
                    }
                }
            }
            val sha = digest.digest().joinToString("") { "%02x".format(it) }
            if (release.sha256 != null && release.sha256 != sha) throw UpdateException(UpdateException.Kind.BAD_FILE)
        } finally {
            conn.disconnect()
        }
    }

    private fun signers(info: PackageInfo?) = info?.signingInfo?.apkContentsSigners.orEmpty().map { it.toCharsString() }.toSet()

    private fun verify(file: File) {
        val pm = context.packageManager
        val flag = PackageManager.GET_SIGNING_CERTIFICATES
        val mine = pm.getPackageInfo(context.packageName, flag)
        val next = pm.getPackageArchiveInfo(file.path, flag) ?: throw UpdateException(UpdateException.Kind.BAD_FILE)
        if (next.packageName != mine.packageName || next.longVersionCode <= mine.longVersionCode) {
            throw UpdateException(UpdateException.Kind.BAD_FILE)
        }
        val keys = signers(next)
        if (keys.isEmpty() || keys != signers(mine)) throw UpdateException(UpdateException.Kind.OTHER_KEY)
    }

    private fun handToAndroid(file: File) = try {
        val installer = context.packageManager.packageInstaller
        installer.mySessions.forEach { runCatching { installer.abandonSession(it.sessionId) } }
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setSize(file.length())
            setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
        }
        val id = installer.createSession(params)
        installer.openSession(id).use { session ->
            session.openWrite("app", 0, file.length()).use { out ->
                file.inputStream().use { it.copyTo(out) }
                session.fsync(out)
            }
            val answer = PendingIntent.getBroadcast(
                context, id, Intent(ACTION).setPackage(context.packageName),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE, // Android adds the result to it
            )
            session.commit(answer.intentSender)
        }
    } catch (e: Exception) {
        throw UpdateException(UpdateException.Kind.INSTALL_FAILED)
    }
}
