package com.cloudvault.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.LifecycleStartEffect
import com.cloudvault.app.crypto.ProtocolV2
import com.cloudvault.app.crypto.VaultCrypto
import com.cloudvault.app.data.*
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

private val Ltr = TextStyle(textDirection = TextDirection.Ltr)

// ---------- the dial: the one signature element ----------

/** Same mark as the launcher icon. */
private fun DrawScope.keyhole(color: Color, unit: Float) {
    val c = center.copy(y = center.y - unit * 0.35f)
    drawCircle(color, unit, c)
    drawPath(
        Path().apply {
            moveTo(c.x - unit * 0.42f, c.y)
            lineTo(c.x + unit * 0.42f, c.y)
            lineTo(c.x + unit * 0.8f, c.y + unit * 2.3f)
            lineTo(c.x - unit * 0.8f, c.y + unit * 2.3f)
            close()
        },
        color,
    )
}

/** Sixty marks like a safe's dial. Lit means open. */
@Composable
internal fun Dial(lit: Float, modifier: Modifier = Modifier, showKeyhole: Boolean, content: @Composable BoxScope.() -> Unit = {}) {
    val on = MaterialTheme.colorScheme.secondary
    val off = MaterialTheme.colorScheme.outlineVariant
    Box(modifier.aspectRatio(1f), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val r = size.minDimension / 2
            repeat(60) { i ->
                val a = (i / 60f * 2 * PI - PI / 2).toFloat()
                val major = i % 5 == 0
                val outer = r * 0.98f
                val inner = r * if (major) 0.86f else 0.91f
                drawLine(
                    if (i < lit * 60) on else off,
                    Offset(center.x + cos(a) * inner, center.y + sin(a) * inner),
                    Offset(center.x + cos(a) * outer, center.y + sin(a) * outer),
                    strokeWidth = r * if (major) 0.028f else 0.016f,
                    cap = StrokeCap.Round,
                )
            }
            drawCircle(off, r * 0.78f, style = Stroke(r * 0.012f))
            if (showKeyhole) keyhole(on, r * 0.15f)
        }
        content()
    }
}

// ---------- shared pieces ----------

@Composable
private fun Page(center: Boolean = false, content: @Composable ColumnScope.() -> Unit) = BoxWithConstraints(Modifier.fillMaxSize()) {
    Column(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).heightIn(min = maxHeight).padding(24.dp),
        verticalArrangement = if (center) Arrangement.spacedBy(16.dp, Alignment.CenterVertically) else Arrangement.spacedBy(16.dp),
        horizontalAlignment = if (center) Alignment.CenterHorizontally else Alignment.Start,
        content = content,
    )
}

@Composable
private fun Title(text: String, center: Boolean = false) = Text(
    text,
    fontSize = 26.sp,
    lineHeight = 36.sp,
    fontWeight = FontWeight.Bold,
    textAlign = if (center) TextAlign.Center else TextAlign.Start,
)

@Composable
private fun Body(text: String, center: Boolean = false) = Text(
    text,
    fontSize = 16.sp,
    lineHeight = 26.sp,
    color = MaterialTheme.colorScheme.onSurfaceVariant,
    textAlign = if (center) TextAlign.Center else TextAlign.Start,
)

@Composable
private fun MainButton(text: String, enabled: Boolean = true, fingerprint: Boolean = false, onClick: () -> Unit) = Button(
    onClick = onClick,
    enabled = enabled,
    modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp),
) {
    if (fingerprint) {
        Icon(Icons.Default.Fingerprint, null)
        Spacer(Modifier.width(10.dp))
    }
    Text(text, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
}

@Composable
internal fun Notice(text: String) = Page(center = true) { Body(text, center = true) }

// ---------- first run ----------

@Composable
internal fun SetupGuideSection(t: Words, expandedDefault: Boolean = false) {
    var open by remember { mutableStateOf(expandedDefault) }
    OutlinedButton(
        onClick = { open = !open },
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            if (open) t("إخفاء دليل الإعداد ورمز الأمان", "Hide setup & security code guide")
            else t("دليل الإعداد الكامل: Cloudflare ورمز التفعيل", "Full setup guide: Cloudflare & setup code"),
            fontSize = 15.sp,
            textAlign = TextAlign.Center,
        )
    }
    if (!open) return
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHighest,
        shape = MaterialTheme.shapes.large,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                t("١) تجهيز سيرفرك المجاني على Cloudflare", "1) Set up your free Cloudflare server"),
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
            )
            Body(
                t(
                    "• أنشئ حساباً مجانياً على dash.cloudflare.com (يفضّل بإيميل وكلمة مرور + تحقق بخطوتين مستقل عن قوقل).\n" +
                        "• افتح الطرفية داخل مجلد server وشغّل الأوامر بالترتيب:\n" +
                        "  1. npx wrangler login\n" +
                        "  2. npx wrangler d1 create cloud-vault\n" +
                        "     (انسخ database_id وضعه في server/wrangler.jsonc)\n" +
                        "  3. npx wrangler d1 migrations apply cloud-vault --remote\n" +
                        "  4. npx wrangler secret put SETUP_TOKEN\n" +
                        "     (اختر رمزاً قوياً من عندك مثل ABCD-1234-EFGH-5678)\n" +
                        "  5. npx wrangler deploy\n" +
                        "• بعد النشر سيعطيك رابط سيرفرك (مثل https://cloud-vault.xxx.workers.dev).",
                    "• Create a free account at dash.cloudflare.com (prefer email + password + 2FA separate from Google).\n" +
                        "• Open a terminal inside server/ and run:\n" +
                        "  1. npx wrangler login\n" +
                        "  2. npx wrangler d1 create cloud-vault\n" +
                        "     (paste database_id into server/wrangler.jsonc)\n" +
                        "  3. npx wrangler d1 migrations apply cloud-vault --remote\n" +
                        "  4. npx wrangler secret put SETUP_TOKEN\n" +
                        "     (pick a strong secret code like ABCD-1234-EFGH-5678)\n" +
                        "  5. npx wrangler deploy\n" +
                        "• Deploy prints your server URL (e.g. https://cloud-vault.xxx.workers.dev).",
                )
            )
            HorizontalDivider()
            Text(
                t("٢) ما هو رمز التفعيل / الأمان (SETUP_TOKEN)؟", "2) What is the Setup Code (SETUP_TOKEN)?"),
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
            )
            Body(
                t(
                    "هو قفل مؤقت يُستخدم مرة واحدة فقط لحماية سيرفرك الفارغ حتى لا يستولي عليه غريب وينشئ خزنته قبلك.\n" +
                        "بمجرد إنشاء خزنتك الأولى، يقفل السيرفر نفسه تلقائياً ولا يقبل أي خزنة أخرى حتى لو عُرف الرمز لاحقاً.",
                    "A one-time lock protecting your empty personal server so no stranger can claim it before you.\n" +
                        "Once your first vault is created, the server permanently refuses new vaults even with the code.",
                )
            )
            HorizontalDivider()
            Text(
                t("٣) متى تكتب رمز التفعيل — ومتى تتركه فارغاً؟", "3) When to enter it — and when to leave it empty"),
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
            )
            Body(
                t(
                    "✅ اكتبه فقط: عند إنشاء خزنتك الأولى على سيرفر شخصي فارغ من تطبيق الجوال.\n" +
                        "⛔ اتركه فارغاً دائماً في هذه الحالات:\n" +
                        "  • عند استرجاع خزنتك (بالبصمة أو مفتاح الطوارئ).\n" +
                        "  • عند ربط جوال ثانٍ.\n" +
                        "  • في إضافة المتصفح (الإضافة لا تطلب رمز تفعيل أبداً).\n" +
                        "  • عند استخدام سيرفر عام مفتوح بدون SETUP_TOKEN.",
                    "✅ Enter it ONLY when creating your very first vault on a brand-new personal server from the phone app.\n" +
                        "⛔ Always leave it empty when:\n" +
                        "  • Restoring an existing vault (Passkey or written key).\n" +
                        "  • Linking a second phone.\n" +
                        "  • Setting up the browser extension (it never uses a setup code).\n" +
                        "  • Using an open server without SETUP_TOKEN.",
                )
            )
            HorizontalDivider()
            Text(
                t("٤) خطوات الربط السريع", "4) Quick pairing steps"),
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
            )
            Body(
                t(
                    "1. في الجوال: أدخل رابط السيرفر + رمز التفعيل (لأول مرة فقط) ← «متابعة» ← «إنشاء خزنة جديدة» ← فعّل البصمة.\n" +
                        "2. في المتصفح: افتح إضافة خزنتي ← أدخل نفس رابط السيرفر فقط ← «ربط الجوال» ← امسح الباركود من الجوال.\n" +
                        "3. افتح أي موقع دخول وستظهر لك نافذة التعبئة مباشرة تحت خانة الدخول.",
                    "1. Phone: enter server URL + setup code (first time only) → Continue → Create a new vault → confirm with fingerprint.\n" +
                        "2. Browser: open Cloud Vault extension → enter the same server URL → Connect phone → scan the QR code with your phone.\n" +
                        "3. Visit any login page and the fill prompt appears right below the sign-in field.",
                )
            )
        }
    }
}

@Composable
internal fun ServerScreen(t: Words, busy: Boolean, initialUrl: String = "", onSave: (String, String) -> Unit) {
    var url by remember { mutableStateOf(initialUrl) }
    var token by remember { mutableStateOf("") }
    Page(center = true) {
        Dial(lit = 1f, Modifier.width(136.dp), showKeyhole = true)
        Text(t("خزنتي", "Cloud Vault"), fontSize = 36.sp, fontWeight = FontWeight.Black)
        Body(t("أدخل رابط سيرفر Cloudflare الخاص بخزنتك.", "Enter your Cloud Vault Cloudflare server address."), center = true)
        OutlinedTextField(
            value = url,
            onValueChange = { url = it.trim() },
            singleLine = true,
            textStyle = Ltr,
            label = { Text(t("رابط السيرفر", "Server URL")) },
            placeholder = { Text("https://your-vault.workers.dev", style = Ltr) },
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri),
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = token,
            onValueChange = { token = it.trim() },
            singleLine = true,
            textStyle = Ltr,
            label = { Text(t("رمز التفعيل (لإنشاء أول خزنة فقط)", "Setup code (first vault creation only)")) },
            supportingText = {
                Text(
                    t(
                        "اختياري: اكتبه مرة واحدة عند إنشاء خزنتك الأولى. اتركه فارغاً عند الاسترجاع أو إضافة جوال ثانٍ.",
                        "Optional: enter once when creating your first vault. Leave blank when restoring or adding a second phone.",
                    )
                )
            },
            modifier = Modifier.fillMaxWidth(),
        )
        MainButton(t("متابعة", "Continue"), enabled = !busy && url.length > 10) { onSave(url, token) }
        SetupGuideSection(t)
    }
}

@Composable
internal fun StartScreen(t: Words, onCreate: () -> Unit, onHaveVault: () -> Unit, onChangeServer: () -> Unit = {}) = Page(center = true) {
    Dial(lit = 1f, Modifier.width(160.dp), showKeyhole = true)
    Text(t("خزنتي", "Cloud Vault"), fontSize = 38.sp, fontWeight = FontWeight.Black)
    Body(t("جوالك هو المفتاح لكلمات مرورك.", "Your phone is the key to your passwords."), center = true)
    Spacer(Modifier.height(4.dp))
    MainButton(t("إنشاء خزنة جديدة", "Create a new vault"), onClick = onCreate)
    OutlinedButton(onClick = onHaveVault, modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
        Text(t("عندي خزنة", "I already have a vault"), fontSize = 17.sp)
    }
    TextButton(onClick = onChangeServer) {
        Text(t("تغيير السيرفر أو رمز التفعيل", "Change server or setup code"))
    }
    SetupGuideSection(t)
}

/** Three ways to get an existing vault onto this phone, the easiest first. */
@Composable
internal fun HaveVaultScreen(t: Words, busy: Boolean, onOtherPhone: () -> Unit, onPasskey: () -> Unit, onCode: () -> Unit, onBack: () -> Unit) = Page(center = true) {
    Title(t("كيف ترجّع خزنتك؟", "How do you get your vault back?"), center = true)
    MainButton(t("من جوالي الثاني", "From my other phone"), enabled = !busy, onClick = onOtherPhone)
    OutlinedButton(onClick = onPasskey, enabled = !busy, modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
        Text(t("بالبصمة (حساب قوقل)", "With fingerprint (Google account)"), fontSize = 16.sp)
    }
    OutlinedButton(onClick = onCode, enabled = !busy, modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
        Text(t("بمفتاح الطوارئ المكتوب", "With the written emergency key"), fontSize = 16.sp)
    }
    TextButton(onClick = onBack, enabled = !busy) { Text(t("رجوع", "Back")) }
}

/** The new phone shows this; the phone that has the vault scans it. */
@Composable
internal fun LinkScreen(t: Words, qrText: String?, onCancel: () -> Unit) = Page(center = true) {
    Title(t("امسح هذا الباركود من جوالك الثاني", "Scan this code with your other phone"), center = true)
    Body(t("في الجوال الثاني: الأجهزة ← إضافة جوال.", "On the other phone: Devices → Add a phone."), center = true)
    Box(
        Modifier.size(260.dp).background(Color.White, MaterialTheme.shapes.large).padding(14.dp),
        contentAlignment = Alignment.Center,
    ) {
        if (qrText == null) CircularProgressIndicator() else QrImage(qrText, Modifier.fillMaxSize())
    }
    TextButton(onClick = onCancel) { Text(t("إلغاء", "Cancel")) }
}

@Composable
internal fun QrImage(text: String, modifier: Modifier) {
    val matrix = remember(text) { com.google.zxing.qrcode.QRCodeWriter().encode(text, com.google.zxing.BarcodeFormat.QR_CODE, 0, 0) }
    Canvas(modifier) {
        val n = matrix.width
        val cell = size.minDimension / n
        for (y in 0 until n) for (x in 0 until n) {
            if (matrix.get(x, y)) drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
        }
    }
}

@Composable
internal fun LoadingScreen(t: Words, onRetry: () -> Unit) {
    var slow by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        delay(4000)
        slow = true
    }
    Page(center = true) {
        CircularProgressIndicator(color = MaterialTheme.colorScheme.secondary)
        if (slow) TextButton(onClick = onRetry) { Text(t("إعادة المحاولة", "Try again")) }
    }
}

/** One thing to do, one button. The second option only shows when it is of use. */
@Composable
internal fun SimpleStepScreen(
    t: Words, title: String, text: String, action: String, busy: Boolean, onAction: () -> Unit, other: String?, onOther: () -> Unit,
    last: String? = null, onLast: () -> Unit = {},
) = Page(center = true) {
    Dial(lit = 0f, Modifier.width(168.dp), showKeyhole = !busy) {
        if (busy) CircularProgressIndicator(Modifier.size(40.dp), color = MaterialTheme.colorScheme.secondary)
    }
    Title(title, center = true)
    Body(text, center = true)
    MainButton(if (busy) t("لحظة", "One moment") else action, enabled = !busy, fingerprint = true, onClick = onAction)
    if (other != null) OutlinedButton(onClick = onOther, enabled = !busy, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text(other, fontSize = 16.sp) }
    if (last != null) TextButton(onClick = onLast, enabled = !busy) { Text(last, color = MaterialTheme.colorScheme.error) }
}

/** Shows a fresh Recovery Key, then hides it and asks for two of its groups. */
@Composable
internal fun RecoveryKeyScreen(t: Words, busy: Boolean, note: String?, onCancel: (() -> Unit)?, onConfirmed: (ByteArray) -> Unit) {
    val raw = remember { VaultCrypto.randomBytes(20) }
    val groups = remember { VaultCrypto.encodeRecoveryKey(raw).split("-") }
    val asked = remember { (0..7).shuffled().take(2).sorted() }
    val answers = remember { mutableStateListOf("", "") }
    var written by remember { mutableStateOf(false) }
    Page {
        if (!written) {
            Title(t("اكتب مفتاح الطوارئ على ورقة", "Write your emergency key on paper"))
            Body(note ?: t("إذا ضاع جوالك، ما ترجع خزنتك إلا بهذا المفتاح. لن يظهر مرة ثانية.", "If you lose this phone, only this key brings your vault back. It is not shown again."))
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHighest,
                contentColor = MaterialTheme.colorScheme.onSurface,
                shape = MaterialTheme.shapes.large,
                modifier = Modifier.fillMaxWidth(),
            ) {
                // The key always reads left to right, whatever the app language
                CompositionLocalProvider(androidx.compose.ui.platform.LocalLayoutDirection provides androidx.compose.ui.unit.LayoutDirection.Ltr) {
                    Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                        groups.withIndex().chunked(2).forEach { row ->
                            Row {
                                row.forEach { (i, g) ->
                                    Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                                        Text("${i + 1}", Modifier.width(28.dp), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 14.sp)
                                        Text(g, fontSize = 24.sp, fontWeight = FontWeight.Bold, letterSpacing = 2.sp)
                                    }
                                }
                                if (row.size == 1) Spacer(Modifier.weight(1f))
                            }
                        }
                    }
                }
            }
            MainButton(t("كتبته", "I wrote it down")) { written = true }
            if (onCancel != null) TextButton(onClick = onCancel, modifier = Modifier.fillMaxWidth()) { Text(t("إلغاء", "Cancel")) }
        } else {
            Title(t("تأكيد المفتاح", "Confirm the key"))
            Body(t("اكتب هاتين المجموعتين من ورقتك.", "Type these two groups from your paper."))
            asked.forEachIndexed { i, g ->
                OutlinedTextField(
                    value = answers[i],
                    onValueChange = { answers[i] = it.trim().take(4).uppercase() },
                    label = { Text(t("المجموعة ${g + 1}", "Group ${g + 1}")) },
                    textStyle = Ltr.copy(fontSize = 22.sp, letterSpacing = 2.sp),
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(KeyboardCapitalization.Characters, autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            MainButton(
                t("تأكيد بالبصمة", "Confirm with fingerprint"),
                enabled = !busy && asked.indices.all { answers[it] == groups[asked[it]] },
                fingerprint = true,
            ) { onConfirmed(raw) }
            TextButton(onClick = { written = false }, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                Text(t("عرض المفتاح مرة ثانية", "Show the key again"))
            }
        }
    }
}

@Composable
internal fun RestoreScreen(t: Words, busy: Boolean, onCancel: (() -> Unit)?, onStartOver: () -> Unit, onRestore: (String) -> Unit) {
    var code by remember { mutableStateOf("") }
    Page {
        Title(t("أدخل مفتاح الطوارئ", "Enter your emergency key"))
        Body(t("المفتاح المكتوب على ورقتك. الشرطات والمسافات ليست ضرورية.", "The key on your paper. Dashes and spaces are optional."))
        OutlinedTextField(
            value = code,
            onValueChange = { code = it.uppercase() },
            textStyle = Ltr.copy(fontSize = 20.sp, letterSpacing = 1.sp),
            keyboardOptions = KeyboardOptions(KeyboardCapitalization.Characters, autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
            minLines = 2,
            modifier = Modifier.fillMaxWidth(),
        )
        MainButton(t("فتح خزنتي", "Open my vault"), enabled = !busy && code.count { it.isLetterOrDigit() } == 34, fingerprint = true) { onRestore(code) }
        if (onCancel != null) TextButton(onClick = onCancel, enabled = !busy, modifier = Modifier.fillMaxWidth()) { Text(t("رجوع", "Back")) }
        TextButton(onClick = onStartOver, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
            Text(t("ضاع المفتاح؟ ابدأ بخزنة جديدة", "Lost the key? Start with a new vault"), color = MaterialTheme.colorScheme.error)
        }
    }
}

/** Fingerprint gate. Asks at once, so opening a section is one touch. */
@Composable
internal fun GateScreen(t: Words, loading: Boolean, onUnlock: () -> Unit) {
    // On every return to the app too. Cancelling does not stop the activity, so it never asks in a loop.
    LifecycleStartEffect(loading) {
        if (!loading) onUnlock()
        onStopOrDispose { }
    }
    Page(center = true) {
        Dial(lit = 0f, Modifier.width(168.dp), showKeyhole = true)
        Title(if (loading) t("جارٍ فتح الخزنة", "Opening the vault") else t("الخزنة مقفلة", "The vault is locked"), center = true)
        MainButton(if (loading) t("إعادة المحاولة", "Try again") else t("افتح بالبصمة", "Open with fingerprint"), fingerprint = !loading, onClick = onUnlock)
    }
}

// ---------- scan ----------

@Composable
internal fun ScanScreen(t: Words, busy: Boolean, hasComputers: Boolean, onScan: () -> Unit, onAddComputer: () -> Unit) = Page(center = true) {
    Dial(lit = 1f, Modifier.widthIn(max = 280.dp).fillMaxWidth(0.8f), showKeyhole = !busy) {
        if (busy) CircularProgressIndicator(Modifier.size(56.dp), color = MaterialTheme.colorScheme.secondary)
    }
    Spacer(Modifier.height(8.dp))
    when {
        busy -> Title(t("لحظة", "One moment"), center = true)
        hasComputers -> {
            Title(t("الخزنة مفتوحة", "The vault is open"), center = true)
            Button(onClick = onScan, modifier = Modifier.fillMaxWidth().heightIn(min = 64.dp)) {
                Icon(Icons.Default.QrCodeScanner, null)
                Spacer(Modifier.width(12.dp))
                Text(t("مسح الباركود", "Scan the code"), fontSize = 19.sp, fontWeight = FontWeight.Bold)
            }
        }
        else -> {
            Title(t("اربط كمبيوترك أولاً", "Add your computer first"), center = true)
            MainButton(t("إضافة كمبيوتر", "Add a computer"), onClick = onAddComputer)
        }
    }
}

/** Says what happened without naming any account. */
@Composable
internal fun ResultScreen(t: Words, result: VaultService.ScanResult, onAgain: () -> Unit) = Page(center = true) {
    val ok = result is VaultService.ScanResult.Sent || result is VaultService.ScanResult.Stored
    Dial(lit = if (ok) 1f else 0f, Modifier.widthIn(max = 240.dp).fillMaxWidth(0.7f), showKeyhole = !ok) {
        if (ok) Icon(Icons.Default.Check, null, Modifier.size(88.dp), tint = MaterialTheme.colorScheme.secondary)
    }
    Spacer(Modifier.height(8.dp))
    when (result) {
        is VaultService.ScanResult.Sent -> {
            Title(t("تم", "Done"), center = true)
            Body(t("كمّل من كمبيوترك.", "Continue on your computer."), center = true)
        }
        is VaultService.ScanResult.Stored -> {
            Title(t("تم الحفظ", "Saved"), center = true)
            Body(
                if (result.count == 0) t("كلها محفوظة من قبل.", "Everything was already saved.")
                else t("الحسابات الجديدة أو المحدّثة: ${result.count}", "New or updated accounts: ${result.count}"),
                center = true,
            )
        }
        is VaultService.ScanResult.Failed -> {
            Title(t("ما تمت العملية", "That did not work"), center = true)
            Body(result.reason, center = true)
        }
        is VaultService.ScanResult.NoAccount -> {
            Title(t("ما فيه حساب محفوظ", "No saved account"), center = true)
            Body(t("ادخل الموقع يدوياً، وتعرض عليك الإضافة حفظه.", "Sign in by hand and the extension offers to save it."), center = true)
        }
    }
    OutlinedButton(onClick = onAgain, modifier = Modifier.heightIn(min = 52.dp)) { Text(t("مسح باركود آخر", "Scan another code"), fontSize = 16.sp) }
}

// ---------- computers ----------

@Composable
internal fun DevicesScreen(
    t: Words,
    devices: List<ProtocolV2.Device>?,
    myId: String?,
    onAddComputer: () -> Unit,
    onAddPhone: () -> Unit,
    onRemove: (ProtocolV2.Device) -> Unit,
) {
    var removing by remember { mutableStateOf<ProtocolV2.Device?>(null) }
    Page {
        Title(t("الأجهزة", "Devices"))
        if (devices == null) CircularProgressIndicator(color = MaterialTheme.colorScheme.secondary)
        devices?.sortedBy { it.kind }?.forEach { d ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(d.label + if (d.id == myId) t(" (هذا الجوال)", " (this phone)") else "", fontWeight = FontWeight.SemiBold, fontSize = 17.sp)
                    Text(
                        (if (d.kind == "phone") t("جوال، ", "Phone, ") else t("كمبيوتر، ", "Computer, ")) +
                            DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(d.createdAt)),
                        fontSize = 14.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (d.id != myId) TextButton(onClick = { removing = d }) { Text(t("إزالة", "Remove"), color = MaterialTheme.colorScheme.error) }
            }
        }
        MainButton(t("إضافة كمبيوتر", "Add a computer"), onClick = onAddComputer)
        OutlinedButton(onClick = onAddPhone, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
            Text(t("إضافة جوال", "Add a phone"), fontSize = 16.sp)
        }
    }
    removing?.let { d ->
        Confirm(
            t,
            title = t("إزالة ${d.label}؟", "Remove ${d.label}?"),
            text = if (d.kind == "phone") t("إذا ضاع، أزِله ثم غيّر مفتاح الخزنة من الإعدادات.", "If it was lost, remove it and then replace the vault key in Settings.")
            else t("ما يقدر يطلب كلمات مرورك بعدها.", "It can no longer request your passwords."),
            action = t("إزالة", "Remove"),
            onConfirm = { onRemove(d) },
            onClose = { removing = null },
        )
    }
}

@Composable
internal fun PairingDialog(t: Words, p: PendingDevice, onConfirm: () -> Unit, onCancel: () -> Unit) = AlertDialog(
    onDismissRequest = onCancel,
    title = { Text(if (p.kind == "phone") t("هل هذا الجوال أمامك الآن؟", "Is this phone in front of you?") else t("هل هذا الكمبيوتر أمامك الآن؟", "Is this computer in front of you?")) },
    text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(p.label, fontWeight = FontWeight.Bold, fontSize = 18.sp)
            Body(
                if (p.kind == "phone") t("سيقدر يفتح كل كلمات مرورك. لا توافق على باركود وصلك في رسالة.", "It will be able to open all your passwords. Never approve a code someone sent you.")
                else t("سيقدر يطلب كلمات مرورك. لا توافق على باركود وصلك في رسالة.", "It will be able to request your passwords. Never approve a code someone sent you.")
            )
        }
    },
    confirmButton = { Button(onClick = onConfirm) { Text(t("نعم، اربطه", "Yes, add it")) } },
    dismissButton = { TextButton(onClick = onCancel) { Text(t("لا", "No")) } },
)

@Composable
internal fun SettingsScreen(
    t: Words,
    server: String,
    darkTheme: Boolean,
    onDarkTheme: (Boolean) -> Unit,
    onLanguage: (String) -> Unit,
    busy: Boolean,
    googleRecovery: Boolean?,
    hasCode: Boolean,
    onGoogleRecovery: () -> Unit,
    onCode: () -> Unit,
    onReplaceKey: () -> Unit,
    onLock: () -> Unit,
    version: String,
    autoUpdate: Boolean,
    onAutoUpdate: (Boolean) -> Unit,
    onCheckUpdate: () -> Unit,
) {

    @Composable
    fun Line(title: String, detail: String? = null, enabled: Boolean = true, trailing: (@Composable () -> Unit)? = null, onClick: () -> Unit) = ListItem(
        headlineContent = { Text(title, fontSize = 17.sp) },
        supportingContent = detail?.let { { Text(it) } },
        trailingContent = trailing,
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.clickable(enabled = enabled, onClick = onClick),
    )

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = 24.dp)) {
        Column(Modifier.padding(horizontal = 16.dp)) {
            Title(t("الإعدادات", "Settings"))
            Text(server.removePrefix("https://"), style = Ltr, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(12.dp))
        Line(t("اللغة", "Language"), trailing = { Text(if (t.isArabic) "العربية" else "English", fontSize = 16.sp) }) { onLanguage(if (t.isArabic) "en" else "ar") }
        Line(t("الوضع الداكن", "Dark theme"), trailing = { Switch(darkTheme, onDarkTheme) }) { onDarkTheme(!darkTheme) }
        HorizontalDivider(Modifier.padding(vertical = 8.dp))
        Line(
            t("الاسترجاع بحساب قوقل", "Recovery with Google"),
            when (googleRecovery) {
                true -> t("مفعّل. خزنتك ترجع لك على أي جوال جديد.", "On. Your vault comes back on a new phone.")
                false -> t("غير مفعّل. اضغط للتفعيل.", "Off. Tap to turn it on.")
                null -> null
            },
            enabled = !busy && googleRecovery == false,
            onClick = onGoogleRecovery,
        )
        Line(
            t("مفتاح طوارئ", "Emergency key"),
            if (hasCode) t("موجود. اضغط لتغييره.", "Set. Tap to change it.") else t("اختياري، تكتبه على ورقة", "Optional, written on paper"),
            enabled = !busy && googleRecovery != null,
            onClick = onCode,
        )
        HorizontalDivider(Modifier.padding(vertical = 8.dp))
        Line(t("تغيير مفتاح الخزنة", "Replace the vault key"), t("بعد ضياع جوال: يوقف الجوال القديم، وتربط الكمبيوترات من جديد", "After losing a phone: stops the old one; computers pair again"), enabled = !busy && googleRecovery != null, onClick = onReplaceKey)
        Line(t("قفل الخزنة", "Lock the vault"), onClick = onLock)
        HorizontalDivider(Modifier.padding(vertical = 8.dp))
        Line(t("البحث عن تحديث", "Check for an update"), t("إصدارك $version", "Your version is $version"), enabled = !busy, onClick = onCheckUpdate)
        Line(t("تنبيهي بالإصدارات الجديدة", "Tell me about new versions"), trailing = { Switch(autoUpdate, onAutoUpdate) }) { onAutoUpdate(!autoUpdate) }
    }
}

/** Above every screen while a newer version is waiting. */
@Composable
internal fun UpdateBanner(t: Words, version: String, step: Updater.Step, progress: Float, onUpdate: () -> Unit) = Surface(
    color = MaterialTheme.colorScheme.surfaceVariant,
    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
) {
    Column(Modifier.fillMaxWidth()) {
        Row(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                when (step) {
                    Updater.Step.IDLE -> t("إصدار جديد $version", "New version $version")
                    Updater.Step.DOWNLOADING -> t("جارٍ التنزيل ${(progress * 100).toInt()}٪", "Downloading ${(progress * 100).toInt()}%")
                    Updater.Step.INSTALLING -> t("وافق على التحديث من نافذة الجوال", "Approve the update in the phone's window")
                },
                Modifier.weight(1f),
            )
            Spacer(Modifier.width(12.dp))
            Button(onClick = onUpdate, enabled = step != Updater.Step.DOWNLOADING) { Text(t("تحديث", "Update")) }
        }
        if (step == Updater.Step.DOWNLOADING) LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth())
    }
}

@Composable
internal fun StartOverDialog(t: Words, onConfirm: () -> Unit, onCancel: () -> Unit) = Confirm(
    t,
    title = t("تبدأ بخزنة جديدة؟", "Start with a new vault?"),
    text = t("الحسابات المحفوظة في الخزنة القديمة تضيع نهائياً.", "The accounts in the old vault are lost for good."),
    action = t("ابدأ من جديد", "Start over"),
    onConfirm = onConfirm,
    onClose = onCancel,
)

@Composable
private fun Confirm(t: Words, title: String, text: String, action: String, onConfirm: () -> Unit, onClose: () -> Unit) = AlertDialog(
    onDismissRequest = onClose,
    title = { Text(title) },
    text = { Body(text) },
    confirmButton = {
        Button(onClick = {
            onClose()
            onConfirm()
        }) { Text(action) }
    },
    dismissButton = { TextButton(onClick = onClose) { Text(t("إلغاء", "Cancel")) } },
)
