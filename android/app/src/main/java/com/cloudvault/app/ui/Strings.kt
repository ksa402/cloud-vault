package com.cloudvault.app.ui

import com.cloudvault.app.crypto.PasskeyException

/** Text in the chosen language: `t("عربي", "English")`. */
class Words(private val lang: String) {
    val isArabic get() = lang == "ar"

    operator fun invoke(ar: String, en: String) = if (isArabic) ar else en

    /** Turns a technical failure into what happened and what to do about it. */
    fun error(e: Throwable): String {
        if (e is StepStopped) return e.message.orEmpty()
        if (e is PasskeyException) return when (e.kind) {
            PasskeyException.Kind.DOMAIN_NOT_LINKED -> this("قوقل ما تعرّف على التطبيق. تأكد من نشر ملف الربط على Firebase Hosting.", "Google did not recognise the app. Check that the link file is on Firebase Hosting.")
            PasskeyException.Kind.UNSUPPORTED -> this("هذا الجوال أو مدير كلمات المرور فيه لا يدعم الاسترجاع بحساب قوقل.", "This phone or its password manager does not support recovery with Google.")
            PasskeyException.Kind.NOT_SYNCED -> this("المفتاح محفوظ على هذا الجوال فقط. اختر «مدير كلمات مرور Google» عند الحفظ.", "The key was saved on this phone only. Choose Google Password Manager when saving.")
            PasskeyException.Kind.NOT_FOUND -> this("ما لقينا المفتاح على هذا الجوال. تأكد أنه داخل بنفس حساب قوقل، أو أكمل بالخيار الثاني.", "The key was not found on this phone. Check that it uses the same Google account, or continue with the other option.")
        }
        val raw = generateSequence(e) { it.cause }.take(4).joinToString(" ") { "${it.javaClass.simpleName} ${it.message}" }
        fun has(vararg parts: String) = parts.any { raw.contains(it, ignoreCase = true) }
        return when {
            has("Invalid server address", "no_server") -> this("العنوان غير صحيح، أو السيرفر لا يرد.", "Wrong address, or the server does not answer.")
            has("clock_skew") -> this("ساعة الجوال غير مضبوطة. فعّل الوقت التلقائي.", "The phone's clock is wrong. Turn on automatic time.")
            has("rate_limited") -> this("محاولات كثيرة. انتظر قليلاً.", "Too many attempts. Wait a little.")
            has("not_found_or_last_phone") -> this("ما تقدر تزيل آخر جوال في الخزنة.", "You cannot remove the last phone of the vault.")
            has("Wrong kind of code") -> this("هذا الباركود لنوع جهاز آخر.", "That code is for another kind of device.")
            has("NOT in this phone") -> this("طلب من كمبيوتر غير مربوط. تم رفضه.", "Request from a computer that is not paired. Refused.")
            has("unauthenticated") -> this("هذا الجوال لم يعد مربوطاً بالخزنة.", "This phone is no longer part of the vault.")
            has("GetCredentialCancellation", "CancellationException") -> ""
            has("NoCredential") -> this("ما فيه حساب قوقل على هذا الجوال. أضفه من إعدادات الجوال.", "No Google account on this phone. Add one in the phone's settings.")
            has("another Google account") -> this("خزنة هذا الجوال تابعة لحساب قوقل آخر. ادخل به.", "This phone's vault belongs to another Google account. Use that one.")
            has("UNAVAILABLE", "offline", "UnknownHost", "network error", "NetworkException") -> this("ما فيه اتصال. تأكد من الإنترنت وأعد المحاولة.", "No connection. Check the internet and try again.")
            has("PERMISSION_DENIED") -> this("السيرفر رفض العملية. تأكد أن قواعد Firestore الجديدة منشورة.", "The server refused. Check that the latest Firestore rules are deployed.")
            has("already has a vault") -> this("هذا الحساب عنده خزنة. أعد فتح التطبيق لاسترجاعها.", "This account already has a vault. Reopen the app to restore it.")
            has("No cloud vault found") -> this("ما فيه خزنة لهذا الحساب.", "This account has no vault.")
            has("does not open this account") -> this("الرمز صحيح الكتابة لكنه ليس لهذه الخزنة.", "That key is not for this vault.")
            has("checksum", "Crockford", "Invalid character") -> this("الرمز فيه خطأ كتابة. راجعه حرفاً حرفاً.", "The key has a typo. Check it character by character.")
            has("ROLLBACK") -> this("السيرفر أرسل بيانات أقدم من المتوقع، فتوقفت العملية لحمايتك.", "The server sent older data than expected, so this was stopped.")
            has("changed elsewhere") -> this("تغيّرت الخزنة للتو. اقفلها وافتحها ثم أعد المحاولة.", "The vault just changed. Lock it, open it and try again.")
            has("index is missing") -> this("بيانات الخزنة ناقصة من السحابة.", "Vault data is missing from the cloud.")
            has("same Google account") -> this("ما لقيت طلب الربط. سجّل دخول الإضافة بنفس حساب قوقل.", "Pairing request not found. Sign in to the extension with the same Google account.")
            has("NOT in this phone") -> this("طلب من كمبيوتر غير مربوط. تم رفضه.", "Request from a computer that is not paired. Refused.")
            has("expired", "no longer pending", "already used", "request not found") -> this("انتهى الطلب. ابدأ من الكمبيوتر من جديد.", "The request ended. Start again on the computer.")
            has("Vault is locked") -> this("انقفلت الخزنة. أعد المحاولة.", "The vault locked. Try again.")
            has("signature", "fingerprint mismatch", "hash mismatch", "AEADBadTag") -> this("بيانات غير موثوقة. تم رفضها.", "Data could not be verified. Refused.")
            else -> this("ما تمت العملية: ", "That did not work: ") + (e.message ?: e.javaClass.simpleName)
        }
    }
}
