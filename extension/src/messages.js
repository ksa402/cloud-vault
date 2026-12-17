/** Turns technical failures into what happened and what to do, in the user's language. */
const RULES = [
  [/Invalid server address|no_server|Failed to fetch.*server/i, 'العنوان غير صحيح، أو السيرفر لا يرد.', 'Wrong address, or the server does not answer.'],
  [/another server/i, 'هذا المتصفح مربوط بسيرفر آخر. سجّل الخروج أولاً.', 'This browser is connected to another server. Sign out first.'],
  [/No trusted phone/i, 'ما فيه جوال موثوق. اربط جوالك من جديد.', 'No trusted phone. Connect your phone again.'],
  [/Already paired/i, 'هذا المتصفح مربوط من قبل.', 'This browser is already connected.'],
  [/clock_skew/i, 'ساعة الجهاز غير مضبوطة. اضبط الوقت تلقائياً.', 'The device clock is wrong. Set the time automatically.'],
  [/rate_limited/i, 'محاولات كثيرة. انتظر قليلاً.', 'Too many attempts. Wait a little.'],
  [/untrusted phone/i, 'رد من جوال غير موثوق. تم رفضه.', 'Answer from an untrusted phone. Refused.'],
  [/did not approve|cancel|closed|user.*denied/i, 'أُلغي تسجيل الدخول.', 'Sign-in was cancelled.'],
  [/redirect_uri|Authorization page could not be loaded/i, 'ما فتحت صفحة قوقل. تأكد من الإنترنت ومن إضافة رابط الرجوع في Google Cloud.', 'Google sign-in did not open. Check the internet and the redirect address in Google Cloud.'],
  [/another Google account/i, 'هذا المتصفح مربوط بحساب قوقل آخر. سجّل الخروج أولاً.', 'This browser is connected to another Google account. Sign out first.'],
  [/Not signed in|session|sign in again|refresh|TOKEN_EXPIRED/i, 'سجّل دخولك من أيقونة الإضافة.', 'Sign in from the extension icon.'],
  [/unpaired|not paired/i, 'اربط جوالك من أيقونة الإضافة.', 'Connect your phone from the extension icon.'],
  [/CSV columns/i, 'الملف ليس تصدير كلمات مرور. لازم يكون فيه عمود للموقع وعمود لكلمة المرور.', 'This is not a password export. It needs a website column and a password column.'],
  [/CSV has no accounts|Invalid CSV/i, 'ما لقينا حسابات في الملف.', 'No accounts found in the file.'],
  [/CSV is too large/i, 'الملف كبير. قسّمه إلى ملفين.', 'The file is too large. Split it in two.'],
  [/HTTPS|Sandbox|top-level|Invalid (frame|save)/i, 'هذه الصفحة غير آمنة للتعبئة.', 'This page is not safe to fill.'],
  [/permission|insufficient/i, 'السيرفر رفض الطلب. تأكد من نشر قواعد Firestore الجديدة.', 'The server refused. Check that the latest Firestore rules are deployed.'],
  [/Failed to fetch|network/i, 'ما فيه اتصال. تأكد من الإنترنت.', 'No connection. Check the internet.'],
  [/HMAC|signature|mismatch|decrypt|OperationError/i, 'بيانات غير موثوقة. تم رفضها.', 'Data could not be verified. Refused.'],
  [/Nothing to save|Ephemeral/i, 'انتهى الوقت. أعد المحاولة.', 'Time ran out. Try again.'],
];

export function friendlyError(err, lang) {
  const raw = String(err?.message || err);
  const hit = RULES.find(([re]) => re.test(raw));
  if (hit) return lang === 'en' ? hit[2] : hit[1];
  return (lang === 'en' ? 'That did not work: ' : 'ما تمت العملية: ') + raw;
}
