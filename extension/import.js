import { csvToAccounts } from './src/csv.js';
import { friendlyError } from './src/messages.js';
import { renderQrSvgElement } from './src/qr.js';

const $ = (id) => document.getElementById(id);
const send = (msg) => chrome.runtime.sendMessage(msg);
const TEXT = {
  ar: {
    title: 'انقل كلمات مرورك',
    text: 'صدّر كلمات المرور من متصفحك كملف CSV، ثم اختره هنا.',
    choose: 'اختيار الملف',
    found: (n) => `عدد الحسابات: ${n}`,
    skipped: (n) => (n ? `عدد السطور المتروكة: ${n}، لأنها بدون موقع أو كلمة مرور.` : 'كلها جاهزة للحفظ.'),
    save: 'حفظ في خزنتي',
    working: 'جارٍ التشفير والرفع',
    scan: 'امسح الباركود من تطبيق خزنتي',
    scanText: 'مرة واحدة تكفي لحفظ كل الحسابات.',
    left: (s) => `ينتهي خلال ${s} ثانية`,
    done: 'تم حفظ حساباتك',
    doneText: 'احذف ملف CSV من جهازك الآن، لأن كلمات المرور فيه مكشوفة.',
    failed: 'ما تم الحفظ',
    failedText: 'السبب مكتوب على شاشة الجوال.',
    expiredText: 'انتهى الوقت قبل المسح.',
    saving: 'بانتظار الجوال',
    again: 'إعادة المحاولة',
    other: 'اختيار ملف آخر',
  },
  en: {
    title: 'Bring your passwords',
    text: 'Export the passwords from your browser as a CSV file, then choose it here.',
    choose: 'Choose file',
    found: (n) => `Accounts found: ${n}`,
    skipped: (n) => (n ? `Rows left out: ${n}. They have no website or no password.` : 'All of them can be saved.'),
    save: 'Save in Cloud Vault',
    working: 'Encrypting and uploading',
    scan: 'Scan the code with the Cloud Vault app',
    scanText: 'One scan saves all the accounts.',
    left: (s) => `Expires in ${s} s`,
    done: 'Your accounts are saved',
    doneText: 'Delete the CSV file from this computer now: the passwords in it are readable.',
    failed: 'Nothing was saved',
    failedText: 'The reason is on your phone.',
    expiredText: 'Time ran out before the code was scanned.',
    saving: 'Waiting for the phone',
    again: 'Try again',
    other: 'Choose another file',
  },
};
const info = await send({ type: 'app:status' });
const lang = info?.lang === 'en' ? 'en' : 'ar';
const t = TEXT[lang];
document.documentElement.lang = lang;
document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';

let accounts = null;
let action = null;
let timer = null;

function show(title, text, button, onClick) {
  clearInterval(timer);
  $('title').textContent = title;
  $('text').textContent = text;
  $('status').textContent = '';
  $('error').textContent = '';
  $('qr').hidden = true;
  $('qr').textContent = '';
  $('main').hidden = !button;
  $('main').textContent = button || '';
  action = onClick;
}
const choose = () => $('file').click();
const fail = (err) => {
  show(t.title, t.text, t.other, choose);
  $('error').textContent = err;
};

$('main').addEventListener('click', () => action?.());
$('file').addEventListener('change', async () => {
  const [file] = $('file').files;
  if (!file) return;
  try {
    const { entries, skipped } = csvToAccounts(await file.text());
    if (!entries.length) throw new Error('CSV has no accounts');
    accounts = entries;
    show(t.found(entries.length), t.skipped(skipped), t.save, upload);
  } catch (err) {
    fail(friendlyError(err, lang));
  }
  $('file').value = '';
});

async function upload() {
  show(t.working, '', null, null);
  const res = await send({ type: 'import:start', entries: accounts });
  if (!res?.ok) {
    show(t.failed, '', t.again, upload);
    $('error').textContent = res?.error || '';
    return;
  }
  show(t.scan, t.scanText, null, null);
  $('qr').replaceChildren(renderQrSvgElement(document, res.qrText, 284));
  $('qr').hidden = false;
  let asking = false; // the server holds each poll open until something happens
  const tick = async () => {
    if (asking) {
      // keep the countdown moving while the server holds the poll open
      if (!$('qr').hidden) $('status').textContent = (Math.ceil((res.expiresAt - Date.now()) / 1000) > 0 ? t.left(Math.ceil((res.expiresAt - Date.now()) / 1000)) : t.saving);
      return;
    }
    asking = true;
    try {
      await step();
    } finally {
      asking = false;
    }
  };
  const step = async () => {
    const r = await send({ type: 'import:poll', requestId: res.requestId });
    if (r?.ok && r.status === 'stored') {
      accounts = null; // the readable copy in this page goes away too
      show(t.done, t.doneText, null, null);
    } else if (r?.ok && r.status !== 'pending') {
      show(t.failed, r.status === 'rejected' ? t.failedText : t.expiredText, t.again, upload);
    } else {
      const left = Math.ceil((res.expiresAt - Date.now()) / 1000);
      $('status').textContent = left > 0 ? t.left(left) : t.saving;
    }
  };
  timer = setInterval(tick, 1500);
  await tick();
}

show(t.title, t.text, t.choose, choose);
