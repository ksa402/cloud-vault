const $ = (id) => document.getElementById(id);
const send = (msg) => chrome.runtime.sendMessage(msg);

const TEXT = {
  ar: {
    noServer: ['خزنتي', 'أدخل رابط سيرفر Cloudflare الخاص بخزنتك (الإضافة لا تحتاج رمز تفعيل).', 'متابعة'],
    unpaired: ['اربط جوالك', 'الإضافة غير مربوطة بأي جوال حالياً. اربطها بالباركود لبدء التعبئة.', 'ربط الجوال'],
    revoked: ['اربط جوالك', 'تم فصل هذا المتصفح من الجوال. اضغط «ربط الجوال» لإعادة الربط.', 'ربط الجوال'],
    ready: ['جاهزة', 'افتح أي صفحة دخول وستظهر نافذة التعبئة تحت خانة كلمة المرور.', null],
    pillUnpaired: 'غير مربوطة بالجوال',
    pillRevoked: 'تم فصل هذا المتصفح من الجوال',
    pillReady: 'مربوطة بالجوال ✓',
    showHere: (h) => `إظهار نافذة التعبئة في ${h}`,
    unmuteHere: (h) => `تفعيل وإظهار النافذة في ${h}`,
    mutedTitle: 'المواقع الموقوفة (النافذة معطّلة فيها)',
    enable: 'تفعيل',
    import: 'رفع ملف كلمات المرور',
    guideShow: 'دليل الإعداد الكامل: Cloudflare ورمز التفعيل',
    guideHide: 'إخفاء دليل الإعداد',
    guideLink: 'دليل الإعداد',
    signOut: 'تسجيل الخروج',
    signOutAsk: 'اضغط مرة ثانية للخروج وإلغاء الربط',
    other: 'English',
    guide: [
      [
        '١) تجهيز سيرفرك المجاني على Cloudflare',
        '• أنشئ حساباً مجانياً على dash.cloudflare.com (يفضّل بإيميل وكلمة مرور + تحقق بخطوتين مستقل).\n' +
          '• من مجلد server شغّل الأوامر بالترتيب:\n' +
          '  1. npx wrangler login\n' +
          '  2. npx wrangler d1 create cloud-vault (انسخ database_id لملف wrangler.jsonc)\n' +
          '  3. npx wrangler d1 migrations apply cloud-vault --remote\n' +
          '  4. npx wrangler secret put SETUP_TOKEN (اختر رمز تفعيل قوي من عندك)\n' +
          '  5. npx wrangler deploy ← سيظهر رابط سيرفرك https://...workers.dev',
      ],
      [
        '٢) ما هو رمز التفعيل / الأمان (SETUP_TOKEN)؟',
        'قفل يُستخدم مرة واحدة فقط لحماية سيرفرك الفارغ حتى لا ينشئ شخص غريب خزنته عليه قبلك.\n' +
          'بمجرد إنشاء خزنتك الأولى، يقفل السيرفر نفسه تلقائياً ولا يقبل أي خزنة ثانية.',
      ],
      [
        '٣) متى تضعه — ومتى تتركه فارغاً؟',
        '✅ ضعه فقط: عند إنشاء خزنتك الأولى على سيرفر شخصي فارغ من تطبيق الجوال.\n' +
          '⛔ اتركه فارغاً دائماً عند:\n' +
          '  • ربط إضافة المتصفح (الإضافة لا تحتاج رمز تفعيل أبداً، فقط رابط السيرفر ثم الباركود).\n' +
          '  • استرجاع خزنة قديمة (بالبصمة أو مفتاح الطوارئ).\n' +
          '  • إضافة جوال ثانٍ.',
      ],
      [
        '٤) خطوات التشغيل السريع',
        '1. من تطبيق الجوال: أدخل رابط السيرفر + رمز التفعيل (لأول مرة فقط) ← «إنشاء خزنة جديدة» ← فعّل البصمة.\n' +
          '2. هنا في الإضافة: أدخل نفس رابط السيرفر ← «ربط الجوال» ← امسح الباركود من الجوال.\n' +
          '3. لو أوقفت النافذة في أي موقع، تقدر تعيد تفعيلها بضغطة واحدة من هنا.',
      ],
    ],
  },
  en: {
    noServer: ['Cloud Vault', 'Enter your Cloudflare server URL (the extension never needs a setup code).', 'Continue'],
    unpaired: ['Connect your phone', 'This browser is not connected to any phone yet. Pair it to start filling.', 'Connect phone'],
    revoked: ['Connect your phone', 'This browser was disconnected from your phone. Pair it again to continue.', 'Connect phone'],
    ready: ['Ready', 'Open any sign-in page and Cloud Vault appears right below the password field.', null],
    pillUnpaired: 'Not connected to phone',
    pillRevoked: 'Disconnected from phone',
    pillReady: 'Connected to phone ✓',
    showHere: (h) => `Show fill popup on ${h}`,
    unmuteHere: (h) => `Re-enable popup on ${h}`,
    mutedTitle: 'Muted sites (popup disabled)',
    enable: 'Enable',
    import: 'Upload a password file',
    guideShow: 'Full setup guide: Cloudflare & setup code',
    guideHide: 'Hide setup guide',
    guideLink: 'Setup guide',
    signOut: 'Sign out',
    signOutAsk: 'Click again to sign out and disconnect',
    other: 'العربية',
    guide: [
      [
        '1) Set up your free Cloudflare server',
        '• Create a free account at dash.cloudflare.com (prefer email + password + 2FA separate from Google).\n' +
          '• Inside server/, run in order:\n' +
          '  1. npx wrangler login\n' +
          '  2. npx wrangler d1 create cloud-vault (put database_id in wrangler.jsonc)\n' +
          '  3. npx wrangler d1 migrations apply cloud-vault --remote\n' +
          '  4. npx wrangler secret put SETUP_TOKEN (pick a strong secret code)\n' +
          '  5. npx wrangler deploy → gives you https://...workers.dev',
      ],
      [
        '2) What is the Setup Code (SETUP_TOKEN)?',
        'A one-time lock protecting your empty personal server so no stranger can create a vault on it before you.\n' +
          'Once your first vault exists, the server automatically refuses any second vault.',
      ],
      [
        '3) When to use it — and when NOT to',
        '✅ Enter it ONLY when creating your first vault on an empty personal server in the phone app.\n' +
          '⛔ Leave it blank when:\n' +
          '  • Pairing this browser extension (only needs the server URL + QR scan).\n' +
          '  • Restoring an existing vault (Passkey or written key).\n' +
          '  • Linking a second phone.',
      ],
      [
        '4) Quick start',
        '1. Phone app: enter server URL + setup code (first time only) → Create new vault → confirm with fingerprint.\n' +
          '2. Extension: enter the same server URL → Connect phone → scan the QR code from your phone.\n' +
          '3. Any site you mute can be re-enabled in one click from this popup.',
      ],
    ],
  },
};

let lang = 'ar';
let view = 'noServer';
let confirming = false;
let guideOpen = false;
let state = null;

function renderGuide() {
  const t = TEXT[lang];
  const box = $('guideBox');
  box.hidden = !guideOpen;
  $('guideToggle').textContent = guideOpen ? t.guideHide : t.guideShow;
  if (!guideOpen) return;
  box.replaceChildren();
  for (const [heading, body] of t.guide) {
    const h = document.createElement('h3');
    h.textContent = heading;
    const p = document.createElement('p');
    p.textContent = body;
    box.append(h, p);
  }
}

function renderMuted() {
  const t = TEXT[lang];
  const list = state?.mutedSites || [];
  const box = $('mutedBox');
  const container = $('mutedList');
  box.hidden = view !== 'ready' || !list.length;
  if (box.hidden) return;
  $('mutedTitle').textContent = t.mutedTitle;
  container.replaceChildren();
  for (const origin of list) {
    const row = document.createElement('div');
    row.className = 'muted-row';
    const host = document.createElement('span');
    host.className = 'muted-host';
    try {
      host.textContent = new URL(origin).host;
    } catch {
      host.textContent = origin;
    }
    const btn = document.createElement('button');
    btn.className = 'mini-btn';
    btn.textContent = t.enable;
    btn.addEventListener('click', async () => {
      const tabId = state?.currentTab?.origin === origin ? state.currentTab.id : null;
      await send({ type: 'app:unmuteSite', origin, tabId });
      await refresh(false);
    });
    row.append(host, btn);
    container.append(row);
  }
}

async function refresh(verify = true) {
  const s = await send({ type: 'app:status', verify });
  if (!s?.ok) return;
  state = s;
  lang = s.lang;
  view = !s.server ? 'noServer' : !s.paired ? 'unpaired' : 'ready';
  const t = TEXT[lang];
  const key = view === 'unpaired' && s.wasRevoked ? 'revoked' : view;
  const [title, text, button] = t[key];

  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';

  const pill = $('statusPill');
  pill.hidden = view === 'noServer';
  pill.className = `badge-pill${view === 'ready' ? ' ok' : ''}`;
  pill.textContent = view === 'ready' ? t.pillReady : s.wasRevoked ? t.pillRevoked : t.pillUnpaired;

  $('server').hidden = view !== 'noServer';
  $('title').textContent = title;
  $('text').textContent = text;
  $('main').textContent = button || '';
  $('main').hidden = !button;

  // Quick 1-click button on the active HTTPS tab (re-enables a muted site or summons the popup immediately)
  const siteBtn = $('siteAction');
  const tab = s.currentTab;
  const isMutedHere = Boolean(tab && (s.mutedSites || []).includes(tab.origin));
  siteBtn.hidden = view !== 'ready' || !tab;
  if (!siteBtn.hidden) {
    siteBtn.className = isMutedHere ? 'btn' : 'btn quiet';
    siteBtn.textContent = isMutedHere ? t.unmuteHere(tab.host) : t.showHere(tab.host);
  }

  $('import').textContent = t.import;
  $('import').hidden = view !== 'ready';
  $('guideToggle').hidden = view === 'ready';
  $('guideLink').textContent = t.guideLink;
  $('lang').textContent = t.other;
  $('signOut').textContent = t.signOut;
  $('signOut').hidden = !s.paired;
  confirming = false;

  renderMuted();
  renderGuide();
}

$('main').addEventListener('click', async () => {
  $('error').textContent = '';
  if (view === 'unpaired') {
    chrome.tabs.create({ url: chrome.runtime.getURL('pairing.html') });
    return;
  }
  $('main').disabled = true;
  const r = await send({ type: 'app:setServer', server: $('server').value });
  $('main').disabled = false;
  if (!r?.ok) $('error').textContent = r?.error || '';
  await refresh(false);
});

$('siteAction').addEventListener('click', async () => {
  if (!state?.currentTab) return;
  await send({ type: 'app:openInTab', tabId: state.currentTab.id, origin: state.currentTab.origin });
  window.close();
});

$('guideToggle').addEventListener('click', () => {
  guideOpen = !guideOpen;
  renderGuide();
});

$('guideLink').addEventListener('click', () => {
  guideOpen = !guideOpen;
  renderGuide();
  if (guideOpen) $('guideBox').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
});

$('import').addEventListener('click', () => chrome.tabs.create({ url: chrome.runtime.getURL('import.html') }));

$('lang').addEventListener('click', async () => {
  await send({ type: 'app:setPrefs', lang: lang === 'ar' ? 'en' : 'ar' });
  $('error').textContent = '';
  await refresh(false);
});

$('signOut').addEventListener('click', async () => {
  if (!confirming) {
    confirming = true;
    $('signOut').textContent = TEXT[lang].signOutAsk;
    return;
  }
  await send({ type: 'app:signOut' });
  await refresh(false);
});

refresh(true);
