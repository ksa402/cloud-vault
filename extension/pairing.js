import { renderQrSvgElement } from './src/qr.js';

const $ = (id) => document.getElementById(id);
const send = (msg) => chrome.runtime.sendMessage(msg);
const TEXT = {
  ar: {
    title: 'اربط جوالك',
    text: 'افتح خزنتي على الجوال، ثم «الأجهزة»، ثم «إضافة كمبيوتر»، وامسح الباركود.',
    left: (s) => `ينتهي خلال ${s} ثانية`,
    done: 'تم الربط',
    doneText: 'افتح صفحة الدخول في أي موقع، وتظهر لك خزنتي.',
    rejected: 'رُفض الربط من الجوال.',
    expired: 'انتهى وقت الباركود.',
    again: 'باركود جديد',
  },
  en: {
    title: 'Connect your phone',
    text: 'Open Cloud Vault on the phone, go to Computers, tap "Add a computer" and scan this code.',
    left: (s) => `Expires in ${s} s`,
    done: 'Phone connected',
    doneText: 'Open the sign-in page of any site and Cloud Vault shows up.',
    rejected: 'The phone rejected this computer.',
    expired: 'The code expired.',
    again: 'New code',
  },
};
let t = TEXT.ar;
let timer = null;

/** "Edge, Windows": what the user recognises on the phone. */
function computerName() {
  const ua = navigator.userAgentData;
  const brand = ua?.brands?.map((b) => b.brand).find((b) => !/chromium|not.?a.?brand/i.test(b)) || 'Chrome';
  return `${brand.replace(/^(Google|Microsoft) /, '')}, ${ua?.platform || 'PC'}`;
}

function stop(message) {
  clearInterval(timer);
  $('qr').hidden = true;
  $('qr').textContent = '';
  $('status').textContent = message;
  $('again').hidden = false;
}

async function start() {
  clearInterval(timer);
  $('again').hidden = true;
  $('status').textContent = '';
  const res = await send({ type: 'pair:start', browserLabel: computerName() });
  if (!res?.ok) return stop(res?.error || '');
  $('qr').replaceChildren(renderQrSvgElement(document, res.qrText, 284));
  $('qr').hidden = false;

  let asking = false; // the server holds each poll open until something happens
  const tick = async () => {
    if (asking) {
      // keep the countdown moving while the server holds the poll open
      if (!$('qr').hidden) $('status').textContent = t.left(Math.max(0, Math.ceil((res.expiresAt - Date.now()) / 1000)));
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
    const left = Math.max(0, Math.ceil((res.expiresAt - Date.now()) / 1000));
    const poll = await send({ type: 'pair:poll' });
    if (!poll?.ok) return stop(poll?.error || '');
    if (poll.status === 'paired') {
      stop('');
      $('again').hidden = true;
      $('title').textContent = t.done;
      $('text').textContent = t.doneText;
      return;
    }
    if (poll.status === 'rejected') return stop(t.rejected);
    if (poll.status !== 'pending' || left <= 0) return stop(t.expired);
    $('status').textContent = t.left(left);
  };
  timer = setInterval(tick, 1500);
  await tick();
}

const status = await send({ type: 'app:status' });
t = TEXT[status?.lang] || TEXT.ar;
document.documentElement.lang = status?.lang || 'ar';
document.documentElement.dir = status?.lang === 'en' ? 'ltr' : 'rtl';
$('title').textContent = t.title;
$('text').textContent = t.text;
$('again').textContent = t.again;
$('again').addEventListener('click', start);
start();
