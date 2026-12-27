// The real extension in Edge, the real server code on http://127.0.0.1 (Node's SQLite), a simulated phone.
// node extension/tests/browser.e2e.mjs   (needs Microsoft Edge; Chrome refuses --load-extension)
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import worker from '../../server/src/index.js';
import { createD1 } from '../../server/test/d1-shim.mjs';
import { generateEcdsaKeyPair, generateEcdhKeyPair, exportSpki, toB64u, fromB64u, utf8, signEcdsaRaw, hmacSha256, sha256B64u } from '../src/crypto-core.js';
import { callTranscript, deviceCertTranscript, deviceIdOf, fromJsonB64u, jsonB64u, openRequest, parseFillQr, parsePairQr, pairMacTranscript, sealResponse } from '../src/protocol-v2.js';

// Two independent halves that can run side by side:  browser.e2e.mjs core  |  browser.e2e.mjs save
const PART = process.argv[2] || 'all';
const PORT = PART === 'save' ? 8444 : 8443;
const SITE = `https://localhost:${PORT}`;
const here = path.dirname(fileURLToPath(import.meta.url));
const EDGE = ['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Microsoft/Edge/Application/msedge.exe'].find((p) => fs.existsSync(p));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let bad = 0;
const ck = (n, ok, x = '') => { if (!ok) bad++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${n}${x === '' ? '' : '  -- ' + x}`); };
const kids = [];
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cv-e2e-'));

// ---- server
const env = { DB: createD1(path.join(here, '../../server/migrations/0001_init.sql')) };
const api = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const r = await worker.fetch(new Request('http://127.0.0.1' + req.url, { method: req.method, headers: req.headers, body: chunks.length ? Buffer.concat(chunks) : undefined }), env);
  res.writeHead(r.status, Object.fromEntries(r.headers));
  res.end(Buffer.from(await r.arrayBuffer()));
});
await new Promise((r) => api.listen(0, '127.0.0.1', r));
const SERVER = `http://127.0.0.1:${api.address().port}`;

// ---- a login site over https (self-signed)
const OPENSSL = ['openssl', 'C:/Program Files/Git/usr/bin/openssl.exe', 'C:/Program Files (x86)/Git/usr/bin/openssl.exe'].find((p) => p === 'openssl' ? false : fs.existsSync(p)) || 'openssl';
execFileSync(OPENSSL, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(tmp, 'k.pem'), '-out', path.join(tmp, 'c.pem'), '-days', '2', '-subj', '/CN=localhost'], { stdio: 'ignore' });
const posts = [];
// Like Google: no <form>, username first, a type=button "Next", then a two-step check, all in one page
const SPA = `<body style="margin:40px"><div id=root></div><script>
const css='display:block;width:300px;height:32px';
function user(){root.innerHTML='<input id=u type=email name=identifier autocomplete=username style="'+css+'"><button id=n type=button style="margin-left:400px">Next</button>';n.onclick=pass}
function pass(){root.innerHTML='<input id=p type=password name=Passwd style="'+css+'"><button id=n type=button style="margin-left:400px">Next</button>';
 n.onclick=()=>{p.disabled=true;setTimeout(()=>{if(p.value==='wrong'){p.disabled=false;p.value='';return}
  if(location.hash==='#away'){location.href='https://127.0.0.1:${PORT}/in';return}
  root.innerHTML='<h1>Tap Yes on your phone</h1><input id=otp name=otp type=password><button id=v type=button>Verify</button>'},500)}}
user()</script>`;
const site = https.createServer({ key: fs.readFileSync(path.join(tmp, 'k.pem')), cert: fs.readFileSync(path.join(tmp, 'c.pem')) }, (q, r) => {
  let d = ''; q.on('data', (x) => (d += x)); q.on('end', () => {
    if (q.method === 'POST') posts.push(d);
    r.writeHead(200, { 'Content-Type': 'text/html' });
    if (q.url.startsWith('/spa')) return r.end(SPA);
    r.end(q.url.startsWith('/in') ? '<body><h1>Welcome</h1>' : '<body style="margin:40px"><form action="/in" method="post"><input id=u type=email name=email style="display:block;width:300px;height:32px"><input id=p name=pw type=password style="display:block;width:300px;height:32px;margin-top:10px"><button id=b>Log in</button></form>');
  });
});
await new Promise((r) => site.listen(PORT, '127.0.0.1', r));

// ---- phone (same behaviour as the Android app)
const phone = { sign: await generateEcdsaKeyPair(false), ecdh: await generateEcdhKeyPair(false) };
phone.signPub = toB64u(await exportSpki(phone.sign.publicKey));
phone.ecdhPub = toB64u(await exportSpki(phone.ecdh.publicKey));
phone.id = await deviceIdOf(phone.signPub);
async function pcall(method, p, body) {
  const text = body === undefined ? '' : JSON.stringify(body);
  const time = Date.now();
  const nonce = toB64u(crypto.getRandomValues(new Uint8Array(16)));
  const sig = await signEcdsaRaw(phone.sign.privateKey, utf8(callTranscript(method, p, time, nonce, await sha256B64u(utf8(text)))));
  const r = await fetch(SERVER + p, { method, body: text || undefined, headers: { 'x-cv-device': phone.id, 'x-cv-time': String(time), 'x-cv-nonce': nonce, 'x-cv-sig': toB64u(sig) } });
  const j = await r.json();
  if (!r.ok) throw new Error(j.error);
  return j;
}
const vaultId = (await pcall('POST', '/v1/vaults', { phone: { signPub: phone.signPub, ecdhPub: phone.ecdhPub, label: 'Pixel', cert: toB64u(new Uint8Array(64)) } })).vaultId;
const certFor = async (kind, d) => toB64u(await signEcdsaRaw(phone.sign.privateKey, utf8(deviceCertTranscript(vaultId, kind, d.signPub, d.ecdhPub, d.label))));
async function scan(qrText, accounts) {
  const { id, hash } = parseFillQr(qrText);
  const r = await pcall('GET', `/v1/requests/${id}`);
  const { devices } = await pcall('GET', '/v1/devices');
  const o = await openRequest({ body: r.body, expectHash: hash, phoneId: phone.id, phoneEcdhPriv: phone.ecdh.privateKey, browserSignPub: devices.find((d) => d.id === r.fromDevice).signPub });
  if (r.kind !== 'fill') { await pcall('POST', `/v1/requests/${id}/answer`, { status: 'stored' }); return o.payload; }
  const response = await sealResponse({ id, hash, shared: o.shared, phoneId: phone.id, signKey: phone.sign.privateKey, payload: { origin: o.payload.origin, accounts } });
  await pcall('POST', `/v1/requests/${id}/answer`, { status: 'approved', response });
  return o.payload;
}

// ---- Edge with the extension
const prof = path.join(tmp, 'edge');
const ext = path.resolve(here, '..');
kids.push(spawn(EDGE, ['--headless=new', '--no-first-run', '--ignore-certificate-errors', '--remote-debugging-port=0', `--user-data-dir=${prof}`, `--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--window-size=1000,800', 'about:blank'], { stdio: 'ignore' }));
let dp;
for (let i = 0; i < 100 && !dp; i++) { await sleep(200); try { dp = fs.readFileSync(path.join(prof, 'DevToolsActivePort'), 'utf8').split('\n')[0]; } catch {} }
const cdp = (ws) => new Promise((res) => { const s = new WebSocket(ws); let id = 0; const p = new Map(); s.onmessage = (m) => { const d = JSON.parse(m.data); if (p.has(d.id)) p.get(d.id)(d); }; s.onopen = () => res({ send: (method, params = {}) => new Promise((r) => { p.set(++id, r); s.send(JSON.stringify({ id, method, params })); }) }); });
const open = async (u) => { const n = await (await fetch(`http://127.0.0.1:${dp}/json/new?about:blank`, { method: 'PUT' })).json(); const c = await cdp(n.webSocketDebuggerUrl); await c.send('Page.enable'); await c.send('Page.navigate', { url: u }); await c.send('Page.bringToFront'); await sleep(1600); return c; };
const ev = async (c, e) => { const r = await c.send('Runtime.evaluate', { expression: e, awaitPromise: true, returnByValue: true }); if (r.result?.exceptionDetails) throw new Error(JSON.stringify(r.result.exceptionDetails).slice(0, 300)); return r.result?.result?.value; };

try {
  let id;
  for (let i = 0; i < 40 && !id; i++) {
    for (const x of await (await fetch(`http://127.0.0.1:${dp}/json/list`)).json()) {
      const m = /^chrome-extension:\/\/([a-p]{32})\/background\.js/.exec(x.url);
      if (m) { const c = await open(`chrome-extension://${m[1]}/app.html`); if (/خزنتي/.test((await ev(c, 'document.title')) || '')) { id = m[1]; break; } }
    }
    if (!id) await sleep(250);
  }
  ck('extension loaded', !!id);
  const pop = await open(`chrome-extension://${id}/app.html`);
  ck('first step asks for the server', await ev(pop, `!document.getElementById('server').hidden`));
  ck('first step offers setup guide', await ev(pop, `!document.getElementById('guideToggle').hidden`));
  await ev(pop, `document.getElementById('server').value=${JSON.stringify(SERVER)}; document.getElementById('main').click()`);
  await sleep(1500);
  ck('server accepted, next step is the phone', /اربط/.test(await ev(pop, `document.getElementById('title').textContent`)), await ev(pop, `document.getElementById('title').textContent+' '+document.getElementById('error').textContent`));
  ck('unpaired extension shows warning badge', (await ev(pop, `chrome.action.getBadgeText({})`)) === '!');

  const pair = await open(`chrome-extension://${id}/pairing.html`);
  const qr = await ev(pair, `chrome.storage.session.get('activePairing').then(r=>r.activePairing)`);
  ck('pairing page shows a code', await ev(pair, `!!document.querySelector('#qr svg')`));
  // the phone scans: it needs the secret from the QR, rebuilt here from what the page holds
  const qrText = `cvpair:2|${qr.pairId}|${qr.fp}|${qr.secret}`;
  const pq = parsePairQr(qrText);
  const box = await (await fetch(`${SERVER}/v1/pairings/${pq.pairId}`)).json();
  const d = fromJsonB64u(box.payload);
  await pcall('POST', '/v1/devices', { kind: 'browser', signPub: d.signPub, ecdhPub: d.ecdhPub, label: d.label, cert: await certFor('browser', d) });
  const phones = [{ id: phone.id, signPub: phone.signPub, ecdhPub: phone.ecdhPub, label: 'Pixel' }];
  const mac = await hmacSha256(pq.secret, pairMacTranscript(pq.pairId, pq.fp, vaultId, phones));
  await pcall('POST', `/v1/pairings/${pq.pairId}/answer`, { answer: jsonB64u({ vaultId, phones, mac: toB64u(mac) }) });
  await sleep(3500);
  ck('extension paired', /تم الربط/.test(await ev(pair, `document.getElementById('title').textContent`)), await ev(pair, `document.getElementById('title').textContent+' '+document.getElementById('status').textContent`));
  ck('paired extension clears warning badge', (await ev(pop, `chrome.action.getBadgeText({})`)) === '');
  ck('device label is readable', /Edge|Chrome|Microsoft/.test(d.label), d.label);

  let pg = await open(SITE + '/');
  const click = async (x, y) => { for (const type of ['mousePressed', 'mouseReleased']) await pg.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 }); };
  const IW = await ev(pg, 'innerWidth');
  // Panel now anchors directly below #p (password field) at left = pBox.left, top = pBox.bottom + 6 (compact 236px panel)
  const pBox = JSON.parse(await ev(pg, `JSON.stringify(document.querySelector('#p').getBoundingClientRect())`));
  // In RTL 236px compact panel: "Yes" is on right half (~left + 170), "No" on left half (~left + 64), around top + 70
  const YES = [pBox.left + 170, pBox.bottom + 6 + 70];
  const NO = [pBox.left + 64, pBox.bottom + 6 + 70];
  // In RTL footer row: "Suggest password" is on right, "Disable here" is on left (~left + 36, top + 104)
  const MUTE = [pBox.left + 36, pBox.bottom + 6 + 104];
  ck('the page cannot reach the extension', !(await ev(pg, `typeof chrome!=='undefined'&&!!chrome.runtime?.sendMessage`)));
  if (PART !== 'save') {
  await click(...YES); await sleep(2500);
  const pend = async () => Object.entries((await ev(pop, `chrome.storage.session.get('pendingFills').then(r=>r.pendingFills)`)) || {})[0];
  let p = await pend();
  ck('Yes creates a request (popup anchored near password field)', !!p);
  const qrFor = (pp) => `cvfill:2|${pp[0]}|${pp[1].hash}`;
  const seen = await scan(qrFor(p), [{ username: 'me@example.com', password: 'S3cret-Test!' }]);
  ck('phone reads the exact site', seen.origin === SITE);
  const body = env.DB._raw.prepare('SELECT body FROM requests').get()?.body || '';
  ck('server never sees the site', !Buffer.from(body, 'base64url').toString().includes('localhost'));
  await sleep(3500);
  ck('filled and signed in', posts.at(-1) === 'email=me%40example.com&pw=S3cret-Test%21', posts.at(-1));
  ck('request removed from server', env.DB._raw.prepare('SELECT COUNT(*) n FROM requests').get().n === 0);

  pg = await open(SITE + '/');
  await click(...YES); await sleep(2500);
  p = await pend();
  await scan(qrFor(p), [{ username: 'first@example.com', password: 'P1' }, { username: 'second@example.com', password: 'P2' }]);
  await sleep(3000);
  // Multi-account chooser stays anchored below #p: second account's button is on the left side in RTL
  await click(pBox.left + 32, pBox.bottom + 6 + 109); await sleep(2500);
  ck('several accounts: the chosen one signs in', posts.at(-1) === 'email=second%40example.com&pw=P2', posts.at(-1));

  // Per-site mute and 1-click re-enable from the extension popup
  pg = await open(SITE + '/');
  await click(...MUTE); await sleep(700);
  const mutedList = await ev(pop, `chrome.storage.local.get('mutedSites').then(r=>r.mutedSites||[])`);
  ck('mute button persists site in mutedSites', mutedList.includes(SITE));
  await ev(pop, `chrome.runtime.sendMessage({type:'app:unmuteSite',origin:'${SITE}'})`);
  await sleep(300);
  const afterUnmute = await ev(pop, `chrome.storage.local.get('mutedSites').then(r=>r.mutedSites||[])`);
  ck('unmute removes site from mutedSites', !afterUnmute.includes(SITE));

  // save a login typed by hand
  pg = await open(SITE + '/');
  await click(...NO); await sleep(700); // "No"
  await ev(pg, `document.getElementById('u').value='new@example.com';document.getElementById('p').value='Typed-By-Hand-1'`);
  const b = JSON.parse(await ev(pg, `JSON.stringify(document.querySelector('#b').getBoundingClientRect())`));
  await click(b.left + 10, b.top + 10); await sleep(3000);
  const ses = await ev(pop, `chrome.storage.session.get(null).then(JSON.stringify)`);
  ck('typed password waits only as ciphertext', ses.includes('preparedSave') && !ses.includes('Typed-By-Hand-1'));
  // Save prompt after navigating to /in (no input fields) falls back to top-right corner (236px panel; 2-line prompt)
  await click(IW - 20 - 11 - 52, 100); await sleep(2500);
  const sentId = Object.keys((await ev(pop, `chrome.storage.session.get('sent').then(r=>r.sent)`)) || {})[0];
  const hash = env.DB._raw.prepare('SELECT body FROM requests WHERE id = ?').get(sentId)?.body;
  const inner = JSON.parse(fromJsonB64u(hash).p);
  const got = await scan(`cvfill:2|${sentId}|${await sha256B64u(utf8(fromJsonB64u(hash).p))}`, []);
  ck('save reaches the phone after consent', got.password === 'Typed-By-Hand-1' && inner.kind === 'save');
  await sleep(2500);

  }

  if (PART !== 'core') {
  // Google-like login: nothing is ever submitted
  const at = async (sel) => { const r = JSON.parse(await ev(pg, `JSON.stringify(document.querySelector('${sel}').getBoundingClientRect())`)); await click(r.left + 10, r.top + 10); };
  const key = async (k, code) => { for (const type of ['keyDown', 'keyUp']) await pg.send('Input.dispatchKeyEvent', { type, key: k, code: k, windowsVirtualKeyCode: code }); };
  const type = (text) => pg.send('Input.insertText', { text });
  const prepared = () => ev(pop, `chrome.storage.session.get('preparedSave').then(r=>r.preparedSave?.envelope.id||null)`);
  // the window lives in a closed shadow root: its host element is the only trace on the page
  const windowOpen = () => ev(pg, `[...document.documentElement.children].some(e=>e.localName.startsWith('x-'))`);
  const spaLogin = async (hash, pass) => {
    await pg.send('Page.navigate', { url: 'about:blank' });
    await pg.send('Page.navigate', { url: SITE + '/spa' + hash }); await sleep(1300);
    await at('#u'); await sleep(400); await type('spa@example.com'); await at('#n'); await sleep(500);
    await at('#p'); await sleep(300); await key('Escape', 27); await type(pass);
  };
  await ev(pop, `chrome.storage.session.set({preparedSave:null,sent:{}})`);
  await spaLogin('', 'wrong'); await at('#n'); await sleep(1800);
  ck('wrong password: no question', !(await windowOpen()));
  await at('#p'); await sleep(300); await key('Escape', 27); await type('Spa-Pass-1');
  await at('#n'); await sleep(2200);
  ck('no-form login: asks to save on the two-step page', await windowOpen());
  const before = await prepared();
  await ev(pg, `document.getElementById('otp').value='123456'`); await at('#v'); await sleep(700);
  ck('a one-time code does not replace the password', before && (await prepared()) === before);
  const st = await ev(pop, `chrome.storage.session.get(null).then(JSON.stringify)`);
  ck('typed password is never stored readable', !st.includes('Spa-Pass-1'));
  await click(IW - 20 - 11 - 52, 100); await sleep(2000);
  const spaId = Object.keys((await ev(pop, `chrome.storage.session.get('sent').then(r=>r.sent)`)) || {})[0];
  const spaBody = spaId && env.DB._raw.prepare('SELECT body FROM requests WHERE id = ?').get(spaId)?.body;
  const spa = spaBody ? await scan(`cvfill:2|${spaId}|${await sha256B64u(utf8(fromJsonB64u(spaBody).p))}`, []) : {};
  ck('two-step login saved with its username', spa.username === 'spa@example.com' && spa.password === 'Spa-Pass-1' && spa.origin === SITE, JSON.stringify({ u: spa.username, o: spa.origin }));
  await sleep(1500);
  await spaLogin('#away', 'Spa-Pass-2');
  await key('Enter', 13);
  ck('Enter prepares the save', await (async () => { for (let i = 0; i < 20; i++) { if (await prepared()) return true; await sleep(100); } return false; })());
  await at('#n'); await sleep(2800);
  ck('login that ends on another site still asks', (await ev(pg, 'location.hostname')) === '127.0.0.1' && (await windowOpen()));
  await ev(pop, `chrome.storage.session.set({preparedSave:null,sent:{}})`);

  }

  if (PART !== 'save') {
  // CSV import page
  fs.writeFileSync(path.join(tmp, 't.csv'), 'name,url,username,password\n' + [...Array(300)].map((_, i) => `S${i},https://s${i}.example.com,u${i},Csv-${i}`).join('\n'));
  const imp = await open(`chrome-extension://${id}/import.html`);
  const doc = await imp.send('DOM.getDocument');
  const fi = await imp.send('DOM.querySelector', { nodeId: doc.result.root.nodeId, selector: '#file' });
  await imp.send('DOM.setFileInputFiles', { files: [path.join(tmp, 't.csv')], nodeId: fi.result.nodeId });
  await sleep(700);
  await ev(imp, `document.getElementById('main').click()`); await sleep(3000);
  const impId = Object.keys((await ev(pop, `chrome.storage.session.get('sent').then(r=>r.sent)`)) || {})[0];
  const impBody = env.DB._raw.prepare('SELECT body FROM requests WHERE id = ?').get(impId)?.body;
  const impGot = await scan(`cvfill:2|${impId}|${await sha256B64u(utf8(fromJsonB64u(impBody).p))}`, []);
  ck('CSV: 300 accounts reach the phone', impGot.entries.length === 300);
  await sleep(3000);
  ck('CSV page says done', /تم حفظ/.test(await ev(imp, `document.getElementById('title').textContent`)));
  }
  const left = await ev(pop, `Promise.all([chrome.storage.local.get(null),chrome.storage.session.get(null)]).then(JSON.stringify)`);
  ck('no password left in extension storage', !/Csv-|S3cret|Typed-By|"P2"|Spa-Pass/.test(left));

  // the phone removes this browser: opening the popup IMMEDIATELY detects revocation without needing to visit a login page!
  const { devices } = await pcall('GET', '/v1/devices');
  await pcall('POST', `/v1/devices/${devices.find((x) => x.kind === 'browser').id}/revoke`);
  const pop2 = await open(`chrome-extension://${id}/app.html`);
  ck('a removed browser asks to pair again immediately on popup open', /اربط/.test(await ev(pop2, `document.getElementById('title').textContent`)), await ev(pop2, `document.getElementById('title').textContent`));
  ck('revoked browser restores warning badge', (await ev(pop2, `chrome.action.getBadgeText({})`)) === '!');
} catch (e) {
  bad++;
  console.log('HARNESS ERROR', e);
} finally {
  console.log(bad ? `${bad} FAILED` : 'ALL PASSED');
  kids.forEach((k) => k.kill());
  api.close(); site.close();
  setTimeout(() => process.exit(bad ? 1 : 0), 800);
}
