// The real extension engine against the real server code (Node's SQLite), with simulated phones.
// node --test extension/tests/engine.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import worker from '../../server/src/index.js';
import { createD1 } from '../../server/test/d1-shim.mjs';
import { CloudVaultEngine } from '../src/protocol-engine.js';
import { normalizeOrigin, originsMatchStrict } from '../src/origin-guard.js';
import { csvToAccounts } from '../src/csv.js';
import { generateQrMatrix } from '../src/qr.js';
import { generateEcdsaKeyPair, generateEcdhKeyPair, exportSpki, toB64u, fromB64u, utf8, signEcdsaRaw, hmacSha256, sha256B64u } from '../src/crypto-core.js';
import {
  callTranscript, deviceCertTranscript, deviceIdOf, fromJsonB64u, jsonB64u, openRequest, parseFillQr, parsePairQr,
  pairMacTranscript, sealResponse,
} from '../src/protocol-v2.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const SERVER = 'https://vault.test';

/** Routes fetch() to the worker. Each test gets its own database. */
function startServer() {
  const env = { DB: createD1(path.join(here, '../../server/migrations/0001_init.sql')) };
  globalThis.fetch = async (url, init = {}) => worker.fetch(new Request(url, init), env);
  return env;
}

function memory() {
  const idb = new Map();
  let state = {};
  let session = {};
  const keystore = {
    async getOrCreateIdentityKey() {
      if (!idb.has('sign')) idb.set('sign', await generateEcdsaKeyPair(false));
      const kp = idb.get('sign');
      return { privateKey: kp.privateKey, spki: await exportSpki(kp.publicKey) };
    },
    async getOrCreateEcdhIdentity() {
      if (!idb.has('ecdh')) idb.set('ecdh', await generateEcdhKeyPair(false));
      return { spki: await exportSpki(idb.get('ecdh').publicKey) };
    },
    async destroyIdentityKey() { idb.delete('sign'); idb.delete('ecdh'); },
    async createEphemeralKey(id) {
      const kp = await generateEcdhKeyPair(false);
      idb.set(`eph:${id}`, kp);
      return { privateKey: kp.privateKey, spki: await exportSpki(kp.publicKey) };
    },
    async getEphemeralKey(id) { return idb.get(`eph:${id}`) || null; },
    async deleteEphemeralKey(id) { idb.delete(`eph:${id}`); },
    async clearAllEphemeralKeys() { for (const k of [...idb.keys()]) if (k.startsWith('eph:')) idb.delete(k); },
  };
  const store = {
    async getState() { return structuredClone(state); },
    async setState(p) { state = { ...state, ...p }; },
    async getSession() { return structuredClone(session); },
    async setSession(p) { session = { ...session, ...p }; },
  };
  return { keystore, store, idb, raw: () => ({ state, session }) };
}

/** A phone as the Android app behaves: hardware keys, signed calls, scans QR codes. */
class Phone {
  static async create(label = 'Pixel') {
    const p = new Phone();
    p.sign = await generateEcdsaKeyPair(false);
    p.ecdh = await generateEcdhKeyPair(false);
    p.signPub = toB64u(await exportSpki(p.sign.publicKey));
    p.ecdhPub = toB64u(await exportSpki(p.ecdh.publicKey));
    p.id = await deviceIdOf(p.signPub);
    p.label = label;
    return p;
  }
  get pub() { return { id: this.id, signPub: this.signPub, ecdhPub: this.ecdhPub, label: this.label }; }
  async call(method, p, body) {
    const text = body === undefined ? '' : JSON.stringify(body);
    const time = Date.now();
    const nonce = toB64u(crypto.getRandomValues(new Uint8Array(16)));
    const sig = await signEcdsaRaw(this.sign.privateKey, utf8(callTranscript(method, p, time, nonce, await sha256B64u(utf8(text)))));
    const res = await fetch(SERVER + p, {
      method, body: text || undefined,
      headers: { 'x-cv-device': this.id, 'x-cv-time': String(time), 'x-cv-nonce': nonce, 'x-cv-sig': toB64u(sig) },
    });
    const data = await res.json();
    if (!res.ok) throw Object.assign(new Error(data.error), { status: res.status });
    return data;
  }
  async cert(kind, d) {
    return toB64u(await signEcdsaRaw(this.sign.privateKey, utf8(deviceCertTranscript(this.vaultId, kind, d.signPub, d.ecdhPub, d.label))));
  }
  async createVault() {
    const phone = { signPub: this.signPub, ecdhPub: this.ecdhPub, label: this.label, cert: toB64u(new Uint8Array(64)) };
    this.vaultId = (await this.call('POST', '/v1/vaults', { phone })).vaultId;
  }
  async addPhone(other) {
    other.vaultId = this.vaultId;
    await this.call('POST', '/v1/devices', { kind: 'phone', ...other.pub, cert: await this.cert('phone', other) });
  }
  /** "Add computer": scan the extension's code, register it, answer with the phones it should trust. */
  async scanPairing(qrText, { phones = [this.pub], tamper } = {}) {
    const qr = parsePairQr(qrText);
    const box = await (await fetch(`${SERVER}/v1/pairings/${qr.pairId}`)).json();
    const d = fromJsonB64u(box.payload);
    assert.equal(await sha256B64u(fromB64u(d.signPub)), qr.fp);
    await this.call('POST', '/v1/devices', { kind: 'browser', signPub: d.signPub, ecdhPub: d.ecdhPub, label: d.label, cert: await this.cert('browser', d) });
    const mac = await hmacSha256(qr.secret, pairMacTranscript(qr.pairId, qr.fp, this.vaultId, phones));
    const answer = { vaultId: this.vaultId, phones: tamper ? tamper(phones) : phones, mac: toB64u(mac) };
    await this.call('POST', `/v1/pairings/${qr.pairId}/answer`, { answer: jsonB64u(answer) });
  }
  /** Scan a request code and answer it with these accounts. */
  async answer(qrText, accounts, { signAs } = {}) {
    const { id, hash } = parseFillQr(qrText);
    const r = await this.call('GET', `/v1/requests/${id}`);
    const { devices } = await this.call('GET', '/v1/devices');
    const browser = devices.find((x) => x.id === r.fromDevice);
    const opened = await openRequest({ body: r.body, expectHash: hash, phoneId: this.id, phoneEcdhPriv: this.ecdh.privateKey, browserSignPub: browser.signPub });
    if (r.kind !== 'fill') {
      await this.call('POST', `/v1/requests/${id}/answer`, { status: 'stored' });
      return opened.payload;
    }
    if (!accounts.length) return this.call('POST', `/v1/requests/${id}/answer`, { status: 'rejected' });
    const response = await sealResponse({
      id, hash, shared: opened.shared, phoneId: this.id, signKey: (signAs || this).sign.privateKey,
      payload: { origin: opened.payload.origin, accounts },
    });
    await this.call('POST', `/v1/requests/${id}/answer`, { status: 'approved', response });
    return opened.payload;
  }
}

async function setup() {
  const env = startServer();
  const phone = await Phone.create();
  await phone.createVault();
  const m = memory();
  const engine = new CloudVaultEngine({ ...m, defaultServer: SERVER });
  const { qrText } = await engine.startPairing('Edge, Windows');
  await phone.scanPairing(qrText);
  assert.equal((await engine.pollPairing()).status, 'paired');
  return { env, phone, m, engine };
}
const site = { senderOrigin: 'https://bank.example', tabId: 7, documentId: 'doc' };
const here7 = { tabId: 7, documentId: 'doc', origin: 'https://bank.example' };

test('pairing pins the phone; a server that swaps the phone keys is caught', async () => {
  const env = startServer();
  const phone = await Phone.create();
  await phone.createVault();
  const evil = await Phone.create('evil');
  const m = memory();
  const engine = new CloudVaultEngine({ ...m, defaultServer: SERVER });
  const { qrText } = await engine.startPairing('Edge');
  // keys replaced after the MAC was computed
  await phone.scanPairing(qrText, { tamper: (ps) => ps.map((p) => ({ ...p, ecdhPub: evil.ecdhPub })) });
  await assert.rejects(() => engine.pollPairing(), /HMAC/);
  assert.equal(m.raw().state.paired, undefined);
  // the QR secret never reached the server
  const secret = parsePairQr(qrText).secret;
  const rows = JSON.stringify(env.DB._raw.prepare('SELECT * FROM pairings').all());
  assert.equal(rows.includes(toB64u(secret)), false);
});

test('sign in: the server sees neither the site nor the password; one account, then several', async () => {
  const { env, phone, engine, m } = await setup();
  const r1 = await engine.startFillRequest(site);
  const stored = env.DB._raw.prepare('SELECT body FROM requests').get().body;
  assert.equal(Buffer.from(stored, 'base64url').toString().includes('bank.example'), false);
  const waiting = engine.pollFillRequest(r1.requestId, here7);
  const seen = await phone.answer(r1.qrText, [{ username: 'me', password: 'S3cret!' }]);
  assert.equal(seen.origin, 'https://bank.example');
  const done = await waiting;
  assert.deepEqual(done, { status: 'approved', accounts: [{ username: 'me', password: 'S3cret!' }] });
  assert.equal(env.DB._raw.prepare('SELECT COUNT(*) n FROM requests').get().n, 0, 'nothing left on the server');
  assert.equal(m.idb.has(`eph:${r1.requestId}`), false);
  assert.equal(JSON.stringify(m.raw()).includes('S3cret!'), false);

  const r2 = await engine.startFillRequest(site);
  await phone.answer(r2.qrText, [{ username: 'a', password: '1' }, { username: 'b', password: '2' }]);
  assert.equal((await engine.pollFillRequest(r2.requestId, here7)).accounts.length, 2);
  const r3 = await engine.startFillRequest(site);
  await phone.answer(r3.qrText, []);
  assert.equal((await engine.pollFillRequest(r3.requestId, here7)).status, 'rejected');
});

test('a second phone added by the first is trusted without pairing again; a phone the server invents is not', async () => {
  const { env, phone, engine } = await setup();
  const second = await Phone.create('Galaxy');
  await phone.addPhone(second);
  const r = await engine.startFillRequest(site);
  await second.answer(r.qrText, [{ username: 'me', password: 'from-second' }]);
  assert.equal((await engine.pollFillRequest(r.requestId, here7)).accounts[0].password, 'from-second');

  // a device row put in by whoever runs the server, with no valid certificate
  const rogue = await Phone.create('rogue');
  rogue.vaultId = phone.vaultId;
  env.DB._raw.prepare("INSERT INTO devices VALUES (?, ?, 'phone', ?, ?, 'rogue', ?, ?, 'active', 0)")
    .run(rogue.id, phone.vaultId, rogue.signPub, rogue.ecdhPub, toB64u(new Uint8Array(64)), phone.id);
  const r2 = await engine.startFillRequest(site);
  const body = fromJsonB64u(env.DB._raw.prepare('SELECT body FROM requests WHERE id = ?').get(r2.requestId).body);
  assert.equal(Object.keys(JSON.parse(body.p).wraps).includes(rogue.id), false, 'not even encrypted for it');
  await assert.rejects(() => rogue.answer(r2.qrText, [{ username: 'x', password: 'y' }]));
});

test('a lost phone removed by the other one can no longer answer', async () => {
  const { phone, engine } = await setup();
  const second = await Phone.create('Galaxy');
  await phone.addPhone(second);
  await second.call('POST', `/v1/devices/${phone.id}/revoke`);
  const r = await engine.startFillRequest(site);
  await assert.rejects(() => phone.answer(r.qrText, [{ username: 'x', password: 'y' }]), (e) => e.status === 401);
  // the remaining phone still works
  await second.answer(r.qrText, [{ username: 'me', password: 'ok' }]);
  assert.equal((await engine.pollFillRequest(r.requestId, here7)).accounts[0].password, 'ok');
});

test('answers are bound: wrong phone signature, other page, expiry', async () => {
  const { phone, engine } = await setup();
  const imposter = await Phone.create('imposter');
  const r = await engine.startFillRequest(site);
  await phone.answer(r.qrText, [{ username: 'u', password: 'p' }], { signAs: imposter });
  await assert.rejects(() => engine.pollFillRequest(r.requestId, here7), /signature/);
  const r2 = await engine.startFillRequest(site);
  assert.equal((await engine.pollFillRequest(r2.requestId, { ...here7, documentId: 'other' })).status, 'aborted_page_changed');
  const late = new CloudVaultEngine({ ...memory(), defaultServer: SERVER });
  assert.equal((await late.pollFillRequest('0'.repeat(32), here7).catch((e) => e.message)), 'Extension is not paired');
});

test('a browser removed by the phone forgets its pairing', async () => {
  const { phone, engine, m } = await setup();
  const { devices } = await phone.call('GET', '/v1/devices');
  await phone.call('POST', `/v1/devices/${devices.find((d) => d.kind === 'browser').id}/revoke`);
  await assert.rejects(() => engine.startFillRequest(site), /unpaired/);
  assert.equal(m.raw().state.paired, null);
});

test('save after a navigating login, and CSV import: ciphertext only until the phone stores it', async () => {
  const { env, phone, engine, m } = await setup();
  await engine.prepareSave({ ...site, username: 'me', password: 'Typed-1', title: 'Bank' });
  assert.equal(JSON.stringify(m.raw()).includes('Typed-1'), false);
  assert.equal(env.DB._raw.prepare('SELECT COUNT(*) n FROM requests').get().n, 0, 'nothing sent before consent');
  assert.equal((await engine.pendingSave(8)).host, null);
  const s = await engine.confirmSave(7);
  assert.equal((await phone.answer(s.qrText, [])).password, 'Typed-1');
  assert.equal((await engine.pollSent(s.requestId)).status, 'stored');

  const { entries } = csvToAccounts('name,url,username,password\n' + [...Array(300)].map((_, i) => `S${i},https://s${i}.example.com,u${i},pw-${i}`).join('\n'));
  const imp = await engine.startImport(entries);
  const got = await phone.answer(imp.qrText, []);
  assert.equal(got.entries.length, 300);
  assert.equal((await engine.pollSent(imp.requestId)).status, 'stored');
  assert.equal(env.DB._raw.prepare('SELECT COUNT(*) n FROM requests').get().n, 0);
});

test('sign-out removes this browser on the server', async () => {
  const { phone, engine } = await setup();
  await engine.unpairAndSignOut();
  const { devices } = await phone.call('GET', '/v1/devices');
  assert.equal(devices.find((d) => d.kind === 'browser').status, 'revoked');
});

test('origin guard, CSV parsing and QR generation', () => {
  assert.equal(normalizeOrigin('http://x.com'), null);
  assert.equal(originsMatchStrict('https://a.com', 'https://a.com:443'), true);
  assert.equal(originsMatchStrict('https://a.com', 'https://b.a.com'), false);
  assert.equal(originsMatchStrict('https://apple.com', 'https://\u0430pple.com'), false);
  const { entries, skipped } = csvToAccounts('url,username,password\nhttp://old.example.com,me,"a,""b"" "\nandroid://x@y,a,b\n');
  assert.deepEqual([entries[0].origin, entries[0].password, skipped], ['https://old.example.com', 'a,"b" ', 1]);
  assert.ok(generateQrMatrix(`cvfill:2|${'a'.repeat(32)}|${'B'.repeat(43)}`).size >= 29);
});

test('pendingSave does not leak Site A save prompt onto Site B in the same tab', async () => {
  const { engine } = await setup();
  await engine.prepareSave({
    senderOrigin: 'https://bank.example',
    tabId: 5,
    username: 'u',
    password: 'SecretPassword123!',
    title: 'Bank',
  });
  assert.equal((await engine.pendingSave(5, 'https://bank.example')).host, 'bank.example');
  assert.equal((await engine.pendingSave(5, 'https://www.bank.example')).host, 'bank.example');
  // A login that ends on another site: asked there only right after the login
  assert.equal((await engine.pendingSave(5, 'https://other.example')).host, 'bank.example');
  const now = engine.now;
  engine.now = () => now() + 31_000;
  assert.equal((await engine.pendingSave(5, 'https://other.example')).host, null);
  assert.equal((await engine.pendingSave(5, 'https://bank.example')).host, 'bank.example');
  engine.now = now;
});
