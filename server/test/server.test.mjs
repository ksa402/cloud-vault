// node --test server/test   (no Cloudflare account, no downloads)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import worker, { callTranscript, cleanup, deviceIdOf } from '../src/index.js';
import { createD1 } from './d1-shim.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const b64u = (b) => Buffer.from(b).toString('base64url');
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
const hex = (n = 16) => Buffer.from(rnd(n)).toString('hex');
const sha = async (s) => b64u(new Uint8Array(await crypto.subtle.digest('SHA-256', typeof s === 'string' ? new TextEncoder().encode(s) : s)));

function server(vars = {}) {
  const env = { DB: createD1(path.join(here, '../migrations/0001_init.sql')), ...vars };
  return { env, call: (req) => worker.fetch(req, env) };
}

async function newKeys(label = 'Pixel') {
  const sign = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const ecdh = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const signPub = b64u(await crypto.subtle.exportKey('spki', sign.publicKey));
  const ecdhPub = b64u(await crypto.subtle.exportKey('spki', ecdh.publicKey));
  return { sign, signPub, ecdhPub, id: await deviceIdOf(signPub), public: { signPub, ecdhPub, label, cert: b64u(rnd(64)) } };
}

/** A signed call, as the clients will make it. `override` tampers with what is sent. */
async function signed(s, keys, method, p, body, override = {}) {
  const text = body === undefined ? '' : JSON.stringify(body);
  const time = override.time ?? Date.now();
  const nonce = override.nonce ?? b64u(rnd(16));
  const msg = callTranscript(method, p, time, nonce, await sha(text));
  const sig = b64u(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.sign.privateKey, new TextEncoder().encode(msg))));
  const headers = { 'x-cv-device': keys.id, 'x-cv-time': String(time), 'x-cv-nonce': nonce, 'x-cv-sig': override.sig ?? sig };
  const res = await s.call(new Request('https://vault.test' + p, { method, headers, body: text || undefined }));
  return { status: res.status, body: await res.json() };
}
const plain = async (s, method, p, body) => {
  const res = await s.call(new Request('https://vault.test' + p, { method, body: body === undefined ? undefined : JSON.stringify(body) }));
  return { status: res.status, body: await res.json() };
};

async function vaultWithPhone(vars) {
  const s = server(vars);
  const phone = await newKeys();
  const r = await signed(s, phone, 'POST', '/v1/vaults', { phone: phone.public, setupToken: vars?.SETUP_TOKEN });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return { s, phone, vaultId: r.body.vaultId };
}
const blob = (n = 64) => b64u(rnd(n));

test('a vault is created only by a phone that proves it holds its key', async () => {
  const s = server();
  const phone = await newKeys();
  const other = await newKeys();
  // signed by a different key than the one being registered
  const forged = await signed(s, other, 'POST', '/v1/vaults', { phone: phone.public });
  assert.equal(forged.status, 401);
  const ok = await signed(s, phone, 'POST', '/v1/vaults', { phone: phone.public });
  assert.equal(ok.status, 201);
  assert.match(ok.body.vaultId, /^[0-9a-f]{32}$/);
});

test('a personal server accepts one vault, only with the setup code', async () => {
  const s = server({ SETUP_TOKEN: 'correct-horse-battery-staple-123' });
  const p = await newKeys();
  assert.equal((await signed(s, p, 'POST', '/v1/vaults', { phone: p.public, setupToken: 'wrong' })).status, 403);
  assert.equal((await signed(s, p, 'POST', '/v1/vaults', { phone: p.public, setupToken: 'correct-horse-battery-staple-123' })).status, 201);
  const q = await newKeys();
  assert.equal((await signed(s, q, 'POST', '/v1/vaults', { phone: q.public, setupToken: 'correct-horse-battery-staple-123' })).status, 409);
});

test('signed calls: tampering, old timestamps, replays and strangers are refused', async () => {
  const { s, phone } = await vaultWithPhone();
  assert.equal((await signed(s, phone, 'GET', '/v1/devices')).status, 200);
  assert.equal((await signed(s, phone, 'GET', '/v1/devices', undefined, { time: Date.now() - 10 * 60_000 })).status, 401);
  assert.equal((await signed(s, phone, 'GET', '/v1/devices', undefined, { sig: b64u(rnd(64)) })).status, 401);
  const nonce = b64u(rnd(16));
  assert.equal((await signed(s, phone, 'GET', '/v1/devices', undefined, { nonce })).status, 200);
  assert.equal((await signed(s, phone, 'GET', '/v1/devices', undefined, { nonce })).status, 401, 'replay');
  const stranger = await newKeys();
  assert.equal((await signed(s, stranger, 'GET', '/v1/devices')).status, 401);
  assert.equal((await plain(s, 'GET', '/v1/devices')).status, 401);
});

test('storage: compare-and-set, one step per revision, create-only keys, no deleting the index', async () => {
  const { s, phone } = await vaultWithPhone();
  const commit = (writes, deletes) => signed(s, phone, 'POST', '/v1/blobs/commit', { writes, deletes });
  assert.equal((await commit([{ name: 'index', expectRev: 0, rev: 1, data: blob() }])).status, 200);
  // a second writer computed from the same revision loses
  assert.equal((await commit([{ name: 'index', expectRev: 0, rev: 1, data: blob() }])).status, 409);
  assert.equal((await commit([{ name: 'index', expectRev: 1, rev: 5, data: blob() }])).status, 400, 'jump');
  const e = `e:${hex()}`;
  // all or nothing: a bad index expectation also drops the record write
  assert.equal((await commit([{ name: e, expectRev: 0, rev: 1, data: blob() }, { name: 'index', expectRev: 0, rev: 1, data: blob() }])).status, 409);
  let got = await signed(s, phone, 'GET', `/v1/blobs?names=index,${e}`);
  assert.deepEqual(got.body.blobs.map((b) => b.name), ['index']);
  assert.equal((await commit([{ name: e, expectRev: 0, rev: 1, data: blob() }, { name: 'index', expectRev: 1, rev: 2, data: blob() }])).status, 200);
  const k = `k:passkey:${hex()}`;
  const proofHash = await sha(rnd(32));
  assert.equal((await commit([{ name: k, expectRev: 0, rev: 1, data: blob(), proofHash }])).status, 200);
  assert.equal((await commit([{ name: k, expectRev: 1, rev: 2, data: blob(), proofHash }])).status, 409, 'keys are create-only');
  assert.equal((await commit([], ['index'])).status, 400);
  assert.equal((await commit([], [k])).status, 400);
  assert.equal((await commit([], [e])).status, 200, 'records can be removed by a phone');
  assert.equal((await commit([{ name: '../x', expectRev: 0, rev: 1, data: blob() }])).status, 400);
});

test('browsers cannot read or change the vault; one browser cannot see another one\'s request', async () => {
  const { s, phone } = await vaultWithPhone();
  const browser = await newKeys('Edge, Windows');
  assert.equal((await signed(s, browser, 'POST', '/v1/devices', { kind: 'browser', ...browser.public })).status, 401, 'not a device yet');
  assert.equal((await signed(s, phone, 'POST', '/v1/devices', { kind: 'browser', ...browser.public })).status, 201);
  assert.equal((await signed(s, browser, 'POST', '/v1/blobs/commit', { writes: [{ name: 'index', expectRev: 0, rev: 1, data: blob() }] })).status, 403);
  assert.equal((await signed(s, browser, 'GET', '/v1/blobs?names=index')).status, 403);
  assert.equal((await signed(s, browser, 'GET', '/v1/keys')).status, 403);
  const intruder = await newKeys('Intruder');
  assert.equal((await signed(s, browser, 'POST', '/v1/devices', { kind: 'browser', ...intruder.public })).status, 403, 'browsers add nothing');
  const other = await newKeys('Chrome, Mac');
  await signed(s, phone, 'POST', '/v1/devices', { kind: 'browser', ...other.public });
  const id = hex();
  assert.equal((await signed(s, browser, 'POST', '/v1/requests', { id, kind: 'fill', body: blob() })).status, 201);
  assert.equal((await signed(s, other, 'GET', `/v1/requests/${id}`)).status, 404);
  assert.equal((await signed(s, other, 'POST', `/v1/requests/${id}/answer`, { status: 'rejected' })).status, 403);
});

test('a request: browser posts, phone answers once, browser waits for it (long poll)', async () => {
  const { s, phone } = await vaultWithPhone();
  const browser = await newKeys('Edge, Windows');
  await signed(s, phone, 'POST', '/v1/devices', { kind: 'browser', ...browser.public });
  const id = hex();
  await signed(s, browser, 'POST', '/v1/requests', { id, kind: 'fill', body: blob() });
  const waiting = signed(s, browser, 'GET', `/v1/requests/${id}?wait`);
  const seen = await signed(s, phone, 'GET', `/v1/requests/${id}`);
  assert.equal(seen.body.kind, 'fill');
  assert.equal((await signed(s, phone, 'POST', `/v1/requests/${id}/answer`, { status: 'approved', response: blob() })).status, 200);
  assert.equal((await signed(s, phone, 'POST', `/v1/requests/${id}/answer`, { status: 'approved', response: blob() })).status, 404, 'once');
  const done = await waiting;
  assert.equal(done.body.status, 'approved');
  assert.equal((await signed(s, browser, 'DELETE', `/v1/requests/${id}`)).body.ok, true);
  // a new request replaces the browser's pending one
  const a = hex();
  const b = hex();
  await signed(s, browser, 'POST', '/v1/requests', { id: a, kind: 'fill', body: blob() });
  await signed(s, browser, 'POST', '/v1/requests', { id: b, kind: 'fill', body: blob() });
  assert.equal((await signed(s, phone, 'GET', `/v1/requests/${a}`)).status, 404);
});

test('pairing mailbox: anyone may open one, only a phone of a vault may answer, once', async () => {
  const { s, phone } = await vaultWithPhone();
  const id = hex();
  assert.equal((await plain(s, 'PUT', `/v1/pairings/${id}`, { payload: blob() })).status, 201);
  assert.equal((await plain(s, 'PUT', `/v1/pairings/${id}`, { payload: blob() })).status, 409);
  const stranger = await newKeys();
  assert.equal((await signed(s, stranger, 'POST', `/v1/pairings/${id}/answer`, { answer: blob() })).status, 401);
  assert.equal((await signed(s, phone, 'POST', `/v1/pairings/${id}/answer`, { answer: blob() })).status, 200);
  assert.equal((await signed(s, phone, 'POST', `/v1/pairings/${id}/answer`, { answer: blob() })).status, 404);
  assert.ok((await plain(s, 'GET', `/v1/pairings/${id}`)).body.answer);
});

test('a second phone: added by the first, can revoke a lost one, but the last phone cannot be removed', async () => {
  const { s, phone } = await vaultWithPhone();
  const second = await newKeys('Galaxy');
  assert.equal((await signed(s, phone, 'POST', '/v1/devices', { kind: 'phone', ...second.public })).status, 201);
  assert.equal((await signed(s, second, 'POST', '/v1/blobs/commit', { writes: [{ name: 'index', expectRev: 0, rev: 1, data: blob() }] })).status, 200);
  assert.equal((await signed(s, second, 'POST', `/v1/devices/${phone.id}/revoke`)).status, 200);
  assert.equal((await signed(s, phone, 'GET', '/v1/devices')).status, 401, 'the lost phone is out');
  assert.equal((await signed(s, second, 'POST', `/v1/devices/${second.id}/revoke`)).status, 409, 'last phone');
});

test('recovery: only the holder of the passkey/written-key proof finds the vault and adds a phone', async () => {
  const { s, phone, vaultId } = await vaultWithPhone();
  const proof = rnd(32);
  const k = `k:passkey:${hex()}`;
  await signed(s, phone, 'POST', '/v1/blobs/commit', {
    writes: [{ name: 'index', expectRev: 0, rev: 1, data: blob() }, { name: k, expectRev: 0, rev: 1, data: blob(), proofHash: await sha(proof) }],
  });
  assert.equal((await plain(s, 'POST', '/v1/recovery/find', { proof: b64u(rnd(32)) })).status, 404);
  const found = await plain(s, 'POST', '/v1/recovery/find', { proof: b64u(proof), withIndex: true });
  assert.equal(found.body.vaultId, vaultId);
  assert.deepEqual(found.body.blobs.map((b) => b.name).sort(), ['index', k].sort());
  const fresh = await newKeys('New phone');
  assert.equal((await signed(s, await newKeys(), 'POST', '/v1/recovery/claim', { proof: b64u(proof), phone: fresh.public })).status, 401, 'must hold the new key');
  assert.equal((await signed(s, fresh, 'POST', '/v1/recovery/claim', { proof: b64u(rnd(32)), phone: fresh.public })).status, 404);
  assert.equal((await signed(s, fresh, 'POST', '/v1/recovery/claim', { proof: b64u(proof), phone: fresh.public })).status, 201);
  assert.equal((await signed(s, fresh, 'POST', `/v1/devices/${phone.id}/revoke`)).status, 200, 'and can switch the lost phone off');
  // Recovering again on the previously revoked phone with a valid proof reactivates it cleanly
  const claimNonce = b64u(rnd(16));
  assert.equal((await signed(s, phone, 'POST', '/v1/recovery/claim', { proof: b64u(proof), phone: phone.public }, { nonce: claimNonce })).status, 201);
  assert.equal((await signed(s, phone, 'GET', '/v1/devices')).status, 200);
  // M-01: replaying the exact signed /v1/recovery/claim request within 120s must be refused even if the phone gets revoked
  assert.equal((await signed(s, fresh, 'POST', `/v1/devices/${phone.id}/revoke`)).status, 200);
  const replayed = await signed(s, phone, 'POST', '/v1/recovery/claim', { proof: b64u(proof), phone: phone.public }, { nonce: claimNonce });
  assert.equal(replayed.status, 401);
  assert.equal(replayed.body.error, 'replay');
  // C-01: rotating with the same passkey creates a second k:passkey blob sharing proof_hash; /v1/recovery/find returns all matching blobs newest-first
  const k2 = `k:passkey:${hex()}`;
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(
    (await signed(s, fresh, 'POST', '/v1/blobs/commit', {
      writes: [{ name: k2, expectRev: 0, rev: 1, data: blob(), proofHash: await sha(proof) }],
    })).status,
    200
  );
  const found2 = await plain(s, 'POST', '/v1/recovery/find', { proof: b64u(proof), withIndex: true });
  const keyNames = found2.body.blobs.filter((b) => b.name.startsWith('k:')).map((b) => b.name);
  assert.deepEqual(keyNames, [k2, k], 'newest rotated key must appear first and both matching keys returned');
});

test('rate limits and clean-up', async () => {
  const s = server();
  for (let i = 0; i < 20; i++) await plain(s, 'POST', '/v1/recovery/find', { proof: b64u(rnd(32)) });
  assert.equal((await plain(s, 'POST', '/v1/recovery/find', { proof: b64u(rnd(32)) })).status, 429);
  const { s: t, phone } = await vaultWithPhone();
  await plain(t, 'PUT', `/v1/pairings/${hex()}`, { payload: blob() });
  await signed(t, phone, 'GET', '/v1/devices');
  await cleanup(t.env, Date.now() + 2 * 86_400_000);
  const left = t.env.DB._raw.prepare('SELECT (SELECT COUNT(*) FROM pairings) p, (SELECT COUNT(*) FROM nonces) n, (SELECT COUNT(*) FROM limits) l').get();
  assert.deepEqual({ ...left }, { p: 0, n: 0, l: 0 });
});

test('assetlinks.json names the app and its certificates; there are no CORS headers for web pages', async () => {
  const s = server({ ANDROID_CERT_SHA256: 'AA:BB, CC:DD' });
  const res = await s.call(new Request('https://vault.test/.well-known/assetlinks.json'));
  const [st] = await res.json();
  assert.deepEqual(st.target.sha256_cert_fingerprints, ['AA:BB', 'CC:DD']);
  assert.equal(res.headers.get('access-control-allow-origin'), null);
});
