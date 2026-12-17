/**
 * Cloud Vault server (Cloudflare Worker + D1).
 *
 * It stores ciphertext and public keys and relays requests between a browser and the phones.
 * It never holds a key that decrypts anything. What it adds over plain storage:
 *  - only a vault's phones can change its data: every call is signed by a device key (ECDSA P-256)
 *    that lives in the phone's hardware, so a stolen e-mail or cloud account is of no use;
 *  - writes are compare-and-set, wrapped vault keys are create-only, nothing is deleted from outside;
 *  - replay protection and rate limits.
 *
 * Clients must still verify everything themselves (signatures between devices, AAD, revisions):
 * the server operator is not trusted with confidentiality, only with availability.
 */

const MAX_BODY = 1_900_000; // D1 rows hold up to 2 MB
const CLOCK_SKEW_MS = 120_000;
const REQUEST_TTL_MS = 120_000;
const SAVE_GRACE_MS = 120_000; // a large import may still be stored after the request expired
const PAIRING_TTL_MS = 90_000;
const LONG_POLL_MS = 25_000;
const HEX32 = /^[0-9a-f]{32}$/;
const B64U = /^[A-Za-z0-9_-]*$/;

class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
  }
}
const fail = (status, code) => {
  throw new HttpError(status, code);
};
const check = (ok, code = 'bad_request', status = 400) => ok || fail(status, code);

// ---------------------------------------------------------------- encoding & crypto

const enc = new TextEncoder();
function fromB64u(s) {
  check(typeof s === 'string' && B64U.test(s), 'bad_base64');
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function toB64u(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
const sha256B64u = async (data) => toB64u(await sha256(typeof data === 'string' ? enc.encode(data) : data));

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

async function verifySig(spkiB64u, sigB64u, message) {
  try {
    const key = await crypto.subtle.importKey('spki', fromB64u(spkiB64u), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const sig = fromB64u(sigB64u);
    return sig.length === 64 && (await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, enc.encode(message)));
  } catch {
    return false;
  }
}

async function checkPublicKey(spkiB64u, alg) {
  check(typeof spkiB64u === 'string' && spkiB64u.length <= 200, 'bad_key');
  try {
    await crypto.subtle.importKey('spki', fromB64u(spkiB64u), { name: alg, namedCurve: 'P-256' }, false, alg === 'ECDSA' ? ['verify'] : []);
  } catch {
    fail(400, 'bad_key');
  }
}

export const deviceIdOf = async (signPub) => (await sha256B64u(fromB64u(signPub))).slice(0, 22);

/** What a device signs for every call. Clients build exactly the same string. */
export const callTranscript = (method, path, time, nonce, bodyHash) => `cv1|api|${method}|${path}|${time}|${nonce}|${bodyHash}`;

// ---------------------------------------------------------------- helpers

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
  });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Fixed window: at most `max` hits per `windowMs` for `key`. Stores window start in epoch ms so cleanup compares directly to `now`. */
async function limit(env, key, max, windowMs, now) {
  const window = Math.floor(now / windowMs) * windowMs;
  const row = await env.DB.prepare(
    `INSERT INTO limits (key, window, count) VALUES (?1, ?2, 1)
     ON CONFLICT(key) DO UPDATE SET count = CASE WHEN window = ?2 THEN count + 1 ELSE 1 END, window = ?2
     RETURNING count`
  ).bind(key, window).first();
  check(row.count <= max, 'rate_limited', 429);
}

const clientIp = (request) => request.headers.get('cf-connecting-ip') || 'local';

/**
 * Verifies a signed call: device exists and is active, timestamp is fresh, nonce is new, signature
 * covers method, path, time, nonce and the exact body bytes.
 */
async function authenticate(env, request, path, bodyText, now) {
  const id = request.headers.get('x-cv-device') || '';
  const time = Number(request.headers.get('x-cv-time'));
  const nonce = request.headers.get('x-cv-nonce') || '';
  const sig = request.headers.get('x-cv-sig') || '';
  check(/^[A-Za-z0-9_-]{22}$/.test(id) && /^[A-Za-z0-9_-]{16,32}$/.test(nonce), 'unauthenticated', 401);
  check(Number.isSafeInteger(time) && Math.abs(now - time) <= CLOCK_SKEW_MS, 'clock_skew', 401);
  const device = await env.DB.prepare('SELECT * FROM devices WHERE id = ?').bind(id).first();
  check(device && device.status === 'active', 'unauthenticated', 401);
  const message = callTranscript(request.method, path, time, nonce, await sha256B64u(bodyText));
  check(await verifySig(device.sign_pub, sig, message), 'unauthenticated', 401);
  const fresh = await env.DB.prepare('INSERT OR IGNORE INTO nonces (device_id, nonce, at) VALUES (?, ?, ?)').bind(id, nonce, now).run();
  check(fresh.meta.changes === 1, 'replay', 401);
  await limit(env, `dev:${id}`, 600, 60_000, now);
  return device;
}

const requirePhone = (device) => check(device.kind === 'phone', 'forbidden', 403);

const publicDevice = (d) => ({
  id: d.id,
  kind: d.kind,
  signPub: d.sign_pub,
  ecdhPub: d.ecdh_pub,
  label: d.label,
  cert: d.cert,
  addedBy: d.added_by,
  status: d.status,
  createdAt: d.created_at,
});

/** Blob names: the index, a record, or a wrapped vault key (passkey or written key). */
function blobKind(name) {
  if (name === 'index') return 'index';
  if (/^e:[0-9a-f]{32}$/.test(name)) return 'entry';
  if (/^k:(passkey|code):[0-9a-f]{32}$/.test(name)) return 'key';
  return fail(400, 'bad_name');
}

function newDevice(b, kind) {
  check(b && typeof b === 'object', 'bad_request');
  check(typeof b.label === 'string' && b.label.length >= 1 && b.label.length <= 80, 'bad_label');
  check(typeof b.cert === 'string' && b.cert.length <= 200 && B64U.test(b.cert), 'bad_cert');
  return { kind, signPub: b.signPub, ecdhPub: b.ecdhPub, label: b.label, cert: b.cert };
}

async function insertDevice(env, vaultId, d, addedBy, now) {
  await checkPublicKey(d.signPub, 'ECDSA');
  await checkPublicKey(d.ecdhPub, 'ECDH');
  const id = await deviceIdOf(d.signPub);
  const taken = await env.DB.prepare('SELECT 1 FROM devices WHERE id = ?').bind(id).first();
  check(!taken, 'device_exists', 409);
  await env.DB.prepare(
    `INSERT INTO devices (id, vault_id, kind, sign_pub, ecdh_pub, label, cert, added_by, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)`
  ).bind(id, vaultId, d.kind, d.signPub, d.ecdhPub, d.label, d.cert, addedBy, now).run();
  return id;
}

// ---------------------------------------------------------------- routes

async function route(request, env, now) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (method === 'GET' && path === '/.well-known/assetlinks.json') {
    // Lets the Android app use passkeys on this server's domain (vault recovery).
    const fingerprints = String(env.ANDROID_CERT_SHA256 || '').split(',').map((s) => s.trim()).filter(Boolean);
    return json([
      {
        relation: ['delegate_permission/common.handle_all_urls', 'delegate_permission/common.get_login_creds'],
        target: { namespace: 'android_app', package_name: env.ANDROID_PACKAGE || 'com.cloudvault.app', sha256_cert_fingerprints: fingerprints },
      },
    ]);
  }
  if (method === 'GET' && path === '/v1/info') {
    const hasVault = env.SETUP_TOKEN ? Boolean(await env.DB.prepare('SELECT 1 FROM vaults LIMIT 1').first()) : false;
    return json({ service: 'cloud-vault', version: 1, time: now, open: !env.SETUP_TOKEN, hasVault });
  }

  check(path.startsWith('/v1/'), 'not_found', 404);
  const bodyText = method === 'GET' || method === 'DELETE' ? '' : await request.text();
  check(bodyText.length <= MAX_BODY, 'too_large', 413);
  const body = bodyText ? (() => { try { return JSON.parse(bodyText); } catch { return fail(400, 'bad_json'); } })() : {};
  const ip = clientIp(request);

  // ---- create a vault: the first phone proves it holds its key by signing the call
  if (method === 'POST' && path === '/v1/vaults') {
    await limit(env, `newvault:${ip}`, env.SETUP_TOKEN ? 20 : 5, 3_600_000, now);
    if (env.SETUP_TOKEN) {
      // A personal server: only one vault, and only for whoever has the setup code.
      check(
        typeof body.setupToken === 'string' &&
          timingSafeEqual(body.setupToken.trim().toUpperCase(), env.SETUP_TOKEN.trim().toUpperCase()),
        'forbidden',
        403
      );
      const any = await env.DB.prepare('SELECT 1 FROM vaults LIMIT 1').first();
      check(!any, 'already_set_up', 409);
    }
    const d = newDevice(body.phone, 'phone');
    const time = Number(request.headers.get('x-cv-time'));
    const nonce = request.headers.get('x-cv-nonce') || '';
    check(/^[A-Za-z0-9_-]{16,32}$/.test(nonce), 'unauthenticated', 401);
    check(Number.isSafeInteger(time) && Math.abs(now - time) <= CLOCK_SKEW_MS, 'clock_skew', 401);
    const proof = callTranscript(method, path, time, nonce, await sha256B64u(bodyText));
    check(await verifySig(d.signPub, request.headers.get('x-cv-sig') || '', proof), 'unauthenticated', 401);
    const preId = await deviceIdOf(d.signPub);
    const freshNonce = await env.DB.prepare('INSERT OR IGNORE INTO nonces (device_id, nonce, at) VALUES (?, ?, ?)').bind(preId, nonce, now).run();
    check(freshNonce.meta.changes === 1, 'replay', 401);
    const vaultId = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
    await env.DB.prepare('INSERT INTO vaults (id, created_at) VALUES (?, ?)').bind(vaultId, now).run();
    const deviceId = await insertDevice(env, vaultId, d, null, now);
    return json({ vaultId, deviceId }, 201);
  }

  // ---- pairing mailbox (before the browser or the new phone is a device)
  let m = path.match(/^\/v1\/pairings\/([0-9a-f]{32})(\/answer)?$/);
  if (m) {
    const [, id, answer] = m;
    if (method === 'PUT' && !answer) {
      await limit(env, `pair:${ip}`, 30, 3_600_000, now);
      check(typeof body.payload === 'string' && body.payload.length <= 4000 && B64U.test(body.payload), 'bad_payload');
      const r = await env.DB.prepare('INSERT OR IGNORE INTO pairings (id, payload, expires_at) VALUES (?, ?, ?)')
        .bind(id, body.payload, now + PAIRING_TTL_MS).run();
      check(r.meta.changes === 1, 'exists', 409);
      return json({ expiresAt: now + PAIRING_TTL_MS }, 201);
    }
    if (method === 'GET' && !answer) {
      await limit(env, `pairget:${ip}`, 60, 60_000, now);
      // Long poll: the browser (or new phone) waits here for the phone's answer.
      const wait = url.searchParams.has('wait');
      const until = Date.now() + LONG_POLL_MS;
      for (;;) {
        const p = await env.DB.prepare('SELECT * FROM pairings WHERE id = ?').bind(id).first();
        check(p && p.expires_at >= now, 'not_found', 404);
        if (p.answer || !wait || Date.now() >= until) return json({ payload: p.payload, answer: p.answer, expiresAt: p.expires_at });
        await sleep(1000);
      }
    }
    if (method === 'POST' && answer) {
      const device = await authenticate(env, request, path, bodyText, now);
      requirePhone(device);
      check(typeof body.answer === 'string' && body.answer.length <= 8000 && B64U.test(body.answer), 'bad_answer');
      const r = await env.DB.prepare('UPDATE pairings SET answer = ? WHERE id = ? AND answer IS NULL AND expires_at >= ?')
        .bind(body.answer, id, now).run();
      check(r.meta.changes === 1, 'not_found', 404);
      return json({ ok: true });
    }
    return fail(405, 'method');
  }

  // ---- recovery on a new phone: proves knowledge of a secret only the passkey or the written key yields
  if (method === 'POST' && path === '/v1/recovery/find') {
    await limit(env, `recover:${ip}`, 20, 3_600_000, now);
    check(typeof body.proof === 'string' && body.proof.length === 43, 'bad_proof');
    const hash = await sha256B64u(fromB64u(body.proof));
    // Return all matching key blobs newest-first: after key rotation with the same passkey, both old and new
    // create-only k:* blobs share proof_hash, so the client must receive the latest keyVersion (and index).
    const keys = (await env.DB.prepare(
      'SELECT vault_id, name FROM blobs WHERE proof_hash = ? ORDER BY updated_at DESC LIMIT 20'
    ).bind(hash).all()).results;
    check(keys.length > 0, 'not_found', 404);
    const vaultId = keys[0].vault_id;
    const keyNames = [...new Set(keys.filter((k) => k.vault_id === vaultId).map((k) => k.name))];
    const wanted = body.withIndex ? ['index', ...keyNames] : keyNames;
    const rows = (await env.DB.prepare(
      `SELECT name, rev, data FROM blobs WHERE vault_id = ? AND name IN (${wanted.map(() => '?').join(',')}) ORDER BY updated_at DESC`
    ).bind(vaultId, ...wanted).all()).results;
    return json({ vaultId, blobs: rows });
  }
  if (method === 'POST' && path === '/v1/recovery/claim') {
    // Adds the new phone. It still needs the vault key, which only the passkey or the written key unwraps.
    await limit(env, `recover:${ip}`, 20, 3_600_000, now);
    check(typeof body.proof === 'string' && body.proof.length === 43, 'bad_proof');
    const hash = await sha256B64u(fromB64u(body.proof));
    const key = await env.DB.prepare('SELECT vault_id FROM blobs WHERE proof_hash = ? ORDER BY updated_at DESC LIMIT 1').bind(hash).first();
    check(key, 'not_found', 404);
    await limit(env, `claim:${key.vault_id}`, 5, 3_600_000, now);
    const d = newDevice(body.phone, 'phone');
    const time = Number(request.headers.get('x-cv-time'));
    const nonce = request.headers.get('x-cv-nonce') || '';
    check(/^[A-Za-z0-9_-]{16,32}$/.test(nonce), 'unauthenticated', 401);
    check(Number.isSafeInteger(time) && Math.abs(now - time) <= CLOCK_SKEW_MS, 'clock_skew', 401);
    const transcript = callTranscript(method, path, time, nonce, await sha256B64u(bodyText));
    check(await verifySig(d.signPub, request.headers.get('x-cv-sig') || '', transcript), 'unauthenticated', 401);
    await checkPublicKey(d.signPub, 'ECDSA');
    await checkPublicKey(d.ecdhPub, 'ECDH');
    const existingId = await deviceIdOf(d.signPub);
    const freshNonce = await env.DB.prepare('INSERT OR IGNORE INTO nonces (device_id, nonce, at) VALUES (?, ?, ?)').bind(existingId, nonce, now).run();
    check(freshNonce.meta.changes === 1, 'replay', 401);
    const existing = await env.DB.prepare('SELECT vault_id, status FROM devices WHERE id = ?').bind(existingId).first();
    let deviceId;
    if (existing && existing.vault_id === key.vault_id && existing.status === 'revoked') {
      // Recovering with a valid proof on a phone that was previously revoked: reactivate cleanly
      await env.DB.prepare(
        `UPDATE devices SET status = 'active', ecdh_pub = ?, label = ?, cert = ?, added_by = NULL, created_at = ?
         WHERE id = ? AND vault_id = ?`
      ).bind(d.ecdhPub, d.label, d.cert, now, existingId, key.vault_id).run();
      deviceId = existingId;
    } else {
      deviceId = await insertDevice(env, key.vault_id, d, null, now);
    }
    return json({ vaultId: key.vault_id, deviceId }, 201);
  }

  // ---------------- everything below is signed by a device of the vault
  const device = await authenticate(env, request, path + url.search, bodyText, now);
  const vaultId = device.vault_id;

  if (method === 'GET' && path === '/v1/devices') {
    const rows = (await env.DB.prepare('SELECT * FROM devices WHERE vault_id = ? ORDER BY created_at').bind(vaultId).all()).results;
    return json({ devices: rows.map(publicDevice) });
  }
  if (method === 'POST' && path === '/v1/devices') {
    requirePhone(device);
    check(body.kind === 'phone' || body.kind === 'browser', 'bad_kind');
    const active = await env.DB.prepare("SELECT COUNT(*) AS n FROM devices WHERE vault_id = ? AND status = 'active'").bind(vaultId).first();
    check(active.n < 30, 'too_many_devices', 409);
    const id = await insertDevice(env, vaultId, newDevice(body, body.kind), device.id, now);
    return json({ deviceId: id }, 201);
  }
  m = path.match(/^\/v1\/devices\/([A-Za-z0-9_-]{22})\/revoke$/);
  if (method === 'POST' && m) {
    // A browser may only remove itself (sign-out); phones may remove anything, including a lost phone.
    check(device.kind === 'phone' || m[1] === device.id, 'forbidden', 403);
    // Never leave a vault without a phone: the condition is part of the same statement
    const r = await env.DB.prepare(
      `UPDATE devices SET status = 'revoked' WHERE id = ?1 AND vault_id = ?2 AND status = 'active'
         AND (kind = 'browser' OR (SELECT COUNT(*) FROM devices WHERE vault_id = ?2 AND kind = 'phone' AND status = 'active') > 1)`
    ).bind(m[1], vaultId).run();
    check(r.meta.changes === 1, 'not_found_or_last_phone', 409);
    return json({ ok: true });
  }

  // ---- encrypted storage: phones only
  if (method === 'GET' && path === '/v1/blobs') {
    requirePhone(device);
    const names = (url.searchParams.get('names') || '').split(',').filter(Boolean);
    // D1 allows at most 100 bound SQL parameters per query (1 vault_id + up to 90 names)
    check(names.length >= 1 && names.length <= 90, 'bad_names');
    names.forEach(blobKind);
    const rows = (await env.DB.prepare(`SELECT name, rev, data FROM blobs WHERE vault_id = ? AND name IN (${names.map(() => '?').join(',')})`)
      .bind(vaultId, ...names).all()).results;
    return json({ blobs: rows });
  }
  if (method === 'GET' && path === '/v1/keys') {
    requirePhone(device);
    const rows = (await env.DB.prepare("SELECT name, rev, data FROM blobs WHERE vault_id = ? AND name LIKE 'k:%'").bind(vaultId).all()).results;
    return json({ blobs: rows });
  }
  if (method === 'POST' && path === '/v1/blobs/commit') {
    requirePhone(device);
    const writes = Array.isArray(body.writes) ? body.writes : [];
    const deletes = Array.isArray(body.deletes) ? body.deletes : [];
    check(writes.length + deletes.length >= 1 && writes.length + deletes.length <= 400, 'bad_commit');
    const stmts = [];
    const seen = new Set();
    for (const w of writes) {
      const kind = blobKind(w.name);
      check(!seen.has(w.name), 'duplicate'); seen.add(w.name);
      check(Number.isSafeInteger(w.rev) && w.rev >= 1 && Number.isSafeInteger(w.expectRev) && w.expectRev >= 0, 'bad_rev');
      check(w.rev === w.expectRev + 1, 'bad_rev'); // one step at a time: no jumps, no rollback
      check(typeof w.data === 'string' && w.data.length >= 16 && B64U.test(w.data), 'bad_data');
      let proofHash = null;
      if (kind === 'key') {
        // Wrapped vault keys are create-only: a stolen device can add junk but not destroy the way back.
        check(w.expectRev === 0, 'create_only', 409);
        check(typeof w.proofHash === 'string' && /^[A-Za-z0-9_-]{43}$/.test(w.proofHash), 'bad_proof');
        proofHash = w.proofHash;
      }
      stmts.push(env.DB.prepare('INSERT INTO guard (ok) SELECT COALESCE((SELECT rev FROM blobs WHERE vault_id = ?1 AND name = ?2), 0) = ?3')
        .bind(vaultId, w.name, w.expectRev));
      stmts.push(env.DB.prepare(
        `INSERT INTO blobs (vault_id, name, rev, data, proof_hash, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(vault_id, name) DO UPDATE SET rev = ?3, data = ?4, updated_at = ?6`
      ).bind(vaultId, w.name, w.rev, w.data, proofHash, now));
    }
    for (const name of deletes) {
      check(blobKind(name) === 'entry', 'delete_only_records'); // the index and keys are never deleted
      stmts.push(env.DB.prepare('DELETE FROM blobs WHERE vault_id = ? AND name = ?').bind(vaultId, name));
    }
    stmts.push(env.DB.prepare('DELETE FROM guard')); // the guard rows have done their job
    try {
      await env.DB.batch(stmts); // all or nothing
    } catch (e) {
      if (/CHECK constraint/i.test(String(e?.message || e))) fail(409, 'conflict');
      throw e;
    }
    return json({ ok: true });
  }

  // ---- requests: a browser asks, a phone answers
  if (method === 'POST' && path === '/v1/requests') {
    check(device.kind === 'browser', 'forbidden', 403);
    check(HEX32.test(body.id || '') && ['fill', 'save', 'import'].includes(body.kind), 'bad_request');
    check(typeof body.body === 'string' && body.body.length >= 16 && B64U.test(body.body), 'bad_body');
    check(body.kind === 'import' || body.body.length <= 20_000, 'too_large', 413);
    await limit(env, `req:${device.id}`, 20, 60_000, now);
    // One pending request per browser: a new one replaces the previous
    await env.DB.prepare("DELETE FROM requests WHERE from_device = ? AND status = 'pending'").bind(device.id).run();
    const r = await env.DB.prepare(
      `INSERT OR IGNORE INTO requests (id, vault_id, from_device, kind, body, status, expires_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)`
    ).bind(body.id, vaultId, device.id, body.kind, body.body, now + REQUEST_TTL_MS).run();
    check(r.meta.changes === 1, 'exists', 409);
    return json({ expiresAt: now + REQUEST_TTL_MS }, 201);
  }
  m = path.match(/^\/v1\/requests\/([0-9a-f]{32})(\/answer)?$/);
  if (m) {
    const [, id, answer] = m;
    const load = () => env.DB.prepare('SELECT * FROM requests WHERE id = ? AND vault_id = ?').bind(id, vaultId).first();
    if (method === 'GET' && !answer) {
      let r = await load();
      check(r, 'not_found', 404);
      if (device.kind === 'phone') {
        check(r.status === 'pending' && r.expires_at >= now, 'not_found', 404);
        return json({ id: r.id, kind: r.kind, fromDevice: r.from_device, body: r.body, expiresAt: r.expires_at });
      }
      check(r.from_device === device.id, 'not_found', 404);
      // Long poll: the browser waits here instead of asking every second
      const until = Date.now() + (url.searchParams.has('wait') ? LONG_POLL_MS : 0);
      while (r && r.status === 'pending' && Date.now() < until && r.expires_at + (r.kind === 'fill' ? 0 : SAVE_GRACE_MS) >= Date.now()) {
        await sleep(1000);
        r = await load();
      }
      check(r, 'not_found', 404);
      return json({ status: r.status, response: r.response, answeredBy: r.answered_by, expiresAt: r.expires_at });
    }
    if (method === 'POST' && answer) {
      requirePhone(device);
      check(['approved', 'rejected', 'stored'].includes(body.status), 'bad_status');
      check(body.status !== 'approved' || (typeof body.response === 'string' && body.response.length <= 40_000 && B64U.test(body.response)), 'bad_response');
      // A save or import may finish after the deadline, a sign-in may not
      const r = await env.DB.prepare(
        `UPDATE requests SET status = ?, response = ?, answered_by = ?
         WHERE id = ? AND vault_id = ? AND status = 'pending'
           AND expires_at + CASE WHEN kind = 'fill' THEN 0 ELSE ? END >= ?`
      ).bind(body.status, body.status === 'approved' ? body.response : null, device.id, id, vaultId, SAVE_GRACE_MS, now).run();
      check(r.meta.changes === 1, 'not_found', 404);
      return json({ ok: true });
    }
    if (method === 'DELETE' && !answer) {
      const r = await env.DB.prepare('DELETE FROM requests WHERE id = ? AND vault_id = ? AND from_device = ?').bind(id, vaultId, device.id).run();
      return json({ ok: r.meta.changes === 1 });
    }
    return fail(405, 'method');
  }

  return fail(404, 'not_found');
}

/** Removes what is past its time. Runs from the cron trigger. */
export async function cleanup(env, now = Date.now()) {
  await env.DB.batch([
    env.DB.prepare('DELETE FROM requests WHERE expires_at < ?').bind(now - SAVE_GRACE_MS - 60_000),
    env.DB.prepare('DELETE FROM pairings WHERE expires_at < ?').bind(now),
    env.DB.prepare('DELETE FROM nonces WHERE at < ?').bind(now - 2 * CLOCK_SKEW_MS),
    env.DB.prepare('DELETE FROM limits WHERE window < ?').bind(now - 86_400_000),
  ]);
}

export default {
  async fetch(request, env) {
    const now = Date.now();
    try {
      return await route(request, env, now);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      console.error('internal', e?.message); // never logs bodies: they are ciphertext anyway
      return json({ error: 'internal' }, 500);
    }
  },
  async scheduled(_event, env) {
    await cleanup(env);
  },
};
