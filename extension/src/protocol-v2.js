/**
 * Cloud Vault protocol v2 (Cloudflare server): wire formats shared by the browser extension and,
 * byte for byte, by the Android app. Everything here is pure WebCrypto.
 *
 * Trust model: the server is trusted with availability only. Every message that matters is
 * encrypted end to end and signed by a device key; clients check signatures themselves.
 */
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  concatBytes,
  deriveEcdhSharedSecret,
  fromB64u,
  hkdfSha256,
  hmacSha256,
  importEcdhPublicSpki,
  importEcdsaPublicSpki,
  padFrame,
  randomBytes,
  sha256,
  sha256B64u,
  signEcdsaRaw,
  toB64u,
  toHex,
  unpadFrame,
  utf8,
  verifyEcdsaRaw,
  constantTimeEqual,
} from './crypto-core.js';

const dec = new TextDecoder();
export const jsonB64u = (obj) => toB64u(utf8(JSON.stringify(obj)));
export const fromJsonB64u = (s) => JSON.parse(dec.decode(fromB64u(s)));
export const newId = () => toHex(randomBytes(16));

export const deviceIdOf = async (signPubB64u) => (await sha256B64u(fromB64u(signPubB64u))).slice(0, 22);

/** What the server checks on every call. */
export const callTranscript = (method, path, time, nonce, bodyHash) => `cv1|api|${method}|${path}|${time}|${nonce}|${bodyHash}`;

// ---------------------------------------------------------------- devices

/** A phone vouches for another device of the vault by signing this. */
export const deviceCertTranscript = (vaultId, kind, signPub, ecdhPub, label) =>
  `cv2|device|${vaultId}|${kind}|${signPub}|${ecdhPub}|${label}`;

/**
 * Which phones to believe. Starts from phones met in person (pairing) and follows certificates:
 * a phone added by a trusted phone is trusted. The server cannot invent one.
 */
export async function trustedPhones(vaultId, roots, devices) {
  // Vouching survives the voucher: a phone removed later (lost) cannot act any more, but the
  // phones it added while it was trusted stay trusted. Only active phones are returned.
  const known = new Map(roots.map((r) => [r.id, { ...r }]));
  let grew = true;
  while (grew) {
    grew = false;
    for (const d of devices) {
      if (d.kind !== 'phone' || known.has(d.id) || !d.cert) continue;
      const signer = known.get(d.addedBy);
      if (!signer) continue;
      if (await verifyDeviceCert(vaultId, signer.signPub, d)) {
        known.set(d.id, { id: d.id, signPub: d.signPub, ecdhPub: d.ecdhPub, label: d.label });
        grew = true;
      }
    }
  }
  const byId = new Map(devices.map((d) => [d.id, d]));
  return [...known.values()].filter((p) => {
    const d = byId.get(p.id);
    return d && d.status === 'active' && d.signPub === p.signPub;
  });
}

export async function verifyDeviceCert(vaultId, signerSignPub, d) {
  if (await deviceIdOf(d.signPub) !== d.id) return false;
  try {
    const key = await importEcdsaPublicSpki(fromB64u(signerSignPub));
    return verifyEcdsaRaw(key, fromB64u(d.cert), utf8(deviceCertTranscript(vaultId, d.kind, d.signPub, d.ecdhPub, d.label)));
  } catch {
    return false;
  }
}

const phonesCanon = (phones) => phones.map((p) => `${p.id}:${p.signPub}:${p.ecdhPub}`).join(',');

// ---------------------------------------------------------------- pairing a browser

export const pairQrText = (pairId, fp, secret) => `cvpair:2|${pairId}|${fp}|${toB64u(secret)}`;

export function parsePairQr(text) {
  const m = /^cvpair:2\|([0-9a-f]{32})\|([A-Za-z0-9_-]{43})\|([A-Za-z0-9_-]{43})$/.exec(String(text));
  return m ? { pairId: m[1], fp: m[2], secret: fromB64u(m[3]) } : null;
}

export const pairMacTranscript = (pairId, fp, vaultId, phones) => `cv2|pair|${pairId}|${fp}|${vaultId}|${phonesCanon(phones)}`;

/** The browser checks that the phones in the answer came from the phone that scanned its code. */
export async function verifyPairAnswer(secret, pairId, fp, answer) {
  if (!/^[0-9a-f]{32}$/.test(answer.vaultId || '') || !Array.isArray(answer.phones) || !answer.phones.length) return false;
  for (const p of answer.phones) if (await deviceIdOf(p.signPub) !== p.id) return false;
  const mac = await hmacSha256(secret, pairMacTranscript(pairId, fp, answer.vaultId, answer.phones));
  return constantTimeEqual(mac, fromB64u(answer.mac || ''));
}

// ---------------------------------------------------------------- requests (browser -> phones)

/**
 * Encrypts a request once with a random key, and that key to every trusted phone (envelope).
 * Any of the phones can open it with its own hardware key; none of them shares a key with another.
 * Returns the body for the server plus the private ephemeral key, kept to read the answer.
 */
export async function encryptEnvelope({ id, kind, phones, payload, eph }) {
  if (!phones.length) throw new Error('No trusted phone');
  const k = randomBytes(32);
  const wraps = {};
  for (const p of phones) {
    const shared = await deriveEcdhSharedSecret(eph.privateKey, await importEcdhPublicSpki(fromB64u(p.ecdhPub)));
    const wrapKey = await hkdfSha256(shared, utf8(id), `cv2|req-wrap|${p.id}`, 32);
    const w = await aesGcmEncrypt(wrapKey, k, `cv2|req|${id}|${p.id}`);
    wraps[p.id] = toB64u(concatBytes(w.nonce, w.ciphertext));
  }
  const sealed = await aesGcmEncrypt(k, padFrame(utf8(JSON.stringify(payload))), `cv2|req|${id}|${kind}`);
  k.fill(0);
  return { id, kind, eph: toB64u(eph.spki), wraps, nonce: toB64u(sealed.nonce), ct: toB64u(sealed.ciphertext) };
}

/** Signs the envelope with the browser's device key; the QR carries the hash of exactly this. */
export async function signRequest(envelope, { from, createdAt, expiresAt, signKey }) {
  const { id, kind, eph, wraps, nonce, ct } = envelope;
  const inner = JSON.stringify({ v: 2, id, kind, from, createdAt, expiresAt, eph, wraps, nonce, ct });
  const sig = await signEcdsaRaw(signKey, utf8(inner));
  return { body: jsonB64u({ p: inner, s: toB64u(sig) }), hash: await sha256B64u(utf8(inner)) };
}

export async function sealRequest({ id, kind, from, phones, payload, createdAt, expiresAt, eph, signKey }) {
  return signRequest(await encryptEnvelope({ id, kind, phones, payload, eph }), { from, createdAt, expiresAt, signKey });
}

export const fillQrText = (id, hash) => `cvfill:2|${id}|${hash}`;

export function parseFillQr(text) {
  const m = /^cvfill:2\|([0-9a-f]{32})\|([A-Za-z0-9_-]{43})$/.exec(String(text));
  return m ? { id: m[1], hash: m[2] } : null;
}

/** Phone side (also used by tests): checks the browser's signature and opens the request. */
export async function openRequest({ body, expectHash, phoneId, phoneEcdhPriv, browserSignPub }) {
  const { p: inner, s } = fromJsonB64u(body);
  const hash = await sha256B64u(utf8(inner));
  if (hash !== expectHash) throw new Error('Request hash mismatch');
  if (!(await verifyEcdsaRaw(await importEcdsaPublicSpki(fromB64u(browserSignPub)), fromB64u(s), utf8(inner)))) {
    throw new Error('Request signature verification failed');
  }
  const r = JSON.parse(inner);
  const shared = await deriveEcdhSharedSecret(phoneEcdhPriv, await importEcdhPublicSpki(fromB64u(r.eph)));
  const wrapped = fromB64u(r.wraps[phoneId] || '');
  const wrapKey = await hkdfSha256(shared, utf8(r.id), `cv2|req-wrap|${phoneId}`, 32);
  const k = await aesGcmDecrypt(wrapKey, wrapped.slice(0, 12), wrapped.slice(12), `cv2|req|${r.id}|${phoneId}`);
  const payload = JSON.parse(dec.decode(unpadFrame(await aesGcmDecrypt(k, fromB64u(r.nonce), fromB64u(r.ct), `cv2|req|${r.id}|${r.kind}`))));
  return { request: r, payload, shared, hash };
}

export const responseSigTranscript = (id, hash, ctHash) => `cv2|respsig|${id}|${hash}|${ctHash}`;

/** Phone side: the accounts for this exact site, readable only with the request's ephemeral key. */
export async function sealResponse({ id, hash, shared, phoneId, signKey, payload }) {
  const key = await hkdfSha256(shared, utf8(id), `cv2|resp|${hash}`, 32);
  const sealed = await aesGcmEncrypt(key, padFrame(utf8(JSON.stringify(payload))), `cv2|resp|${id}|${hash}`);
  const sig = await signEcdsaRaw(signKey, utf8(responseSigTranscript(id, hash, await sha256B64u(sealed.ciphertext))));
  return jsonB64u({ phone: phoneId, nonce: toB64u(sealed.nonce), ct: toB64u(sealed.ciphertext), sig: toB64u(sig) });
}

/** Browser side: the answer must come from a trusted phone, for this very request. */
export async function openResponse({ response, answeredBy, id, hash, phones, ephPriv }) {
  const r = fromJsonB64u(response);
  const phone = phones.find((p) => p.id === r.phone && p.id === answeredBy);
  if (!phone) throw new Error('Answer from an untrusted phone');
  const ct = fromB64u(r.ct);
  const ok = await verifyEcdsaRaw(
    await importEcdsaPublicSpki(fromB64u(phone.signPub)),
    fromB64u(r.sig),
    utf8(responseSigTranscript(id, hash, await sha256B64u(ct)))
  );
  if (!ok) throw new Error('Phone response signature verification failed');
  const shared = await deriveEcdhSharedSecret(ephPriv, await importEcdhPublicSpki(fromB64u(phone.ecdhPub)));
  const key = await hkdfSha256(shared, utf8(id), `cv2|resp|${hash}`, 32);
  return JSON.parse(dec.decode(unpadFrame(await aesGcmDecrypt(key, fromB64u(r.nonce), ct, `cv2|resp|${id}|${hash}`))));
}

// ---------------------------------------------------------------- linking a phone (tests mirror the app)

export const linkQrText = (pairId, fp, secret) => `cvlink:1|${pairId}|${fp}|${toB64u(secret)}`;
export const linkMacTranscript = (pairId, fp, vaultId, keyVersion, phones, ct) =>
  `cv2|link|${pairId}|${fp}|${vaultId}|${keyVersion}|${phonesCanon(phones)}|${toB64u(ct)}`;

export async function sha256Hex(bytes) {
  return toHex(await sha256(bytes));
}
