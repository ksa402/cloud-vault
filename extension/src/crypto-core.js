/**
 * Cloud Vault — Shared Cryptographic Core (WebCrypto API)
 * Works identically in Node.js (v20+) and Chrome MV3 Extension (browser).
 * All wire formats are verified byte-for-byte against Android Kotlin via vectors.json.
 */

const enc = new TextEncoder();
const dec = new TextDecoder();

export const BUCKETS = [512, 2048, 8192, 32768];
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const CROCKFORD_MAP = (() => {
  const m = Object.create(null);
  for (let i = 0; i < CROCKFORD.length; i++) m[CROCKFORD[i]] = i;
  m['O'] = 0;
  m['I'] = 1;
  m['L'] = 1;
  return m;
})();

export function getSubtle() {
  return globalThis.crypto.subtle;
}

export function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function toB64u(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64u(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9\-_]*$/.test(str)) {
    throw new Error('Invalid base64url string');
  }
  let s = str.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function fromHex(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0) throw new Error('Invalid hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function utf8(str) {
  return enc.encode(str);
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function sha256(bytes) {
  const buf = await getSubtle().digest('SHA-256', bytes);
  return new Uint8Array(buf);
}

export async function sha256B64u(bytes) {
  return toB64u(await sha256(bytes));
}

// ============================================================
// HKDF-SHA256
// ============================================================

export async function hkdfSha256(ikmBytes, saltBytes, infoStr, lengthBytes = 32) {
  const subtle = getSubtle();
  const baseKey = await subtle.importKey('raw', ikmBytes, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: saltBytes,
      info: utf8(infoStr),
    },
    baseKey,
    lengthBytes * 8
  );
  return new Uint8Array(bits);
}

export async function deriveVaultSubkeys(vkBytes) {
  if (!(vkBytes instanceof Uint8Array) || vkBytes.length !== 32) {
    throw new Error('VK must be 32 bytes');
  }
  const salt = utf8('cloud-vault:v1');
  const [vaultKey, manifestKey] = await Promise.all([
    hkdfSha256(vkBytes, salt, 'vault-entries', 32),
    hkdfSha256(vkBytes, salt, 'vault-manifest', 32),
  ]);
  return { vaultKey, manifestKey };
}

// ============================================================
// Recovery Key: 160-bit Crockford Base32 (32 chars + 2 checksum chars)
// ============================================================

export async function encodeRecoveryKey(raw20Bytes) {
  if (!(raw20Bytes instanceof Uint8Array) || raw20Bytes.length !== 20) {
    throw new Error('Recovery key must be exactly 20 bytes (160 bits)');
  }
  let bits = 0;
  let bitCount = 0;
  let chars = '';
  for (const byte of raw20Bytes) {
    bits = (bits << 8) | byte;
    bitCount += 8;
    while (bitCount >= 5) {
      bitCount -= 5;
      chars += CROCKFORD[(bits >>> bitCount) & 31];
    }
  }
  // 10-bit SHA-256 checksum => 2 Crockford Base32 chars
  const digest = await sha256(raw20Bytes);
  const check10 = ((digest[0] << 2) | (digest[1] >>> 6)) & 0x3ff;
  const c1 = CROCKFORD[(check10 >>> 5) & 31];
  const c2 = CROCKFORD[check10 & 31];

  const groups = [];
  for (let i = 0; i < 32; i += 4) groups.push(chars.slice(i, i + 4));
  groups.push(c1 + c2);
  return groups.join('-');
}

export async function decodeRecoveryKey(formatted) {
  if (typeof formatted !== 'string') throw new Error('Invalid recovery key');
  const cleaned = formatted.replace(/[\s\-_]/g, '').toUpperCase();
  if (cleaned.length !== 34) {
    throw new Error(`Invalid recovery key length: expected 34 chars, got ${cleaned.length}`);
  }
  const vals = new Uint8Array(34);
  for (let i = 0; i < 34; i++) {
    const v = CROCKFORD_MAP[cleaned[i]];
    if (v === undefined) throw new Error(`Invalid Crockford character: ${cleaned[i]}`);
    vals[i] = v;
  }
  const out = new Uint8Array(20);
  let bits = 0;
  let bitCount = 0;
  let idx = 0;
  for (let i = 0; i < 32; i++) {
    bits = (bits << 5) | vals[i];
    bitCount += 5;
    if (bitCount >= 8) {
      bitCount -= 8;
      out[idx++] = (bits >>> bitCount) & 0xff;
    }
  }
  const expectedCheck = (vals[32] << 5) | vals[33];
  const digest = await sha256(out);
  const actualCheck = ((digest[0] << 2) | (digest[1] >>> 6)) & 0x3ff;
  if (expectedCheck !== actualCheck) {
    throw new Error('Recovery key checksum mismatch');
  }
  return out;
}

export async function deriveRecoveryKeys(raw20Bytes) {
  if (!(raw20Bytes instanceof Uint8Array) || raw20Bytes.length !== 20) {
    throw new Error('Recovery key must be 20 bytes');
  }
  const salt = utf8('cloud-vault:recovery:v1');
  const [recoveryWrapKey, recoveryAuth] = await Promise.all([
    hkdfSha256(raw20Bytes, salt, 'recovery-wrap', 32),
    hkdfSha256(raw20Bytes, salt, 'recovery-auth', 32),
  ]);
  const recoveryAuthHash = await sha256(recoveryAuth);
  return { recoveryWrapKey, recoveryAuth, recoveryAuthHash };
}

// ============================================================
// Fixed-Bucket Padding + AES-256-GCM with AAD
// ============================================================

export function chooseBucket(payloadLength) {
  const needed = 4 + payloadLength;
  for (const b of BUCKETS) {
    if (needed <= b) return b;
  }
  return Math.ceil(needed / 32768) * 32768;
}

export function padFrame(payloadBytes, deterministicPadByte = null) {
  const bucket = chooseBucket(payloadBytes.length);
  const out = new Uint8Array(bucket);
  const view = new DataView(out.buffer);
  view.setUint32(0, payloadBytes.length, false); // big-endian
  out.set(payloadBytes, 4);
  const padLen = bucket - 4 - payloadBytes.length;
  if (padLen > 0) {
    if (deterministicPadByte !== null) {
      out.fill(deterministicPadByte & 0xff, 4 + payloadBytes.length);
    } else {
      out.set(randomBytes(padLen), 4 + payloadBytes.length);
    }
  }
  return out;
}

export function unpadFrame(frameBytes) {
  if (!(frameBytes instanceof Uint8Array) || frameBytes.length < 4) {
    throw new Error('Malformed padded frame');
  }
  const view = new DataView(frameBytes.buffer, frameBytes.byteOffset, frameBytes.byteLength);
  const len = view.getUint32(0, false);
  if (4 + len > frameBytes.length) {
    throw new Error('Invalid padded frame length');
  }
  return frameBytes.slice(4, 4 + len);
}

export async function aesGcmEncrypt(keyBytes, plaintextBytes, aadStr, nonceBytes = null) {
  const subtle = getSubtle();
  const nonce = nonceBytes || randomBytes(12);
  if (nonce.length !== 12) throw new Error('AES-GCM nonce must be 12 bytes');
  const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: utf8(aadStr), tagLength: 128 },
    key,
    plaintextBytes
  );
  return { nonce, ciphertext: new Uint8Array(ct) };
}

export async function aesGcmDecrypt(keyBytes, nonceBytes, ciphertextBytes, aadStr) {
  const subtle = getSubtle();
  if (nonceBytes.length !== 12) throw new Error('AES-GCM nonce must be 12 bytes');
  const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv: nonceBytes, additionalData: utf8(aadStr), tagLength: 128 },
    key,
    ciphertextBytes
  );
  return new Uint8Array(pt);
}

export function entryAad(uid, entryId, revision) {
  return `cv1|entry|${uid}|${entryId}|${revision}`;
}

export function manifestAad(uid, shardIndex, globalRev) {
  return `cv1|manifest|${uid}|${shardIndex}|${globalRev}`;
}

export function recoveryWrapAad(uid, keyVersion) {
  return `cv1|recovery|${uid}|${keyVersion}`;
}

export async function encryptVaultEntry(vaultKey, uid, entryId, revision, entryObj, opts = {}) {
  const raw = utf8(JSON.stringify(entryObj));
  const padded = padFrame(raw, opts.padByte ?? null);
  return aesGcmEncrypt(vaultKey, padded, entryAad(uid, entryId, revision), opts.nonce || null);
}

export async function decryptVaultEntry(vaultKey, uid, entryId, revision, nonce, ciphertext) {
  const padded = await aesGcmDecrypt(vaultKey, nonce, ciphertext, entryAad(uid, entryId, revision));
  const raw = unpadFrame(padded);
  return JSON.parse(dec.decode(raw));
}

// ============================================================
// ECDSA P-256: ASN.1 DER <-> Raw 64-byte (r || s)
// ============================================================

export function rawToDerP256(raw) {
  if (!(raw instanceof Uint8Array) || raw.length !== 64) {
    throw new Error('P-256 raw signature must be 64 bytes');
  }
  const encodeInt = (slice) => {
    let i = 0;
    while (i < slice.length - 1 && slice[i] === 0) i++;
    let trimmed = slice.slice(i);
    if (trimmed[0] & 0x80) {
      const prefixed = new Uint8Array(trimmed.length + 1);
      prefixed[0] = 0;
      prefixed.set(trimmed, 1);
      trimmed = prefixed;
    }
    return concatBytes(new Uint8Array([0x02, trimmed.length]), trimmed);
  };
  const rEnc = encodeInt(raw.slice(0, 32));
  const sEnc = encodeInt(raw.slice(32, 64));
  return concatBytes(new Uint8Array([0x30, rEnc.length + sEnc.length]), rEnc, sEnc);
}

export function derToRawP256(der) {
  if (!(der instanceof Uint8Array) || der.length < 8 || der[0] !== 0x30) {
    throw new Error('Invalid DER ECDSA signature');
  }
  let pos = 1;
  let seqLen = der[pos++];
  if (seqLen & 0x80) {
    const numBytes = seqLen & 0x7f;
    if (numBytes !== 1 || pos >= der.length) throw new Error('Invalid DER length');
    seqLen = der[pos++];
  }
  if (pos + seqLen !== der.length) throw new Error('DER length mismatch');

  const readInt = () => {
    if (der[pos++] !== 0x02) throw new Error('Expected DER INTEGER');
    const len = der[pos++];
    if (len === 0 || pos + len > der.length) throw new Error('Invalid DER INTEGER length');
    let slice = der.slice(pos, pos + len);
    pos += len;
    if (slice.length > 33) throw new Error('DER INTEGER too large for P-256');
    if (slice.length === 33) {
      if (slice[0] !== 0x00) throw new Error('Invalid DER sign padding');
      slice = slice.slice(1);
    }
    const out = new Uint8Array(32);
    out.set(slice, 32 - slice.length);
    return out;
  };

  const r = readInt();
  const s = readInt();
  if (pos !== der.length) throw new Error('Trailing bytes in DER signature');
  return concatBytes(r, s);
}

export async function generateEcdsaKeyPair(extractable = false) {
  return getSubtle().generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    extractable,
    ['sign', 'verify']
  );
}

export async function generateEcdhKeyPair(extractable = false) {
  return getSubtle().generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    extractable,
    ['deriveBits']
  );
}

export async function exportSpki(publicKey) {
  return new Uint8Array(await getSubtle().exportKey('spki', publicKey));
}

export async function importEcdsaPublicSpki(spkiBytes) {
  return getSubtle().importKey(
    'spki',
    spkiBytes,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );
}

export async function importEcdhPublicSpki(spkiBytes) {
  return getSubtle().importKey(
    'spki',
    spkiBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    []
  );
}

export async function signEcdsaRaw(privateKey, messageBytes) {
  const sig = await getSubtle().sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    messageBytes
  );
  return new Uint8Array(sig); // WebCrypto natively outputs raw 64-byte r||s
}

export async function verifyEcdsaRaw(publicKey, rawSigBytes, messageBytes) {
  if (!(rawSigBytes instanceof Uint8Array) || rawSigBytes.length !== 64) return false;
  return getSubtle().verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    publicKey,
    rawSigBytes,
    messageBytes
  );
}

// ============================================================
// Pairing HMAC-SHA256 & QR Parsing
// ============================================================

export function pairingTranscript(uid, pairingId, extPubFp, phoneSignFp, phoneEcdhFp) {
  return `cv1|pair|${uid}|${pairingId}|${extPubFp}|${phoneSignFp}|${phoneEcdhFp}`;
}

export async function hmacSha256(secretBytes, messageStr) {
  const subtle = getSubtle();
  const key = await subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await subtle.sign('HMAC', key, utf8(messageStr));
  return new Uint8Array(sig);
}

export async function computePairingMac(secretBytes, uid, pairingId, extPubFp, phoneSignFp, phoneEcdhFp) {
  const msg = pairingTranscript(uid, pairingId, extPubFp, phoneSignFp, phoneEcdhFp);
  return hmacSha256(secretBytes, msg);
}

export async function verifyPairingMac(secretBytes, macBytes, uid, pairingId, extPubFp, phoneSignFp, phoneEcdhFp) {
  const expected = await computePairingMac(secretBytes, uid, pairingId, extPubFp, phoneSignFp, phoneEcdhFp);
  return constantTimeEqual(expected, macBytes);
}

export function formatPairingQr(pairingId, extPubFp, pairingSecretBytes) {
  return `cvpair:1|${pairingId}|${extPubFp}|${toB64u(pairingSecretBytes)}`;
}

export function parsePairingQr(qrText) {
  if (typeof qrText !== 'string' || !qrText.startsWith('cvpair:1|')) return null;
  const parts = qrText.split('|');
  if (parts.length !== 4) return null;
  const [, pairingId, extPubFp, secretB64u] = parts;
  if (!/^[a-f0-9]{32}$/.test(pairingId)) return null;
  const secret = fromB64u(secretB64u);
  if (secret.length !== 32) return null;
  return { version: 1, pairingId, extPubFp, pairingSecret: secret };
}

export function formatFillQr(requestId, reqHash) {
  return `cvfill:1|${requestId}|${reqHash}`;
}

export function parseFillQr(qrText) {
  if (typeof qrText !== 'string' || !qrText.startsWith('cvfill:1|')) return null;
  const parts = qrText.split('|');
  if (parts.length !== 3) return null;
  const [, requestId, reqHash] = parts;
  if (!/^[a-f0-9]{32}$/.test(requestId) || !reqHash) return null;
  return { version: 1, requestId, reqHash };
}

// ============================================================
// End-to-End Encrypted Fill Protocol (ECDH + HKDF + AES-GCM + ECDSA)
// ============================================================

export async function deriveEcdhSharedSecret(privateKey, peerPublicKey) {
  const bits = await getSubtle().deriveBits(
    { name: 'ECDH', public: peerPublicKey },
    privateKey,
    256
  );
  return new Uint8Array(bits);
}

export async function buildFillRequestTranscript({
  uid,
  extId,
  requestId,
  createdAt,
  expiresAt,
  extEphPubSpki,
  encOriginCiphertext,
}) {
  const ephHash = await sha256B64u(extEphPubSpki);
  const ctHash = await sha256B64u(encOriginCiphertext);
  const transcript = `cv1|reqsig|${uid}|${extId}|${requestId}|${createdAt}|${expiresAt}|${ephHash}|${ctHash}`;
  const reqHash = await sha256B64u(utf8(transcript));
  return { transcript, reqHash };
}

export async function buildFillResponseTranscript({
  uid,
  extId,
  requestId,
  reqHash,
  respNonce,
  respCiphertext,
}) {
  const nHash = await sha256B64u(respNonce);
  const cHash = await sha256B64u(respCiphertext);
  return `cv1|respsig|${uid}|${extId}|${requestId}|${reqHash}|${nHash}|${cHash}`;
}

export async function encryptFillRequestOrigin({
  sharedSecret,
  uid,
  extId,
  requestId,
  origin,
  nonce = null,
  padded = false,
}) {
  const reqKey = await hkdfSha256(sharedSecret, utf8(requestId), `cv1|fill-req|${uid}|${extId}`, 32);
  const aad = `cv1|req|${uid}|${extId}|${requestId}`;
    let body = JSON.stringify({ origin });
  if (padded) {
    // Trailing spaces are legal JSON: hides the length of the URL / password from the server
    const len = utf8(body).length;
    const size = len <= 512 ? 512 : Math.ceil(len / 2048) * 2048;
    body += ' '.repeat(size - len);
  }
  return aesGcmEncrypt(reqKey, utf8(body), aad, nonce);
}

export async function decryptFillRequestOrigin({
  sharedSecret,
  uid,
  extId,
  requestId,
  nonce,
  ciphertext,
}) {
  const reqKey = await hkdfSha256(sharedSecret, utf8(requestId), `cv1|fill-req|${uid}|${extId}`, 32);
  const aad = `cv1|req|${uid}|${extId}|${requestId}`;
  const pt = await aesGcmDecrypt(reqKey, nonce, ciphertext, aad);
  return JSON.parse(dec.decode(pt));
}

export async function encryptFillResponse({
  sharedSecret,
  uid,
  extId,
  requestId,
  reqHash,
  payloadObj,
  nonce = null,
  padByte = null,
}) {
  const respKey = await hkdfSha256(
    sharedSecret,
    utf8(requestId),
    `cv1|fill-resp|${uid}|${extId}|${reqHash}`,
    32
  );
  const aad = `cv1|resp|${uid}|${extId}|${requestId}|${reqHash}`;
  const padded = padFrame(utf8(JSON.stringify(payloadObj)), padByte);
  return aesGcmEncrypt(respKey, padded, aad, nonce);
}

export async function decryptFillResponse({
  sharedSecret,
  uid,
  extId,
  requestId,
  reqHash,
  nonce,
  ciphertext,
}) {
  const respKey = await hkdfSha256(
    sharedSecret,
    utf8(requestId),
    `cv1|fill-resp|${uid}|${extId}|${reqHash}`,
    32
  );
  const aad = `cv1|resp|${uid}|${extId}|${requestId}|${reqHash}`;
  const padded = await aesGcmDecrypt(respKey, nonce, ciphertext, aad);
  const raw = unpadFrame(padded);
  return JSON.parse(dec.decode(raw));
}
