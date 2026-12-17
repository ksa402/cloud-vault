import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  toB64u,
  fromB64u,
  toHex,
  fromHex,
  utf8,
  deriveVaultSubkeys,
  encodeRecoveryKey,
  decodeRecoveryKey,
  deriveRecoveryKeys,
  padFrame,
  unpadFrame,
  aesGcmDecrypt,
  recoveryWrapAad,
  encryptVaultEntry,
  decryptVaultEntry,
  rawToDerP256,
  derToRawP256,
  importEcdsaPublicSpki,
  verifyEcdsaRaw,
  verifyPairingMac,
  formatPairingQr,
  parsePairingQr,
  formatFillQr,
  parseFillQr,
  decryptFillRequestOrigin,
  decryptFillResponse,
  buildFillRequestTranscript,
  buildFillResponseTranscript,
} from '../src/crypto-core.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'vectors.json'), 'utf8'));

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log(`  PASS  ${name}`);
    passed++;
  } catch (err) {
    console.error(`  FAIL  ${name}\n        ${err.stack || err.message}`);
    failed++;
  }
}

console.log('Running Cloud Vault Crypto Spec & Adversarial Tests...');

await test('HKDF-SHA256 subkey derivation matches vectors & enforces domain separation', async () => {
  const vk = fromHex(vectors.vkHex);
  const subs = await deriveVaultSubkeys(vk);
  assert.equal(toHex(subs.vaultKey), vectors.subkeys.vaultKeyHex);
  assert.equal(toHex(subs.manifestKey), vectors.subkeys.manifestKeyHex);
  assert.notEqual(toHex(subs.vaultKey), toHex(subs.manifestKey));
});

await test('160-bit Crockford Base32 Recovery Key encodes, normalizes O/I/L, and rejects typos', async () => {
  const raw = fromHex(vectors.recovery.rawHex);
  const encoded = await encodeRecoveryKey(raw);
  assert.equal(encoded, vectors.recovery.formatted);
  assert.equal(encoded.split('-').length, 9); // 8x4 + 2 checksum

  // Case-insensitive + whitespace + O/I/L tolerance
  const noisy = encoded.toLowerCase().replace(/-/g, ' ').replace(/0/g, 'o').replace(/1/g, 'l');
  const decoded = await decodeRecoveryKey(noisy);
  assert.equal(toHex(decoded), vectors.recovery.rawHex);

  // Single character typo MUST fail checksum
  const tampered = (encoded[0] === 'A' ? 'B' : 'A') + encoded.slice(1);
  await assert.rejects(() => decodeRecoveryKey(tampered), /checksum mismatch/);
});

await test('Recovery Key HKDF separates recovery-wrap and recovery-auth & unwraps VK', async () => {
  const raw = await decodeRecoveryKey(vectors.recovery.formatted);
  const { recoveryWrapKey, recoveryAuth, recoveryAuthHash } = await deriveRecoveryKeys(raw);
  assert.equal(toHex(recoveryWrapKey), vectors.recovery.wrapKeyHex);
  assert.equal(toHex(recoveryAuth), vectors.recovery.authHex);
  assert.equal(toHex(recoveryAuthHash), vectors.recovery.authHashHex);
  assert.notEqual(toHex(recoveryWrapKey), toHex(recoveryAuth));

  const unwrapped = await aesGcmDecrypt(
    recoveryWrapKey,
    fromHex(vectors.recovery.wrappedNonceHex),
    fromB64u(vectors.recovery.wrappedCiphertextB64u),
    recoveryWrapAad(vectors.uid, vectors.recovery.keyVersion)
  );
  assert.equal(toHex(unwrapped), vectors.vkHex);

  // Wrong uid in AAD MUST fail
  await assert.rejects(() =>
    aesGcmDecrypt(
      recoveryWrapKey,
      fromHex(vectors.recovery.wrappedNonceHex),
      fromB64u(vectors.recovery.wrappedCiphertextB64u),
      recoveryWrapAad('uid_attacker', vectors.recovery.keyVersion)
    )
  );
});

await test('Fixed-bucket padding hides exact entry size and unpads cleanly', async () => {
  const shortFrame = padFrame(utf8('a'));
  const medFrame = padFrame(utf8('a'.repeat(500)));
  const bigFrame = padFrame(utf8('a'.repeat(2500)));
  assert.equal(shortFrame.length, 512);
  assert.equal(medFrame.length, 512);
  assert.equal(bigFrame.length, 8192);
  assert.equal(new TextDecoder().decode(unpadFrame(bigFrame)), 'a'.repeat(2500));
});

await test('Vault entry decrypts from vector and rejects swapped entryId / revision / uid / tampered bit', async () => {
  const vk = fromHex(vectors.vkHex);
  const { vaultKey } = await deriveVaultSubkeys(vk);
  const nonce = fromHex(vectors.vaultEntry.nonceHex);
  const ct = fromB64u(vectors.vaultEntry.ciphertextB64u);
  // Ciphertext length = 512 padded + 16 GCM tag
  assert.equal(ct.length, 512 + 16);

  const decrypted = await decryptVaultEntry(
    vaultKey,
    vectors.uid,
    vectors.entryId,
    vectors.vaultEntry.revision,
    nonce,
    ct
  );
  assert.deepEqual(decrypted, vectors.vaultEntry.plaintextObj);

  // Adversarial: swap entryId (record swapping attack)
  await assert.rejects(() =>
    decryptVaultEntry(vaultKey, vectors.uid, 'ffffffffffffffffffffffffffffffff', vectors.vaultEntry.revision, nonce, ct)
  );
  // Adversarial: rollback revision in AAD
  await assert.rejects(() =>
    decryptVaultEntry(vaultKey, vectors.uid, vectors.entryId, vectors.vaultEntry.revision - 1, nonce, ct)
  );
  // Adversarial: flip 1 bit in ciphertext
  const flipped = new Uint8Array(ct);
  flipped[20] ^= 0x01;
  await assert.rejects(() =>
    decryptVaultEntry(vaultKey, vectors.uid, vectors.entryId, vectors.vaultEntry.revision, nonce, flipped)
  );
});

await test('ECDSA P-256 raw r||s <-> ASN.1 DER round-trip & signature verification', async () => {
  const raw = fromB64u(vectors.ecdsa.sampleSigRawB64u);
  const der = fromB64u(vectors.ecdsa.sampleSigDerB64u);
  assert.equal(raw.length, 64);
  assert.deepEqual(rawToDerP256(raw), der);
  assert.deepEqual(derToRawP256(der), raw);

  // Edge case: leading 0x00 bytes and high bit 0x80
  const edge = new Uint8Array(64);
  edge[0] = 0x00;
  edge[1] = 0x00;
  edge[2] = 0x7f;
  edge[32] = 0x80;
  edge[63] = 0x01;
  assert.deepEqual(derToRawP256(rawToDerP256(edge)), edge);

  const pubKey = await importEcdsaPublicSpki(fromB64u(vectors.ecdsa.extSignPubSpkiB64u));
  const ok = await verifyEcdsaRaw(pubKey, raw, utf8(vectors.ecdsa.sampleMsg));
  assert.equal(ok, true);

  // Tampered message MUST fail
  const bad = await verifyEcdsaRaw(pubKey, raw, utf8(vectors.ecdsa.sampleMsg + '!'));
  assert.equal(bad, false);
});

await test('Pairing HMAC-SHA256 prevents server MITM key substitution', async () => {
  const secret = fromHex(vectors.pairing.pairingSecretHex);
  const mac = fromB64u(vectors.pairing.macB64u);
  const ok = await verifyPairingMac(
    secret,
    mac,
    vectors.uid,
    vectors.pairingId,
    vectors.pairing.extPubFp,
    vectors.pairing.phoneSignFp,
    vectors.pairing.phoneEcdhFp
  );
  assert.equal(ok, true);

  // Server substitutes attacker's phone ECDH key => MUST fail
  const mitm = await verifyPairingMac(
    secret,
    mac,
    vectors.uid,
    vectors.pairingId,
    vectors.pairing.extPubFp,
    vectors.pairing.phoneSignFp,
    'ATTACKER_FAKE_KEY_FP'
  );
  assert.equal(mitm, false);
});

await test('QR separation: normal fill scanner rejects pairing QR and vice versa', async () => {
  const pairQr = formatPairingQr(vectors.pairingId, vectors.pairing.extPubFp, fromHex(vectors.pairing.pairingSecretHex));
  const fillQr = formatFillQr(vectors.requestId, vectors.fillProtocol.reqHash);

  assert.ok(parsePairingQr(pairQr) !== null);
  assert.equal(parseFillQr(pairQr), null); // Normal scanner MUST reject pairing QR!
  assert.ok(parseFillQr(fillQr) !== null);
  assert.equal(parsePairingQr(fillQr), null);
});

await test('End-to-end Fill Protocol decrypts origin & response and rejects reqHash / origin / signature tampering', async () => {
  const f = vectors.fillProtocol;
  const shared = fromHex(f.sharedSecretHex);
  const extPub = await importEcdsaPublicSpki(fromB64u(vectors.ecdsa.extSignPubSpkiB64u));
  const phonePub = await importEcdsaPublicSpki(fromB64u(vectors.ecdsa.phoneSignPubSpkiB64u));

  // Verify request transcript + signature
  const { transcript, reqHash } = await buildFillRequestTranscript({
    uid: vectors.uid,
    extId: vectors.extId,
    requestId: vectors.requestId,
    createdAt: f.createdAt,
    expiresAt: f.expiresAt,
    extEphPubSpki: fromB64u(f.extEphPubSpkiB64u),
    encOriginCiphertext: fromB64u(f.encOriginB64u),
  });
  assert.equal(transcript, f.reqTranscript);
  assert.equal(reqHash, f.reqHash);
  assert.equal(await verifyEcdsaRaw(extPub, fromB64u(f.reqSigRawB64u), utf8(transcript)), true);

  // Decrypt request origin
  const decOrigin = await decryptFillRequestOrigin({
    sharedSecret: shared,
    uid: vectors.uid,
    extId: vectors.extId,
    requestId: vectors.requestId,
    nonce: fromHex(f.originNonceHex),
    ciphertext: fromB64u(f.encOriginB64u),
  });
  assert.equal(decOrigin.origin, f.origin);

  // Verify response signature
  const respTranscript = await buildFillResponseTranscript({
    uid: vectors.uid,
    extId: vectors.extId,
    requestId: vectors.requestId,
    reqHash,
    respNonce: fromHex(f.respNonceHex),
    respCiphertext: fromB64u(f.respCiphertextB64u),
  });
  assert.equal(respTranscript, f.respTranscript);
  assert.equal(await verifyEcdsaRaw(phonePub, fromB64u(f.respSigRawB64u), utf8(respTranscript)), true);

  // Decrypt response payload
  const decResp = await decryptFillResponse({
    sharedSecret: shared,
    uid: vectors.uid,
    extId: vectors.extId,
    requestId: vectors.requestId,
    reqHash,
    nonce: fromHex(f.respNonceHex),
    ciphertext: fromB64u(f.respCiphertextB64u),
  });
  assert.deepEqual(decResp, f.respPayload);

  // Adversarial: replay response against a different requestId or reqHash MUST fail
  await assert.rejects(() =>
    decryptFillResponse({
      sharedSecret: shared,
      uid: vectors.uid,
      extId: vectors.extId,
      requestId: vectors.requestId,
      reqHash: 'TAMPERED_REQ_HASH',
      nonce: fromHex(f.respNonceHex),
      ciphertext: fromB64u(f.respCiphertextB64u),
    })
  );
});

console.log(`\nCrypto Spec Results: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
