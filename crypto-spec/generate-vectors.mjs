/**
 * Generates deterministic cross-platform cryptographic test vectors (vectors.json)
 * consumed by BOTH Node.js tests and Android Kotlin JUnit tests.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  toB64u,
  toHex,
  fromHex,
  utf8,
  sha256,
  deriveVaultSubkeys,
  encodeRecoveryKey,
  deriveRecoveryKeys,
  encryptVaultEntry,
  aesGcmEncrypt,
  recoveryWrapAad,
  generateEcdsaKeyPair,
  generateEcdhKeyPair,
  exportSpki,
  signEcdsaRaw,
  rawToDerP256,
  computePairingMac,
  pairingTranscript,
  deriveEcdhSharedSecret,
  encryptFillRequestOrigin,
  buildFillRequestTranscript,
  encryptFillResponse,
  buildFillResponseTranscript,
} from './src/crypto-core.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function main() {
  const uid = 'uid_test_cloudvault_001';
  const extId = 'ext_chrome_desktop_01';
  const entryId = '0123456789abcdef0123456789abcdef';
  const pairingId = 'fedcba9876543210fedcba9876543210';
  const requestId = 'aabbccddeeff00112233445566778899';

  // 1. VK & HKDF Subkeys
  const vk = fromHex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
  const { vaultKey, manifestKey } = await deriveVaultSubkeys(vk);

  // 2. Recovery Key (160-bit) + HKDF separation + wrapped VK
  const recoveryRaw = fromHex('11223344556677889900aabbccddeeff12345678');
  const recoveryFormatted = await encodeRecoveryKey(recoveryRaw);
  const { recoveryWrapKey, recoveryAuth, recoveryAuthHash } = await deriveRecoveryKeys(recoveryRaw);
  const recoveryNonce = fromHex('a1a2a3a4a5a6a7a8a9aaabac');
  const wrappedVk = await aesGcmEncrypt(recoveryWrapKey, vk, recoveryWrapAad(uid, 1), recoveryNonce);

  // 3. Vault Entry AES-256-GCM + AAD + Fixed-Bucket Padding (512B bucket)
  const entryObj = {
    title: 'GitHub',
    origins: ['https://github.com'],
    username: 'sohib@example.com',
    password: 'Correct-Horse-Battery-Staple-99!',
    notes: 'Personal account',
    tags: ['dev'],
  };
  const entryNonce = fromHex('0102030405060708090a0b0c');
  const encEntry = await encryptVaultEntry(vaultKey, uid, entryId, 3, entryObj, {
    nonce: entryNonce,
    padByte: 0x5a,
  });

  // 4. ECDSA P-256 Signing & DER <-> Raw r||s Interop
  const phoneSignKp = await generateEcdsaKeyPair(true);
  const phoneSignSpki = await exportSpki(phoneSignKp.publicKey);
  const extSignKp = await generateEcdsaKeyPair(true);
  const extSignSpki = await exportSpki(extSignKp.publicKey);
  const sampleMsg = 'cv1|test-signature|hello-cloud-vault';
  const sampleSigRaw = await signEcdsaRaw(extSignKp.privateKey, utf8(sampleMsg));
  const sampleSigDer = rawToDerP256(sampleSigRaw);

  // 5. Pairing HMAC-SHA256
  const phoneEcdhKp = await generateEcdhKeyPair(true);
  const phoneEcdhSpki = await exportSpki(phoneEcdhKp.publicKey);
  const pairingSecret = fromHex('ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100');
  const extPubFp = toB64u(await sha256(extSignSpki));
  const phoneSignFp = toB64u(await sha256(phoneSignSpki));
  const phoneEcdhFp = toB64u(await sha256(phoneEcdhSpki));
  const pairMac = await computePairingMac(
    pairingSecret,
    uid,
    pairingId,
    extPubFp,
    phoneSignFp,
    phoneEcdhFp
  );

  // 6. Full E2EE Fill Protocol (ECDH + Request Origin Enc + Request Sig + Response Enc + Response Sig)
  const extEphKp = await generateEcdhKeyPair(true);
  const extEphSpki = await exportSpki(extEphKp.publicKey);
  const extEphPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', extEphKp.privateKey));
  const phoneEcdhPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', phoneEcdhKp.privateKey));

  const shared = await deriveEcdhSharedSecret(extEphKp.privateKey, phoneEcdhKp.publicKey);
  const origin = 'https://github.com';
  const originNonce = fromHex('102030405060708090a0b0c0');
  const encOrigin = await encryptFillRequestOrigin({
    sharedSecret: shared,
    uid,
    extId,
    requestId,
    origin,
    nonce: originNonce,
  });
  const createdAt = 1765990000000;
  const expiresAt = 1765990060000;
  const { transcript: reqTranscript, reqHash } = await buildFillRequestTranscript({
    uid,
    extId,
    requestId,
    createdAt,
    expiresAt,
    extEphPubSpki: extEphSpki,
    encOriginCiphertext: encOrigin.ciphertext,
  });
  const reqSigRaw = await signEcdsaRaw(extSignKp.privateKey, utf8(reqTranscript));

  const respPayload = {
    username: 'sohib@example.com',
    password: 'Correct-Horse-Battery-Staple-99!',
    origin,
  };
  const respNonce = fromHex('c0b0a0908070605040302010');
  const encResp = await encryptFillResponse({
    sharedSecret: shared,
    uid,
    extId,
    requestId,
    reqHash,
    payloadObj: respPayload,
    nonce: respNonce,
    padByte: 0x33,
  });
  const respTranscript = await buildFillResponseTranscript({
    uid,
    extId,
    requestId,
    reqHash,
    respNonce: encResp.nonce,
    respCiphertext: encResp.ciphertext,
  });
  const respSigRaw = await signEcdsaRaw(phoneSignKp.privateKey, utf8(respTranscript));

  const vectors = {
    version: 1,
    uid,
    extId,
    entryId,
    pairingId,
    requestId,
    vkHex: toHex(vk),
    subkeys: {
      vaultKeyHex: toHex(vaultKey),
      manifestKeyHex: toHex(manifestKey),
    },
    recovery: {
      rawHex: toHex(recoveryRaw),
      formatted: recoveryFormatted,
      wrapKeyHex: toHex(recoveryWrapKey),
      authHex: toHex(recoveryAuth),
      authHashHex: toHex(recoveryAuthHash),
      keyVersion: 1,
      wrappedNonceHex: toHex(recoveryNonce),
      wrappedCiphertextB64u: toB64u(wrappedVk.ciphertext),
    },
    vaultEntry: {
      revision: 3,
      plaintextObj: entryObj,
      nonceHex: toHex(entryNonce),
      ciphertextB64u: toB64u(encEntry.ciphertext),
      expectedPaddedLen: 512,
    },
    ecdsa: {
      extSignPubSpkiB64u: toB64u(extSignSpki),
      phoneSignPubSpkiB64u: toB64u(phoneSignSpki),
      sampleMsg,
      sampleSigRawB64u: toB64u(sampleSigRaw),
      sampleSigDerB64u: toB64u(sampleSigDer),
    },
    pairing: {
      pairingSecretHex: toHex(pairingSecret),
      extPubFp,
      phoneSignFp,
      phoneEcdhFp,
      transcript: pairingTranscript(uid, pairingId, extPubFp, phoneSignFp, phoneEcdhFp),
      macB64u: toB64u(pairMac),
    },
    fillProtocol: {
      origin,
      createdAt,
      expiresAt,
      extEphPubSpkiB64u: toB64u(extEphSpki),
      extEphPrivPkcs8B64u: toB64u(extEphPkcs8),
      phoneEcdhPubSpkiB64u: toB64u(phoneEcdhSpki),
      phoneEcdhPrivPkcs8B64u: toB64u(phoneEcdhPkcs8),
      sharedSecretHex: toHex(shared),
      originNonceHex: toHex(originNonce),
      encOriginB64u: toB64u(encOrigin.ciphertext),
      reqTranscript,
      reqHash,
      reqSigRawB64u: toB64u(reqSigRaw),
      respPayload,
      respNonceHex: toHex(respNonce),
      respCiphertextB64u: toB64u(encResp.ciphertext),
      respTranscript,
      respSigRawB64u: toB64u(respSigRaw),
    },
  };

  const outPath = path.join(__dirname, 'vectors.json');
  fs.writeFileSync(outPath, JSON.stringify(vectors, null, 2) + '\n', 'utf8');
  console.log(`Generated ${outPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
