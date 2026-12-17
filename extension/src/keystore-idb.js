/**
 * Cloud Vault — Non-Extractable Key Storage in IndexedDB
 * Stores:
 *  - Permanent ECDSA P-256 identity keypair (`ext-sign-key`), extractable = false
 *  - Per-request ephemeral ECDH P-256 keypairs (`eph:<requestId>`), extractable = false,
 *    surviving MV3 service worker sleep and deleted immediately on completion, expiry, or startup.
 */
import { generateEcdsaKeyPair, generateEcdhKeyPair, exportSpki } from './crypto-core.js';

const DB_NAME = 'cloud_vault_keys_v1';
const STORE = 'keys';

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE)) {
        db.createObjectStore(STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readonly');
    const req = tx.objectStore(STORE).get(key);
    req.onsuccess = () => resolve(req.result ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function idbPut(key, val) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).put(val, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function idbDelete(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function idbKeys() {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readonly');
    const req = tx.objectStore(STORE).getAllKeys();
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error);
  });
}

export async function getOrCreateIdentityKey() {
  let kp = await idbGet('ext-sign-key');
  if (!kp) {
    kp = await generateEcdsaKeyPair(false); // extractable = false!
    await idbPut('ext-sign-key', kp);
  }
  const spki = await exportSpki(kp.publicKey);
  return { privateKey: kp.privateKey, publicKey: kp.publicKey, spki };
}

/** Registered with the server next to the signing key (devices always have both). */
export async function getOrCreateEcdhIdentity() {
  let kp = await idbGet('ext-ecdh-key');
  if (!kp) {
    kp = await generateEcdhKeyPair(false);
    await idbPut('ext-ecdh-key', kp);
  }
  return { publicKey: kp.publicKey, spki: await exportSpki(kp.publicKey) };
}

export async function destroyIdentityKey() {
  await idbDelete('ext-sign-key');
  await idbDelete('ext-ecdh-key');
}

export async function createEphemeralKey(requestId) {
  const kp = await generateEcdhKeyPair(false); // extractable = false!
  await idbPut(`eph:${requestId}`, {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    createdAt: Date.now(),
  });
  const spki = await exportSpki(kp.publicKey);
  return { privateKey: kp.privateKey, publicKey: kp.publicKey, spki };
}

export async function getEphemeralKey(requestId) {
  return idbGet(`eph:${requestId}`);
}

export async function deleteEphemeralKey(requestId) {
  await idbDelete(`eph:${requestId}`);
}

export async function clearAllEphemeralKeys() {
  const keys = await idbKeys();
  for (const k of keys) {
    if (typeof k === 'string' && k.startsWith('eph:')) {
      await idbDelete(k);
    }
  }
}
