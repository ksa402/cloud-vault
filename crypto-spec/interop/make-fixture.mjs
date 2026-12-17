// Step 1 of the JS <-> Kotlin check: the browser side builds a request and a pairing answer to check.
// node crypto-spec/interop/make-fixture.mjs  ->  crypto-spec/interop/fixture.json
import fs from 'node:fs';
import { toB64u, utf8, exportSpki } from '../../extension/src/crypto-core.js';
import { deviceIdOf, sealRequest } from '../../extension/src/protocol-v2.js';

const ecdsa = () => crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const ecdh = () => crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
const pkcs8 = async (k) => toB64u(new Uint8Array(await crypto.subtle.exportKey('pkcs8', k)));

const browser = await ecdsa();
const phoneSign = await ecdsa();
const phoneEcdh = await ecdh();
const eph = await ecdh();
const phone = { signPub: toB64u(await exportSpki(phoneSign.publicKey)), ecdhPub: toB64u(await exportSpki(phoneEcdh.publicKey)) };
phone.id = await deviceIdOf(phone.signPub);
const browserSignPub = toB64u(await exportSpki(browser.publicKey));
const id = 'ab'.repeat(16);
const payload = { origin: 'https://bank.example', note: 'عربي / "quotes" \u2028' };
const { body, hash } = await sealRequest({
  id, kind: 'fill', from: await deviceIdOf(browserSignPub), phones: [phone], payload,
  createdAt: 1, expiresAt: 2, eph: { privateKey: eph.privateKey, spki: await exportSpki(eph.publicKey) }, signKey: browser.privateKey,
});
fs.writeFileSync(new URL('./fixture.json', import.meta.url), JSON.stringify({
  id, body, hash, payload, browserSignPub, phone,
  phoneSignPkcs8: await pkcs8(phoneSign.privateKey), phoneEcdhPkcs8: await pkcs8(phoneEcdh.privateKey), ephPkcs8: await pkcs8(eph.privateKey),
  pair: { secret: toB64u(crypto.getRandomValues(new Uint8Array(32))), pairId: 'cd'.repeat(16), fp: toB64u(new Uint8Array(32)), vaultId: 'ef'.repeat(16) },
}, null, 2));
console.log('fixture written');
