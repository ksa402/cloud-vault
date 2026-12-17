// Step 3: the browser side checks what the Kotlin code produced (android unit test -> kotlin-output.json).
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { fromB64u, utf8, hmacSha256, toB64u } from '../../extension/src/crypto-core.js';
import { openResponse, verifyPairAnswer, verifyDeviceCert, deviceIdOf } from '../../extension/src/protocol-v2.js';

const fx = JSON.parse(fs.readFileSync(new URL('./fixture.json', import.meta.url)));
const out = JSON.parse(fs.readFileSync(new URL('./kotlin-output.json', import.meta.url)));
const ephPriv = await crypto.subtle.importKey('pkcs8', fromB64u(fx.ephPkcs8), { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
const res = await openResponse({ response: out.response, answeredBy: fx.phone.id, id: fx.id, hash: fx.hash, phones: [fx.phone], ephPriv });
assert.deepEqual(res, { origin: 'https://bank.example', accounts: [{ username: 'me@example.com', password: 'p@ss "word" عربي' }] });
const p = fx.pair;
assert.equal(await verifyPairAnswer(fromB64u(p.secret), p.pairId, p.fp, out.pairAnswer), true, 'pair MAC');
assert.equal(await verifyDeviceCert(p.vaultId, fx.phone.signPub, out.cert), true, 'device certificate');
console.log('JS accepts everything the Kotlin code produced');
