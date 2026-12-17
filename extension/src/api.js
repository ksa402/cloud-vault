/**
 * Talks to the Cloud Vault server. Signed calls carry the browser's device key (non-extractable,
 * IndexedDB); the server only accepts them from a device a phone has added.
 */
import { randomBytes, sha256B64u, signEcdsaRaw, toB64u, utf8 } from './crypto-core.js';
import { callTranscript } from './protocol-v2.js';

export class ApiError extends Error {
  constructor(status, code) {
    super(code || `HTTP ${status}`);
    this.status = status;
    this.code = code;
  }
}

/** "https://x.workers.dev/" -> "https://x.workers.dev"; anything but https (or a local test server) is refused. */
export function normalizeServerUrl(raw) {
  try {
    const u = new URL(String(raw || '').trim());
    const local = u.protocol === 'http:' && /^(127\.0\.0\.1|localhost)$/.test(u.hostname);
    if ((u.protocol !== 'https:' && !local) || u.username || u.password || u.search || u.hash) return null;
    return u.origin;
  } catch {
    return null;
  }
}

export class ApiClient {
  /**
   * @param server     origin of the server
   * @param identity   async () => { privateKey } of the device signing key
   * @param deviceId   async () => device id, or null before pairing
   * @param now        () => server time in ms
   * @param onServerTime  receives the server's clock (Date header) to correct ours
   */
  constructor({ server, identity, deviceId, now = () => Date.now(), onServerTime = () => {} }) {
    this.server = server;
    this.identity = identity;
    this.deviceId = deviceId;
    this.now = now;
    this.onServerTime = onServerTime;
  }

  async call(method, path, body, { signed = true } = {}) {
    if (!this.server) throw new ApiError(0, 'no_server');
    const text = body === undefined ? '' : JSON.stringify(body);
    const headers = { 'content-type': 'application/json' };
    if (signed) {
      const id = await this.deviceId();
      if (!id) throw new ApiError(401, 'unauthenticated');
      const time = Math.round(this.now());
      const nonce = toB64u(randomBytes(16));
      const message = callTranscript(method, path, time, nonce, await sha256B64u(utf8(text)));
      const { privateKey } = await this.identity();
      Object.assign(headers, {
        'x-cv-device': id,
        'x-cv-time': String(time),
        'x-cv-nonce': nonce,
        'x-cv-sig': toB64u(await signEcdsaRaw(privateKey, utf8(message))),
      });
    }
    const res = await fetch(this.server + path, {
      method,
      headers,
      body: text || undefined,
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
    });
    this.onServerTime(res.headers.get('date'));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new ApiError(res.status, data.error);
    return data;
  }
}
