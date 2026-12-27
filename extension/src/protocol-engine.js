/**
 * Cloud Vault — extension protocol engine (server v2).
 * Pairing, sign-in / save / import requests to the phones, and checking their answers.
 * Dependency-injected so every security rule can be tested in Node against the real server code.
 */
import { randomBytes, toB64u, sha256B64u, fromB64u } from './crypto-core.js';
import { normalizeOrigin, looksSameSite, originsMatchStrict } from './origin-guard.js';
import {
  deviceIdOf,
  encryptEnvelope,
  fillQrText,
  newId,
  openResponse,
  pairQrText,
  signRequest,
  trustedPhones,
  verifyPairAnswer,
  fromJsonB64u,
  jsonB64u,
} from './protocol-v2.js';
import { ApiClient, ApiError, normalizeServerUrl } from './api.js';

export const SAVE_PROMPT_TTL_MS = 300_000; // long enough for a two-step check on the phone
/** A login may end on another site (single sign-on). Only right after it is the question shown there. */
export const LOGIN_REDIRECT_MS = 30_000;
/** "Username first" pages: how long the username waits, in memory, for the password step. */
export const USERNAME_TTL_MS = 600_000;
export const MAX_IMPORT_BODY = 1_800_000; // the server takes up to 1.9 MB per request

export class CloudVaultEngine {
  /**
   * @param keystore  getOrCreateIdentityKey, getOrCreateEcdhIdentity, destroyIdentityKey,
   *                  createEphemeralKey, getEphemeralKey, deleteEphemeralKey, clearAllEphemeralKeys
   * @param store     getState/setState (persistent), getSession/setSession (memory only)
   */
  constructor({ keystore, store, now = () => Date.now(), onServerTime = () => {}, defaultServer = '' }) {
    this.keystore = keystore;
    this.store = store;
    this.now = now;
    this.onServerTime = onServerTime;
    this.defaultServer = defaultServer;
  }

  async _api() {
    const { server, paired } = await this.store.getState();
    return new ApiClient({
      server: server || this.defaultServer,
      identity: () => this.keystore.getOrCreateIdentityKey(),
      deviceId: async () => paired?.deviceId || null,
      now: this.now,
      onServerTime: this.onServerTime,
    });
  }

  async setServer(raw) {
    const server = normalizeServerUrl(raw);
    if (!server) throw new Error('Invalid server address');
    const info = await new ApiClient({ server, onServerTime: this.onServerTime }).call('GET', '/v1/info', undefined, { signed: false });
    if (info.service !== 'cloud-vault') throw new Error('Invalid server address');
    const { paired, server: old } = await this.store.getState();
    if (paired && old && old !== server) throw new Error('This browser is connected to another server. Sign out first.');
    await this.store.setState({ server });
    return { server };
  }

  async _requirePaired() {
    const state = await this.store.getState();
    if (!state.paired?.vaultId) throw new Error('Extension is not paired');
    return state;
  }

  /**
   * The phones this browser believes right now. A refusal of our own key means a phone removed
   * this browser: forget everything and ask for a new pairing.
   */
  async _phones() {
    const { paired } = await this._requirePaired();
    let devices;
    try {
      ({ devices } = await (await this._api()).call('GET', '/v1/devices'));
    } catch (e) {
      if (e instanceof ApiError && e.status === 401 && e.code === 'unauthenticated') {
        await this._forget();
        throw new Error('This browser was unpaired from the phone. Pair it again.');
      }
      throw e;
    }
    const phones = await trustedPhones(paired.vaultId, paired.roots, devices);
    if (!phones.length) throw new Error('No trusted phone');
    return { paired, phones };
  }

  async _forget() {
    await this.keystore.destroyIdentityKey();
    await this.keystore.clearAllEphemeralKeys();
    await this.store.setState({ paired: null });
    await this.store.setSession({ activePairing: null, pendingFills: {}, preparedSave: null, typedUser: null, sent: {} });
  }

  /** Verifies with the server that this browser is still active; forgets pairing only on 401 revocation. */
  async checkSession() {
    const { paired } = await this.store.getState();
    if (!paired?.vaultId) return { paired: false, revoked: false };
    try {
      await this._phones();
      return { paired: true, revoked: false };
    } catch (e) {
      const { paired: after } = await this.store.getState();
      if (!after?.vaultId) return { paired: false, revoked: true };
      return { paired: true, revoked: false, offline: true };
    }
  }

  // ============================================================
  // 1. PAIRING: the phone scans a code shown in the extension's own page
  // ============================================================

  async startPairing(label = 'Browser') {
    const { paired } = await this.store.getState();
    if (paired) throw new Error('Already paired');
    const sign = await this.keystore.getOrCreateIdentityKey();
    const ecdh = await this.keystore.getOrCreateEcdhIdentity();
    const fp = await sha256B64u(sign.spki);
    const pairId = newId();
    const secret = randomBytes(32); // only in the QR: never sent to the server
    const payload = jsonB64u({ kind: 'browser', signPub: toB64u(sign.spki), ecdhPub: toB64u(ecdh.spki), label: String(label).slice(0, 80) });
    const { expiresAt } = await (await this._api()).call('PUT', `/v1/pairings/${pairId}`, { payload }, { signed: false });
    await this.store.setSession({ activePairing: { pairId, fp, secret: toB64u(secret), expiresAt } });
    return { pairId, expiresAt, qrText: pairQrText(pairId, fp, secret) };
  }

  async pollPairing() {
    const { activePairing: a } = await this.store.getSession();
    if (!a) return { status: 'none' };
    if (this.now() > a.expiresAt) {
      await this.store.setSession({ activePairing: null });
      return { status: 'expired' };
    }
    let p;
    try {
      p = await (await this._api()).call('GET', `/v1/pairings/${a.pairId}?wait`, undefined, { signed: false });
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) {
        await this.store.setSession({ activePairing: null });
        return { status: 'expired' };
      }
      throw e;
    }
    if (!p.answer) return { status: 'pending', expiresAt: a.expiresAt };
    await this.store.setSession({ activePairing: null });
    const answer = fromJsonB64u(p.answer);
    // The MAC uses the secret that only the QR carried: the server cannot swap the phones' keys
    if (!(await verifyPairAnswer(fromB64u(a.secret), a.pairId, a.fp, answer))) {
      throw new Error('Pairing HMAC verification failed! Possible key substitution attack.');
    }
    const sign = await this.keystore.getOrCreateIdentityKey();
    const roots = answer.phones.map(({ id, signPub, ecdhPub, label }) => ({ id, signPub, ecdhPub, label: String(label || '') }));
    await this.store.setState({
      paired: { vaultId: answer.vaultId, deviceId: await deviceIdOf(toB64u(sign.spki)), roots, pairedAt: this.now() },
    });
    return { status: 'paired' };
  }

  async unpairAndSignOut() {
    const { paired } = await this.store.getState();
    if (paired) {
      // best effort: a phone can also remove this browser
      await (await this._api()).call('POST', `/v1/devices/${paired.deviceId}/revoke`).catch(() => {});
    }
    await this._forget();
  }

  // ============================================================
  // 2. SIGN-IN REQUESTS
  // ============================================================

  async startFillRequest({ senderOrigin, tabId, documentId, frameId = 0 }) {
    if (frameId !== 0) throw new Error('Autofill is only allowed in top-level frames');
    if (senderOrigin === 'null') throw new Error('Sandboxed documents are blocked');
    const origin = normalizeOrigin(senderOrigin);
    if (!origin) throw new Error('Cloud Vault only fills on HTTPS websites');

    const { paired, phones } = await this._phones();
    // One pending request per browser: a new one cancels the previous
    for (const old of Object.keys((await this.store.getSession()).pendingFills || {})) await this.cancelFillRequest(old);

    const id = newId();
    const eph = await this.keystore.createEphemeralKey(id);
    const sign = await this.keystore.getOrCreateIdentityKey();
    const envelope = await encryptEnvelope({ id, kind: 'fill', phones, payload: { origin }, eph });
    const createdAt = this.now();
    const { body, hash } = await signRequest(envelope, {
      from: paired.deviceId, createdAt, expiresAt: createdAt + 120_000, signKey: sign.privateKey,
    });
    const { expiresAt } = await (await this._api()).call('POST', '/v1/requests', { id, kind: 'fill', body });
    const { pendingFills } = await this.store.getSession();
    await this.store.setSession({
      pendingFills: { ...(pendingFills || {}), [id]: { hash, origin, tabId, documentId, expiresAt, phones } },
    });
    return { requestId: id, expiresAt, qrText: fillQrText(id, hash) };
  }

  /**
   * Waits (long poll) for a phone's answer, checks it came from a trusted phone for this request,
   * and that the page is still the one that asked. The key and the request are gone afterwards.
   */
  async pollFillRequest(requestId, currentTabContext) {
    await this._requirePaired();
    const meta = ((await this.store.getSession()).pendingFills || {})[requestId];
    if (!meta) return { status: 'not_found' };
    const api = await this._api();
    const cleanup = async () => {
      const rest = { ...((await this.store.getSession()).pendingFills || {}) };
      delete rest[requestId];
      await this.store.setSession({ pendingFills: rest });
      await this.keystore.deleteEphemeralKey(requestId);
      await api.call('DELETE', `/v1/requests/${requestId}`).catch(() => {});
    };
    const pageChanged = (c) =>
      !c || c.tabId !== meta.tabId || c.documentId !== meta.documentId || !originsMatchStrict(c.origin, meta.origin);

    if (this.now() > meta.expiresAt) {
      await cleanup();
      return { status: 'expired' };
    }
    if (pageChanged(currentTabContext)) {
      await cleanup();
      return { status: 'aborted_page_changed' };
    }
    let r;
    try {
      r = await api.call('GET', `/v1/requests/${requestId}?wait`);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) {
        await cleanup();
        return { status: 'expired' };
      }
      throw e;
    }
    if (r.status === 'pending') return { status: 'pending', expiresAt: meta.expiresAt };
    try {
      if (r.status !== 'approved') return { status: 'rejected' }; // the phone has no account for this exact site
      const eph = await this.keystore.getEphemeralKey(requestId);
      if (!eph) throw new Error('Ephemeral key missing');
      const payload = await openResponse({
        response: r.response, answeredBy: r.answeredBy, id: requestId, hash: meta.hash, phones: meta.phones, ephPriv: eph.privateKey,
      });
      if (!originsMatchStrict(payload.origin, meta.origin)) throw new Error('Decrypted credential origin mismatch');
      const accounts = (Array.isArray(payload.accounts) ? payload.accounts : []).map((a) => ({
        username: String(a?.username || ''),
        password: String(a?.password || ''),
      }));
      return accounts.length ? { status: 'approved', accounts } : { status: 'rejected' };
    } finally {
      await cleanup();
    }
  }

  async cancelFillRequest(requestId) {
    const rest = { ...((await this.store.getSession()).pendingFills || {}) };
    delete rest[requestId];
    await this.store.setSession({ pendingFills: rest });
    await this.keystore.deleteEphemeralKey(requestId);
    await (await this._api()).call('DELETE', `/v1/requests/${requestId}`).catch(() => {});
  }

  // ============================================================
  // 3. SAVING A LOGIN TYPED BY HAND
  // ============================================================

  /**
   * Encrypts the submitted login for the phones at once and keeps ONLY the ciphertext, in memory.
   * Login forms navigate away, so the question is asked on the next page of the same tab; nothing
   * leaves this computer before confirmSave().
   */
  /** Username typed on the first step of a login; used only if the password step does not show it. */
  async rememberUsername({ senderOrigin, tabId, frameId = 0, username }) {
    const origin = normalizeOrigin(senderOrigin);
    if (frameId !== 0 || !origin || !username) throw new Error('Invalid username');
    await this._requirePaired();
    await this.store.setSession({
      typedUser: { tabId, origin, username: String(username).slice(0, 200), expiresAt: this.now() + USERNAME_TTL_MS },
    });
    return { ok: true };
  }

  async prepareSave({ senderOrigin, tabId, frameId = 0, username, password, title }) {
    if (frameId !== 0 || senderOrigin === 'null') throw new Error('Invalid frame');
    const origin = normalizeOrigin(senderOrigin);
    if (!origin || !password) throw new Error('Invalid save request');
    if (!username) {
      const { typedUser: u } = await this.store.getSession();
      if (u && u.tabId === tabId && this.now() <= u.expiresAt && originsMatchStrict(u.origin, origin)) username = u.username;
    }
    const { phones } = await this._phones();
    const id = newId();
    const eph = await this.keystore.createEphemeralKey(id);
    try {
      const envelope = await encryptEnvelope({
        id,
        kind: 'save',
        phones,
        eph,
        payload: {
          origin,
          title: String(title || new URL(origin).hostname).slice(0, 100),
          username: String(username || '').slice(0, 200),
          password: String(password).slice(0, 500),
        },
      });
      await this.store.setSession({
        preparedSave: { tabId, origin, host: new URL(origin).host, envelope, preparedAt: this.now(), expiresAt: this.now() + SAVE_PROMPT_TTL_MS },
      });
      return { ok: true, host: new URL(origin).host };
    } finally {
      await this.keystore.deleteEphemeralKey(id); // a save gets no answer to decrypt
    }
  }

  async pendingSave(tabId, senderOrigin = null) {
    const { preparedSave: p } = await this.store.getSession();
    if (!p || p.tabId !== tabId || this.now() > p.expiresAt) return { ok: true, host: null };
    // Site A's question is not shown on Site B, except right after the login: many logins end on another
    // site. The window names site A, and the save always goes to site A.
    if (senderOrigin && !looksSameSite(senderOrigin, p.origin) && this.now() - p.preparedAt > LOGIN_REDIRECT_MS) {
      return { ok: true, host: null };
    }
    return { ok: true, host: p.host };
  }

  async discardSave(tabId) {
    const { preparedSave: p } = await this.store.getSession();
    if (p && p.tabId === tabId) await this.store.setSession({ preparedSave: null });
    return { ok: true };
  }

  async confirmSave(tabId) {
    const { preparedSave: p } = await this.store.getSession();
    if (!p || p.tabId !== tabId || this.now() > p.expiresAt) throw new Error('Nothing to save');
    await this.store.setSession({ preparedSave: null, typedUser: null });
    return this._send(p.envelope);
  }

  /** Signs and posts a save/import. The phone only answers "stored" or "rejected". */
  async _send(envelope) {
    const { paired } = await this._requirePaired();
    const sign = await this.keystore.getOrCreateIdentityKey();
    const createdAt = this.now();
    const { body, hash } = await signRequest(envelope, {
      from: paired.deviceId, createdAt, expiresAt: createdAt + 120_000, signKey: sign.privateKey,
    });
    if (body.length > MAX_IMPORT_BODY) throw new Error('CSV is too large');
    const { expiresAt } = await (await this._api()).call('POST', '/v1/requests', { id: envelope.id, kind: envelope.kind, body });
    const { sent } = await this.store.getSession();
    await this.store.setSession({ sent: { ...(sent || {}), [envelope.id]: { expiresAt } } });
    return { ok: true, requestId: envelope.id, expiresAt, qrText: fillQrText(envelope.id, hash) };
  }

  /** pending | stored | rejected | expired. The server copy is deleted once it is over. */
  async pollSent(requestId) {
    const { sent } = await this.store.getSession();
    if (!sent?.[requestId]) return { status: 'expired' };
    let status;
    try {
      const r = await (await this._api()).call('GET', `/v1/requests/${requestId}?wait`);
      status = r.status === 'stored' ? 'stored' : r.status === 'rejected' ? 'rejected' : 'pending';
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 404)) throw e;
      status = 'expired';
    }
    if (status !== 'pending') await this.cancelSent(requestId);
    return { status };
  }

  async cancelSent(requestId) {
    const sent = { ...((await this.store.getSession()).sent || {}) };
    delete sent[requestId];
    await this.store.setSession({ sent });
    await (await this._api()).call('DELETE', `/v1/requests/${requestId}`).catch(() => {});
    return { ok: true };
  }

  // ============================================================
  // 4. CSV IMPORT: one encrypted request, stored by the phone after one scan
  // ============================================================

  async startImport(entries) {
    if (!Array.isArray(entries) || !entries.length) throw new Error('CSV has no accounts');
    const clean = entries.map((e) => {
      const origin = normalizeOrigin(e.origin);
      if (!origin || !e.password) throw new Error('Invalid CSV entry');
      return {
        origin,
        title: String(e.title || '').slice(0, 100),
        username: String(e.username || '').slice(0, 200),
        password: String(e.password).slice(0, 500),
        notes: String(e.notes || '').slice(0, 2000),
      };
    });
    const { phones } = await this._phones();
    const id = newId();
    const eph = await this.keystore.createEphemeralKey(id);
    try {
      return await this._send(await encryptEnvelope({ id, kind: 'import', phones, payload: { entries: clean }, eph }));
    } finally {
      await this.keystore.deleteEphemeralKey(id);
    }
  }
}
