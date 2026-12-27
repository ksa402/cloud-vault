/**
 * Cloud Vault — Chrome MV3 Service Worker
 */
import * as keystore from './src/keystore-idb.js';
import { CloudVaultEngine } from './src/protocol-engine.js';
import { normalizeOrigin } from './src/origin-guard.js';
import { generateQrMatrix } from './src/qr.js';
import { friendlyError } from './src/messages.js';

// Difference between server time and this computer's clock, learned from HTTP Date headers.
let clockOffset = null;
async function getClockOffset() {
  if (clockOffset === null) {
    clockOffset = (await chrome.storage.session.get('clockOffset')).clockOffset ?? null;
  }
  return clockOffset;
}
function onServerDate(dateHeader) {
  const t = Date.parse(dateHeader || '');
  if (!Number.isFinite(t)) return;
  clockOffset = t - Date.now();
  // Date headers only have 1-second resolution: ignore small differences
  if (Math.abs(clockOffset) < 3000) clockOffset = 0;
  chrome.storage.session.set({ clockOffset }).catch(() => {});
}

const chromeStore = {
  async getState() {
    const r = await chrome.storage.local.get(['server', 'paired', 'lang', 'mutedSites', 'wasRevoked']);
    return r || {};
  },
  async setState(patch) {
    await chrome.storage.local.set(patch);
    if ('server' in patch || 'paired' in patch || 'lang' in patch) {
      syncBadge().catch(() => {});
    }
  },
  async getSession() {
    const r = await chrome.storage.session.get(['activePairing', 'pendingFills', 'preparedSave', 'typedUser', 'sent', 'dismissed', 'lastSessionCheck']);
    return r || {};
  },
  async setSession(patch) {
    await chrome.storage.session.set(patch);
  },
};

/** Keeps the toolbar badge unmistakably visible whenever the extension is unpaired or revoked. */
async function syncBadge() {
  if (!chrome.action?.setBadgeText) return;
  const { server, paired, lang } = await chromeStore.getState();
  const ready = !!(server || (await getDefaultServer())) && !!paired;
  const isEn = lang === 'en';
  if (ready) {
    await chrome.action.setBadgeText({ text: '' }).catch(() => {});
    await chrome.action.setTitle({ title: isEn ? 'Cloud Vault — Connected to phone' : 'خزنتي — مربوطة بالجوال وجاهزة' }).catch(() => {});
  } else {
    await chrome.action.setBadgeBackgroundColor({ color: '#d9483b' }).catch(() => {});
    await chrome.action.setBadgeText({ text: '!' }).catch(() => {});
    await chrome.action.setTitle({
      title: isEn ? 'Cloud Vault — Not connected to a phone (click to connect)' : 'خزنتي — غير مربوطة بالجوال (اضغط للربط)',
    }).catch(() => {});
  }
}

async function getMutedSites() {
  const { mutedSites } = await chromeStore.getState();
  return Array.isArray(mutedSites) ? mutedSites.filter((u) => typeof u === 'string' && u.startsWith('https://')) : [];
}

async function setSiteMuted(rawOrigin, muted) {
  const origin = normalizeOrigin(rawOrigin);
  if (!origin) return [];
  const list = await getMutedSites();
  const next = muted ? [...new Set([...list, origin])] : list.filter((x) => x !== origin);
  await chromeStore.setState({ mutedSites: next });
  return next;
}

/** The server this build points to (src/server.json); the popup can set another one. */
let defaultServer = null;

/** Saves still being encrypted, by tab: the page after a login must not ask before they are ready. */
const preparing = new Map();

async function getDefaultServer() {
  if (defaultServer === null) {
    const res = await fetch(chrome.runtime.getURL('src/server.json')).catch(() => null);
    defaultServer = (res?.ok && (await res.json()).url) || '';
  }
  return defaultServer;
}

async function getEngine() {
  await getClockOffset();
  return new CloudVaultEngine({
    keystore,
    store: chromeStore,
    now: () => Date.now() + (clockOffset || 0),
    onServerTime: onServerDate,
    defaultServer: await getDefaultServer(),
  });
}

async function isReady() {
  const { server, paired } = await chromeStore.getState();
  return !!(server || (await getDefaultServer())) && !!paired;
}

// Wipe orphaned ephemeral ECDH keys on browser startup and periodic cleanup alarm
chrome.runtime.onStartup.addListener(() => {
  keystore.clearAllEphemeralKeys().catch(() => {});
  chrome.storage.session.clear().catch(() => {});
  syncBadge().catch(() => {});
});

chrome.runtime.onInstalled.addListener(() => {
  keystore.clearAllEphemeralKeys().catch(() => {});
  chrome.storage.session.clear().catch(() => {});
  chrome.alarms.create('cv-cleanup', { periodInMinutes: 1 });
  syncBadge().catch(() => {});
});

syncBadge().catch(() => {});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== 'cv-cleanup') return;
  const sess = await chromeStore.getSession();
  const now = Date.now() + ((await getClockOffset()) || 0);
  if (sess.preparedSave && now > sess.preparedSave.expiresAt) {
    await chromeStore.setSession({ preparedSave: null });
  }
  if (sess.typedUser && now > sess.typedUser.expiresAt) await chromeStore.setSession({ typedUser: null });
  const pending = { ...(sess.pendingFills || {}) };
  let changed = false;
  for (const [reqId, meta] of Object.entries(pending)) {
    if (now > meta.expiresAt) {
      delete pending[reqId];
      await keystore.deleteEphemeralKey(reqId).catch(() => {});
      changed = true;
    }
  }
  if (changed) await chromeStore.setSession({ pendingFills: pending });
  // Periodic silent check (every 5 min) so phone-side revocation updates the toolbar badge promptly
  if ((await isReady()) && Date.now() - (sess.lastSessionCheck || 0) >= 5 * 60_000) {
    await chromeStore.setSession({ lastSessionCheck: Date.now() });
    const chk = await (await getEngine()).checkSession().catch(() => null);
    if (chk?.revoked) await chromeStore.setState({ wasRevoked: true });
  }
  await syncBadge().catch(() => {});
});

// Verify active tab's current origin/documentId before releasing a decrypted credential
async function getTabContext(tabId, expectedDocumentId) {
  try {
    const tab = await chrome.tabs.get(tabId);
    return {
      tabId: tab.id,
      documentId: expectedDocumentId, // Verified against sender.documentId from content script poll
      origin: normalizeOrigin(tab.url || ''),
    };
  } catch {
    return null;
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    // Our own pages may live in the popup OR in a tab (pairing.html), so sender.tab proves nothing.
    // sender.url is set by the browser: a content script always carries the website's URL here.
    const isExtensionPage =
      sender.id === chrome.runtime.id && String(sender.url || '').startsWith(chrome.runtime.getURL(''));
    const type = msg?.type;

    if (type === 'app:status') {
      if (!isExtensionPage) return { ok: false, error: 'Forbidden' };
      let state = await chromeStore.getState();
      // Live check when popup opens so phone-side revocation is caught immediately without visiting a login page
      if (state.paired?.vaultId && msg.verify !== false) {
        const chk = await (await getEngine()).checkSession().catch(() => null);
        if (chk?.revoked) {
          await chromeStore.setState({ wasRevoked: true });
          state = await chromeStore.getState();
        }
      }
      await syncBadge().catch(() => {});
      let currentTab = null;
      try {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        const tabOrigin = normalizeOrigin(tab?.url || '');
        if (tab?.id && tabOrigin) currentTab = { id: tab.id, origin: tabOrigin, host: new URL(tabOrigin).host };
      } catch {}
      const mutedSites = await getMutedSites();
      return {
        ok: true,
        server: state.server || (await getDefaultServer()),
        paired: state.paired ? { pairedAt: state.paired.pairedAt } : null,
        wasRevoked: Boolean(state.wasRevoked && !state.paired),
        lang: state.lang || 'ar',
        mutedSites,
        currentTab,
      };
    }

    if (type === 'app:unmuteSite') {
      if (!isExtensionPage) return { ok: false, error: 'Forbidden' };
      const mutedSites = await setSiteMuted(msg.origin, false);
      if (msg.tabId) {
        await chrome.tabs.sendMessage(msg.tabId, { type: 'page:showNow' }).catch(() => {});
      }
      return { ok: true, mutedSites };
    }

    if (type === 'app:muteSite') {
      if (!isExtensionPage) return { ok: false, error: 'Forbidden' };
      const mutedSites = await setSiteMuted(msg.origin, true);
      return { ok: true, mutedSites };
    }

    if (type === 'app:openInTab') {
      if (!isExtensionPage) return { ok: false, error: 'Forbidden' };
      if (!msg.tabId) return { ok: false, error: 'No active tab' };
      if (msg.origin) await setSiteMuted(msg.origin, false);
      const sent = await chrome.tabs.sendMessage(msg.tabId, { type: 'page:showNow' }).catch(() => null);
      return { ok: Boolean(sent?.ok) };
    }

    if (type === 'app:setServer') {
      if (!isExtensionPage) return { ok: false, error: 'Forbidden' };
      return { ok: true, ...(await (await getEngine()).setServer(msg.server)) };
    }

    if (type === 'app:setPrefs') {
      if (!isExtensionPage) return { ok: false, error: 'Forbidden' };
      const patch = {};
      if (msg.lang === 'ar' || msg.lang === 'en') patch.lang = msg.lang;
      await chromeStore.setState(patch);
      return { ok: true };
    }

    if (type === 'app:signOut') {
      if (!isExtensionPage) return { ok: false, error: 'Forbidden' };
      const engine = await getEngine();
      await engine.unpairAndSignOut();
      await chromeStore.setState({ wasRevoked: false });
      return { ok: true };
    }

    if (type === 'pair:start') {
      if (!isExtensionPage) return { ok: false, error: 'Pairing QR is only allowed inside extension pages' };
      const engine = await getEngine();
      const res = await engine.startPairing(msg.browserLabel || 'Chrome Desktop');
      return { ok: true, ...res, expiresAt: res.expiresAt - (clockOffset || 0) };
    }

    if (type === 'pair:poll') {
      if (!isExtensionPage) return { ok: false, error: 'Forbidden' };
      const engine = await getEngine();
      const res = await engine.pollPairing();
      if (res.status === 'paired') await chromeStore.setState({ wasRevoked: false });
      return { ok: true, ...res };
    }

    if (type === 'fill:start') {
      if (!sender.tab || sender.frameId !== 0) {
        return { ok: false, error: 'Top-level HTTPS page required' };
      }
      const engine = await getEngine();
      const res = await engine.startFillRequest({
        senderOrigin: sender.origin,
        tabId: sender.tab.id,
        documentId: sender.documentId || `tab:${sender.tab.id}`,
        frameId: sender.frameId,
      });
      const m = generateQrMatrix(res.qrText);
      return {
        ok: true,
        ...res,
        // content.js counts down on the local clock
        expiresAt: res.expiresAt - (clockOffset || 0),
        qrMatrix: { size: m.size, rows: m.grid.map((r) => Array.from(r)) },
      };
    }

    // What a page needs to know: the language, and whether to offer anything at all
    if (type === 'page:hello') {
      if (!sender.tab || sender.frameId !== 0) return { ok: false, error: 'Forbidden' };
      const { lang } = await chromeStore.getState();
      const { dismissed } = await chromeStore.getSession();
      const ready = await isReady();
      const origin = normalizeOrigin(sender.origin);
      const mutedSites = await getMutedSites();
      await preparing.get(sender.tab.id)?.catch(() => {});
      const save = ready ? await (await getEngine()).pendingSave(sender.tab.id, sender.origin) : { host: null };
      return {
        ok: true,
        lang: lang || 'ar',
        ready,
        saveHost: save.host,
        muted: Boolean(origin && mutedSites.includes(origin)),
        dismissed: Date.now() < (dismissed?.[sender.origin] || 0),
      };
    }

    // "No" on a site: do not ask by itself there for 30 minutes
    if (type === 'page:dismiss') {
      if (!sender.tab || sender.frameId !== 0) return { ok: false, error: 'Forbidden' };
      const { dismissed } = await chromeStore.getSession();
      const now = Date.now();
      const kept = Object.entries(dismissed || {}).filter(([, until]) => until > now);
      await chromeStore.setSession({
        dismissed: { ...Object.fromEntries(kept), [sender.origin]: now + 30 * 60_000 },
      });
      return { ok: true };
    }

    // Persistent per-site mute (reversible anytime from the extension popup)
    if (type === 'page:mute') {
      if (!sender.tab || sender.frameId !== 0) return { ok: false, error: 'Forbidden' };
      await setSiteMuted(sender.origin, true);
      return { ok: true };
    }

    if (type === 'import:start') {
      if (!isExtensionPage) return { ok: false, error: 'Forbidden' };
      const res = await (await getEngine()).startImport(msg.entries);
      return { ...res, expiresAt: res.expiresAt - (clockOffset || 0) };
    }

    if (type === 'import:poll') {
      if (!isExtensionPage) return { ok: false, error: 'Forbidden' };
      return { ok: true, ...(await (await getEngine()).pollSent(msg.requestId)) };
    }

    if (type === 'fill:poll') {
      if (!sender.tab || sender.frameId !== 0) return { ok: false, error: 'Forbidden' };
      const engine = await getEngine();
      const tabCtx = await getTabContext(sender.tab.id, sender.documentId || `tab:${sender.tab.id}`);
      if (!tabCtx || tabCtx.origin !== normalizeOrigin(sender.origin)) {
        return { ok: true, status: 'aborted_page_changed' };
      }
      const res = await engine.pollFillRequest(msg.requestId, tabCtx);
      // Defense-in-depth (L-03): re-verify tab origin after the 25s long-poll before returning credentials
      if (res.status === 'approved') {
        const afterCtx = await getTabContext(sender.tab.id, sender.documentId || `tab:${sender.tab.id}`);
        if (!afterCtx || afterCtx.origin !== normalizeOrigin(sender.origin)) {
          return { ok: true, status: 'aborted_page_changed' };
        }
      }
      return { ok: true, ...res };
    }

    if (type === 'fill:cancel') {
      if (!sender.tab) return { ok: false, error: 'Forbidden' };
      const engine = await getEngine();
      await engine.cancelFillRequest(msg.requestId);
      return { ok: true };
    }

    if (type === 'save:prepare') {
      if (!sender.tab || sender.frameId !== 0) return { ok: false, error: 'Forbidden' };
      const tabId = sender.tab.id;
      const work = getEngine().then((engine) => engine.prepareSave({
        tabId,
        senderOrigin: sender.origin,
        frameId: sender.frameId,
        username: msg.username,
        password: msg.password,
        title: msg.title,
      }));
      preparing.set(tabId, work);
      try {
        return await work;
      } finally {
        if (preparing.get(tabId) === work) preparing.delete(tabId);
      }
    }

    if (type === 'save:username') {
      if (!sender.tab || sender.frameId !== 0) return { ok: false, error: 'Forbidden' };
      const engine = await getEngine();
      return engine.rememberUsername({
        tabId: sender.tab.id, senderOrigin: sender.origin, frameId: sender.frameId, username: msg.username,
      });
    }

    if (type === 'save:confirm' || type === 'save:discard' || type === 'save:poll' || type === 'save:cancel') {
      if (!sender.tab || sender.frameId !== 0) return { ok: false, error: 'Forbidden' };
      const engine = await getEngine();
      if (type === 'save:poll') return { ok: true, ...(await engine.pollSent(msg.requestId)) };
      if (type === 'save:cancel') return engine.cancelSent(msg.requestId);
      if (type === 'save:discard') return engine.discardSave(sender.tab.id);
      const res = await engine.confirmSave(sender.tab.id);
      const m = generateQrMatrix(res.qrText);
      return {
        ...res,
        expiresAt: res.expiresAt - (clockOffset || 0),
        qrMatrix: { size: m.size, rows: m.grid.map((r) => Array.from(r)) },
      };
    }

    return { ok: false, error: 'Unknown message type' };
  })()
    .then((r) => sendResponse(r))
    .catch(async (err) => {
      console.warn('[cloud-vault]', msg?.type, err);
      const { lang } = await chromeStore.getState().catch(() => ({}));
      sendResponse({ ok: false, error: friendlyError(err, lang || 'ar') });
    });
  return true;
});
