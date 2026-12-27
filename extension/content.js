/**
 * Cloud Vault — Hardened Content Script (HTTPS top-level frame only)
 *
 * Security defenses carried from secure-vault v1.4.0 + Cloud Vault QR protocol:
 *  - Refuses iframes (window.top !== window), non-HTTPS, and CSP sandboxed origins (window.origin === 'null')
 *  - DOM-clobbering resistant prototype calls (Element.prototype.getAttribute, querySelectorAll)
 *  - Strict exact scheme + host + port form action & formaction verification (handles input[type=image], U+00A0 + <base>, explicit GET)
 *  - Visibility, opacity, text-rendering, and elementFromPoint occlusion checks (never fills hidden/covered password fields)
 *  - Same-form enforcement (pw.form === user.form)
 *  - Closed Shadow DOM with random tag name removed immediately when empty (DOM APIs only, no raw HTML parsing)
 *  - IntersectionObserver v2 Clickjacking guard (500ms arming + rearm on move + isTrusted check)
 *  - Never touches clipboard; never stores passwords
 */
(() => {
  if (window.top !== window || window.__cloudVaultLoaded) return;
  if (window.origin === 'null' || location.protocol !== 'https:') return;
  window.__cloudVaultLoaded = true;

  const getAttr = (el, n) => Element.prototype.getAttribute.call(el, n);
  const hasAttrSafe = (el, n) => Element.prototype.hasAttribute.call(el, n);
  const qsa = (root, sel) => [
    ...(root instanceof Document ? Document.prototype : Element.prototype).querySelectorAll.call(root, sel),
  ];

  const send = (msg) =>
    new Promise((res) => {
      try {
        chrome.runtime.sendMessage(msg, (r) => {
          void chrome.runtime.lastError;
          res(r || { ok: false });
        });
      } catch {
        res({ ok: false });
      }
    });

  const STR = {
    ar: {
      brand: 'خزنتي',
      ask: 'تسجيل الدخول من خزنتي؟',
      yes: 'نعم',
      no: 'لا',
      muteSite: 'إيقاف هنا',
      genBtn: 'اقتراح كلمة مرور',
      scanTitle: 'امسح الباركود من خزنتي',
      wait: 'ينتهي خلال {s} ثانية',
      cancel: 'إلغاء',
      pick: 'بأي حساب؟',
      signIn: 'دخول',
      noName: 'بدون اسم مستخدم',
      next: 'كمّل للخطوة التالية، ونعبّي كلمة المرور.',
      expired: 'انتهى الوقت. أعد المحاولة.',
      rejected: 'ما عندك حساب محفوظ لهذا الموقع.',
      aborted: 'تغيّرت الصفحة، فأُلغيت التعبئة.',
      notFilled: 'لم تتم التعبئة: {r}',
      pwHidden: 'خانة كلمة المرور غير ظاهرة',
      noField: 'ما لقينا خانة الدخول',
      badTarget: 'الصفحة ترسل البيانات لعنوان غير صالح',
      badProto: 'الصفحة ترسل البيانات بطريقة غير آمنة',
      httpDown: 'الصفحة ترسل كلمة المرور بدون تشفير',
      otherSite: 'الصفحة ترسل كلمة المرور لموقع آخر: {h}',
      otherPort: 'الصفحة ترسل كلمة المرور لعنوان آخر: {h}',
      formGet: 'الصفحة تكشف كلمة المرور في الرابط',
      btnGet: 'الصفحة تكشف كلمة المرور في الرابط',
      savePrompt: 'حفظ كلمة مرور {h} في خزنتي؟',
      sendSave: 'حفظ',
      notNow: 'ليس الآن',
      saved: 'تم الحفظ',
      notSaved: 'ما تم الحفظ.',
    },
    en: {
      brand: 'Cloud Vault',
      ask: 'Sign in with Cloud Vault?',
      yes: 'Yes',
      no: 'No',
      muteSite: 'Disable here',
      genBtn: 'Suggest password',
      scanTitle: 'Scan with Cloud Vault',
      wait: 'Expires in {s} s',
      cancel: 'Cancel',
      pick: 'Which account?',
      signIn: 'Sign in',
      noName: 'No username',
      next: 'Continue to the next step and the password is filled there.',
      expired: 'Time ran out. Try again.',
      rejected: 'You have no saved account for this site.',
      aborted: 'The page changed, so filling was cancelled.',
      notFilled: 'Not filled: {r}',
      pwHidden: 'the password field is not visible',
      noField: 'no sign-in field was found',
      badTarget: 'the page sends data to an invalid address',
      badProto: 'the page sends data in an unsafe way',
      httpDown: 'the page sends the password unencrypted',
      otherSite: 'the page sends the password to another site: {h}',
      otherPort: 'the page sends the password to another address: {h}',
      formGet: 'the page exposes the password in the link',
      btnGet: 'the page exposes the password in the link',
      savePrompt: 'Save the password for {h} in Cloud Vault?',
      sendSave: 'Save',
      notNow: 'Not now',
      saved: 'Saved',
      notSaved: 'Nothing was saved.',
    },
  };

  let uiLang = 'ar'; // replaced by the extension's own setting as soon as the background answers
  const t = (k, vars) => {
    const d = STR[uiLang] || STR.en;
    let s = d[k] || STR.en[k] || k;
    if (vars) s = s.replace(/\{(\w+)\}/g, (m, a) => (a in vars ? String(vars[a]) : m));
    return s;
  };

  // ---------- Field detection & hardened visibility checks ----------
  const TEXTY = ['text', 'email', 'tel', 'search'];
  const USER_RE = /user|email|e-mail|mail|login|account|phone|mobile|identifier|اسم|بريد|جوال|هوية|المستخدم/i;
  const typeOf = (el) => (getAttr(el, 'type') || 'text').toLowerCase();
  const isPw = (el) => el instanceof HTMLInputElement && el.type === 'password';
  const isTexty = (el) => el instanceof HTMLInputElement && TEXTY.includes(typeOf(el));

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    if (typeof el.checkVisibility === 'function' && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
      return false;
    }
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    let op = 1;
    for (let n = el; n instanceof Element; n = n.parentElement || n.getRootNode().host) {
      op *= parseFloat(getComputedStyle(n).opacity);
      if (!(op > 0.1)) return false;
    }
    const de = document.documentElement;
    if (r.right + scrollX <= 0 || r.bottom + scrollY <= 0 || r.left + scrollX >= de.scrollWidth || r.top + scrollY >= de.scrollHeight) {
      return false;
    }
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    if (x >= 0 && y >= 0 && x < innerWidth && y < innerHeight) {
      const root = el.getRootNode();
      const hits = Document.prototype.elementsFromPoint.call(root instanceof Document ? root : document, x, y);
      if (!hits.includes(el) && !(root instanceof ShadowRoot && hits.includes(root.host))) return false;
    }
    return true;
  }

  const clearColor = (c) => /^transparent$|^rgba\([^,]+,[^,]+,[^,]+,\s*0(\.0+)?\)$|\/\s*0(\.0+)?%?\)$/.test(c);
  function textShows(el) {
    const cs = getComputedStyle(el);
    if (clearColor(cs.color) || clearColor(cs.webkitTextFillColor) || parseFloat(cs.fontSize) < 6) return false;
    let op = 1;
    for (let n = el; n instanceof Element; n = n.parentElement || n.getRootNode().host) {
      for (const m of getComputedStyle(n).filter.matchAll(/opacity\(([\d.]+)(%?)\)/g)) {
        op *= m[2] ? m[1] / 100 : +m[1];
      }
      if (!(op > 0.1)) return false;
    }
    return true;
  }

  function onTop(el) {
    if (!isVisible(el) || !textShows(el)) return false;
    const r = el.getBoundingClientRect();
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    if (!(x >= 0 && y >= 0 && x < innerWidth && y < innerHeight)) return false;
    const top = Document.prototype.elementFromPoint.call(document, x, y);
    if (!top) return false;
    if (top === el || el.contains(top)) return true;
    const root = el.getRootNode();
    if (root instanceof ShadowRoot && top === root.host) return true;
    return top.closest?.('label')?.control === el;
  }

  const sameForm = (a, b) => a.form === b.form;
  const visiblePw = (root) => qsa(root, 'input[type=password]').filter(isVisible);

  function userFieldFor(pw) {
    let best = null;
    for (const i of qsa(document, 'input')) {
      if (i === pw || !sameForm(i, pw) || !isTexty(i) || !isVisible(i)) continue;
      if (i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) best = i;
    }
    return best;
  }

  function looksLikeUser(el) {
    if (!isTexty(el)) return false;
    const ac = (getAttr(el, 'autocomplete') || '').toLowerCase();
    if (/username|email/.test(ac)) return true;
    if (typeOf(el) === 'email') return true;
    const hint = [el.name, el.id, el.placeholder, getAttr(el, 'aria-label')].join(' ');
    if (USER_RE.test(hint)) return true;
    const pw = visiblePw(document).find((p) => sameForm(p, el));
    return !!pw && userFieldFor(pw) === el;
  }

  const isLoginField = (el) => (isPw(el) && isVisible(el)) || (looksLikeUser(el) && isVisible(el));

  // Strict exact-origin form target verification (ZERO tolerance: exact https + exact hostname + exact port)
  const stripAsciiWs = (s) => s.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, '');
  function targetProblem(raw) {
    if (raw == null) return null;
    const v = stripAsciiWs(raw);
    if (v === '') return null;
    let a;
    try {
      a = new URL(v, document.baseURI);
    } catch {
      return t('badTarget');
    }
    if (a.protocol === 'javascript:') return null;
    if (a.protocol === 'http:') return t('httpDown');
    if (a.protocol !== 'https:') return t('badProto', { p: a.protocol });
    if (a.hostname.toLowerCase() !== location.hostname.toLowerCase()) {
      return t('otherSite', { h: a.hostname });
    }
    if (a.port !== location.port) {
      return t('otherPort', { h: a.host });
    }
    return null;
  }

  function formTargetProblem(field) {
    const f = field?.form;
    if (!f) return null;
    const own = targetProblem(getAttr(f, 'action'));
    if (own) return own;
    const isGet = (el, attr) => stripAsciiWs(getAttr(el, attr) || '').toLowerCase() === 'get';
    if (isGet(f, 'method')) return t('formGet');
    for (const b of qsa(document, '[formaction],[formmethod]')) {
      if (b.form !== f) continue;
      if (isGet(b, 'formmethod')) return t('btnGet');
      const p = hasAttrSafe(b, 'formaction') && targetProblem(getAttr(b, 'formaction'));
      if (p) return p;
    }
    return null;
  }

  const filledByUs = new WeakMap();
  function setValue(el, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    el.focus();
    setter.call(el, value);
    filledByUs.set(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  /** 20 random characters (about 120 bits) with every kind a site may ask for. */
  function newPassword(maxLength) {
    const sets = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%*-_=+?'];
    const pick = (n) => {
      const limit = 256 - (256 % n);
      let b;
      do [b] = crypto.getRandomValues(new Uint8Array(1)); while (b >= limit); // no modulo bias
      return b % n;
    };
    const all = sets.join('');
    const length = maxLength >= 8 && maxLength < 20 ? maxLength : 20;
    const out = Array.from({ length }, (_, i) => (sets[i] || all)[pick((sets[i] || all).length)]);
    for (let i = out.length - 1; i > 0; i--) {
      const j = pick(i + 1);
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out.join('');
  }

  function fillFields(anchor, { username, password }) {
    let pw = null;
    let user = null;
    let hiddenPw = false;
    if (anchor && isPw(anchor)) {
      if (!onTop(anchor)) return { ok: false, reason: t('notFilled', { r: t('pwHidden') }) };
      pw = anchor;
      user = userFieldFor(pw);
    } else {
      user = anchor && isTexty(anchor) ? anchor : null;
      const all = visiblePw(document).filter((p) => !user || sameForm(p, user));
      pw = all.find(onTop) || null;
      hiddenPw = !pw && all.length > 0;
      if (!user && pw) user = userFieldFor(pw);
      if (!user && !pw) user = qsa(document, 'input').find((i) => looksLikeUser(i) && isVisible(i)) || null;
    }
    const problem = formTargetProblem(pw) || formTargetProblem(user);
    if (problem) return { ok: false, reason: t('notFilled', { r: problem }) };
    if (!pw && !user) return { ok: false, reason: t('notFilled', { r: t('noField') }) };
    if (hiddenPw) return { ok: false, reason: t('notFilled', { r: t('pwHidden') }) };
    if (user && username) setValue(user, username);
    if (pw && password) setValue(pw, password);
    return { ok: true, pw };
  }

  /** Submits the way pressing Enter would, after checking the destination once more. */
  function signIn(pw, password) {
    setTimeout(() => {
      const f = pw.form;
      // The page reacted to the fill in the meantime: anything unexpected is left to the user
      if (!f || !pw.isConnected || pw.value !== password || !onTop(pw) || formTargetProblem(pw)) return;
      const buttons = [...HTMLFormElement.prototype.querySelectorAll.call(f, 'button,input')].filter(
        (b) => (b.type === 'submit' || b.type === 'image') && b.form === f && isVisible(b)
      );
      // One button: press it (some servers look at its name). Several: let the form decide.
      if (buttons.length === 1) HTMLElement.prototype.click.call(buttons[0]);
      else HTMLFormElement.prototype.requestSubmit.call(f);
    }, 350);
  }

  // ---------- The small window (closed Shadow DOM + clickjacking guard) ----------
  const TAG = 'x-' + crypto.getRandomValues(new Uint32Array(2)).join('').slice(0, 12);
  let shadow = null;
  let ui = null; // { el, body, guard, anchor, timer, onClose, busy }

  function ensureShadow() {
    if (shadow) {
      if (!shadow.host.isConnected) document.documentElement.append(shadow.host);
      return shadow;
    }
    const host = document.createElement(TAG);
    host.style.cssText = 'all:initial;position:fixed;top:0;left:0;width:0;height:0;z-index:2147483647;';
    shadow = host.attachShadow({ mode: 'closed' });
    const st = document.createElement('style');
    st.textContent = `
      *{box-sizing:border-box;font-family:system-ui,"Segoe UI",Tahoma,sans-serif}
      .panel{position:fixed;width:236px;background:#0e4a54;color:#fff;border:1px solid #2c6470;border-radius:11px;
        box-shadow:0 8px 22px rgba(0,0,0,.42);font-size:13px;line-height:1.35;padding:9px 11px}
      .rtl{direction:rtl}.ltr{direction:ltr}
      .head{display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;font-weight:700;font-size:12.5px;color:#e0ac45}
      .x{all:unset;cursor:pointer;color:#bcd3d5;padding:0 4px;font-size:16px;line-height:1}
      .x:hover{color:#fff}
      .text{margin:0 0 7px;font-size:13px}
      .row{display:flex;gap:6px}
      .btn{all:unset;box-sizing:border-box;flex:1;padding:6px 10px;border-radius:8px;cursor:pointer;
        background:#e0ac45;color:#2b1d00;font-weight:700;font-size:13px;text-align:center}
      .btn:hover{background:#ecbd60}
      .btn.quiet{background:#1b5a65;color:#fff}
      .btn.quiet:hover{background:#266a76}
      .foot{display:flex;justify-content:space-between;align-items:center;gap:6px;margin-top:6px;padding-top:5px;border-top:1px solid #1d5964}
      .btn.link{flex:none;background:none;color:#bcd3d5;font-size:11.5px;font-weight:500;padding:2px 3px}
      .btn.link:hover{background:none;color:#fff;text-decoration:underline}
      .btn:focus-visible,.x:focus-visible{outline:2px solid #fff;outline-offset:1px}
      .wide{display:block;width:100%;margin-top:6px}
      .qr{display:flex;justify-content:center;padding:6px;background:#fff;border-radius:8px;margin:6px 0}
      .small{font-size:11.5px;color:#bcd3d5;text-align:center;margin:4px 0 6px}
      .list{max-height:200px;overflow:auto}
      .acc{display:flex;align-items:center;gap:6px;padding:5px 0;border-top:1px solid #2c6470}
      .acc span{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;direction:ltr;text-align:start;font-size:12.5px}
      .acc .btn{flex:none;padding:4px 12px;font-size:12px}
    `;
    shadow.append(st);
    document.documentElement.append(host);
    return shadow;
  }

  function createClickjackGuard(el) {
    let since = 0;
    let visible = false;
    const io = new IntersectionObserver(
      (entries) => {
        const e = entries[entries.length - 1];
        const ok = e.isIntersecting && e.intersectionRatio >= 0.99 && e.isVisible !== false;
        if (ok && !visible) since = performance.now();
        if (!ok) since = 0;
        visible = ok;
      },
      { threshold: 0.99, trackVisibility: true, delay: 100 }
    );
    io.observe(el);
    return {
      armed: () => visible && since > 0 && performance.now() - since >= 500,
      rearm: () => {
        since = visible ? performance.now() : 0;
      },
      stop: () => io.disconnect(),
    };
  }

  function renderMatrixSvg(matrix, sizePx = 180) {
    const ns = 'http://www.w3.org/2000/svg';
    const quiet = 4;
    const full = matrix.size + quiet * 2;
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', `0 0 ${full} ${full}`);
    svg.setAttribute('width', String(sizePx));
    svg.setAttribute('height', String(sizePx));
    svg.setAttribute('shape-rendering', 'crispEdges');
    let d = '';
    for (let r = 0; r < matrix.size; r++) {
      for (let c = 0; c < matrix.size; c++) {
        if (matrix.rows[r][c]) d += `M${c + quiet},${r + quiet}h1v1h-1z`;
      }
    }
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    p.setAttribute('fill', '#000000');
    svg.appendChild(p);
    return svg;
  }

  function node(tag, className, text) {
    const el = document.createElement(tag);
    el.className = className;
    if (text) el.textContent = text;
    return el;
  }

  /** Every button needs a real click on a window that has been fully visible for half a second. */
  function button(label, className, onClick) {
    const b = node('button', className, label);
    const w = ui;
    b.addEventListener('click', (e) => {
      if (e.isTrusted && ui === w && w.guard.armed()) onClick();
    });
    return b;
  }

  function closePanel() {
    if (!ui) return;
    const w = ui;
    ui = null;
    clearInterval(w.timer);
    w.guard.stop();
    w.el.remove();
    shadow.host.remove();
    w.onClose?.();
  }

  function place() {
    if (!ui) return;
    const prev = ui.el.style.top + ui.el.style.left;
    const w = ui.el.offsetWidth || 236;
    const h = ui.el.offsetHeight;
    let top = 16;
    let left = innerWidth - w - 20;
    if (ui.anchor?.isConnected) {
      const r = ui.anchor.getBoundingClientRect();
      if (r.width > 0 && r.bottom > 0 && r.top < innerHeight) {
        left = r.left;
        // Prefer directly below the username/password field; flip above if near viewport bottom
        top = r.bottom + 6 + h <= innerHeight ? r.bottom + 6 : r.top - 6 - h >= 8 ? r.top - 6 - h : r.bottom + 6;
      }
    }
    ui.el.style.top = `${Math.max(8, Math.min(innerHeight - h - 8, top))}px`;
    ui.el.style.left = `${Math.max(8, Math.min(innerWidth - w - 8, left))}px`;
    if (ui.el.style.top + ui.el.style.left !== prev) ui.guard.rearm();
  }

  function openPanel(anchor) {
    closePanel();
    const el = node('div', `panel ${uiLang === 'ar' ? 'rtl' : 'ltr'}`);
    const head = node('div', 'head');
    const close = node('button', 'x', '×');
    close.setAttribute('aria-label', t('cancel'));
    close.addEventListener('click', (e) => e.isTrusted && closePanel());
    head.append(node('span', '', t('brand')), close);
    const body = node('div', '');
    el.append(head, body);
    ensureShadow().append(el);
    ui = { el, body, guard: createClickjackGuard(el), anchor, timer: null, onClose: null, busy: false };
  }

  /** Replaces the content. Re-arming stops a fast double click from landing on a new button. */
  function show(...nodes) {
    clearInterval(ui.timer);
    ui.body.replaceChildren(...nodes);
    ui.guard.rearm();
    place();
  }

  function message(text, seconds = 0) {
    ui.onClose = null;
    ui.busy = false;
    show(node('div', 'text', text));
    const w = ui;
    if (seconds) setTimeout(() => ui === w && closePanel(), seconds * 1000);
  }

  /** Shows the QR and asks `poll` until `done(result)` gets an answer other than "pending". */
  function showQr(res, pollType, cancelType, done) {
    const left = node('div', 'small');
    const qr = node('div', 'qr');
    qr.append(renderMatrixSvg(res.qrMatrix));
    ui.onClose = () => send({ type: cancelType, requestId: res.requestId });
    show(node('div', 'text', t('scanTitle')), qr, left, button(t('cancel'), 'btn quiet wide', closePanel));
    const w = ui;
    let failures = 0;
    let asking = false;
    const tick = async () => {
      left.textContent = t('wait', { s: Math.max(0, Math.ceil((res.expiresAt - Date.now()) / 1000)) });
      if (asking) return;
      asking = true;
      const r = await send({ type: pollType, requestId: res.requestId });
      asking = false;
      if (ui !== w) return;
      if (!r.ok && ++failures < 3) return; // tolerate a network hiccup
      if (r.ok && r.status === 'pending') {
        failures = 0;
        return;
      }
      if (!r.ok) message(r.error || t('expired'));
      else {
        w.onClose = null;
        done(r);
      }
    };
    ui.timer = setInterval(tick, 1200);
    tick();
  }

  // ---------- Signing in ----------
  let secondStep = null; // account chosen on a "username first" page, waiting for the password field

  function askToSignIn(anchor) {
    openPanel(anchor);
    const row = node('div', 'row');
    row.append(
      button(t('yes'), 'btn', startFill),
      button(t('no'), 'btn quiet', () => {
        dismissedAt = Date.now();
        send({ type: 'page:dismiss' });
        closePanel();
      })
    );
    const foot = node('div', 'foot');
    const pw = anchor && isPw(anchor) ? anchor : null;
    if (pw && !pw.value) foot.append(button(t('genBtn'), 'btn link', () => suggestPassword(pw)));
    foot.append(
      button(t('muteSite'), 'btn link', () => {
        siteMuted = true;
        dismissedAt = Date.now();
        send({ type: 'page:mute' });
        closePanel();
      })
    );
    show(node('div', 'text', t('ask')), row, foot);
  }

  function suggestPassword(pw) {
    const problem = !onTop(pw) ? t('pwHidden') : formTargetProblem(pw);
    if (problem) return message(t('notFilled', { r: problem }));
    const value = newPassword(pw.maxLength);
    // "New password" and "repeat password" in the same form
    for (const p of visiblePw(document).filter((p) => sameForm(p, pw) && !p.value)) {
      setValue(p, value);
      filledByUs.delete(p); // it is new: offer to save it on submit
    }
    closePanel();
  }

  async function startFill() {
    const w = ui;
    if (w.busy) return;
    w.busy = true;
    const problem = w.anchor && formTargetProblem(w.anchor);
    if (problem) return message(t('notFilled', { r: problem }));
    const res = await send({ type: 'fill:start' });
    if (ui !== w) {
      if (res.ok) send({ type: 'fill:cancel', requestId: res.requestId });
      return;
    }
    if (!res.ok) return message(res.error || t('expired'));
    showQr(res, 'fill:poll', 'fill:cancel', (r) => {
      if (r.status === 'approved') choose(r.accounts);
      else if (r.status === 'rejected') message(t('rejected'));
      else if (r.status === 'aborted_page_changed') message(t('aborted'));
      else message(t('expired'));
    });
  }

  /** One account: straight in. Several: one button next to each username. */
  function choose(accounts) {
    if (accounts.length === 1) return useAccount(accounts[0]);
    const list = node('div', 'list');
    for (const a of accounts) {
      const row = node('div', 'acc');
      row.append(node('span', '', a.username || t('noName')), button(t('signIn'), 'btn', () => useAccount(a)));
      list.append(row);
    }
    show(node('div', 'text', t('pick')), list);
    // Unused passwords do not wait in the page for long
    const w = ui;
    setTimeout(() => ui === w && list.isConnected && closePanel(), 60_000);
  }

  function useAccount(account) {
    const anchor = ui.anchor?.isConnected && isVisible(ui.anchor) ? ui.anchor : null;
    const r = fillFields(anchor, account);
    if (!r.ok) return message(r.reason);
    if (r.pw) {
      closePanel();
      signIn(r.pw, account.password);
      return;
    }
    secondStep = { account, until: Date.now() + 60_000 };
    message(t('next'), 6);
  }

  function finishSecondStep() {
    if (Date.now() > secondStep.until) {
      secondStep = null;
      return;
    }
    const pw = visiblePw(document).find((p) => onTop(p) && !p.value);
    if (!pw || formTargetProblem(pw)) return;
    const { account } = secondStep;
    secondStep = null;
    setValue(pw, account.password);
    closePanel();
    signIn(pw, account.password);
  }

  // ---------- Saving a login typed by hand ----------
  // The background encrypts it for the phone immediately and keeps only the ciphertext, in memory.
  // The question survives the navigation that normally follows a login.
  function askToSave(host) {
    openPanel(null);
    const row = node('div', 'row');
    row.append(
      button(t('sendSave'), 'btn', async () => {
        const w = ui;
        if (w.busy) return;
        w.busy = true;
        const res = await send({ type: 'save:confirm' });
        if (ui !== w) return;
        if (!res.ok) return message(res.error || t('notSaved'));
        showQr(res, 'save:poll', 'save:cancel', (r) => {
          if (r.status === 'stored') message(t('saved'), 3);
          else message(t('notSaved'));
        });
      }),
      button(t('notNow'), 'btn quiet', () => {
        send({ type: 'save:discard' });
        closePanel();
      })
    );
    show(node('div', 'text', t('savePrompt', { h: host })), row);
  }

  // Many sites (Google among them) never fire "submit": they send the password from a button or Enter with
  // their own code and swap the page in place. So a submit, a button press or Enter all PREPARE the save,
  // and the question appears once the password field is gone (accepted) or on the page that follows.
  const wasPw = new WeakSet(); // "show password" turns the field into a text field
  document.addEventListener('input', (e) => {
    const el = e.composedPath()[0];
    if (isPw(el)) wasPw.add(el);
  }, true);

  const OTP_RE = /otp|one.?time|totp|2fa|mfa|verif|captcha/i;
  const isCode = (el) => /one-time-code/.test(getAttr(el, 'autocomplete') || '')
    || OTP_RE.test(`${getAttr(el, 'name')} ${getAttr(el, 'id')}`) || el.maxLength === 1;
  const passwordFields = () => qsa(document, 'input').filter((p) => (isPw(p) || wasPw.has(p)) && isVisible(p) && !isCode(p));

  /** The password being used: on a "change password" form that is the new one, not the current one. */
  function typedPassword(form) {
    const all = passwordFields().filter((p) => p.value && (form === undefined || p.form === form));
    return all.find((p) => /new-password/.test(getAttr(p, 'autocomplete') || ''))
      || all.find((p, i) => all.some((q, k) => k > i && q.value === p.value))
      || all[0] || null;
  }

  function usernameFor(pw) {
    const shown = userFieldFor(pw)?.value;
    if (shown) return shown;
    // Password step of a two-step login: sites keep the username in a hidden field for password managers
    const kept = qsa(document, 'input').find((i) => i !== pw && !wasPw.has(i) && isTexty(i) && i.value && sameForm(i, pw)
      && (/username|email/.test(getAttr(i, 'autocomplete') || '') || typeOf(i) === 'email' || getAttr(i, 'name') === 'identifier'));
    return kept?.value || ''; // empty: the background uses the username typed on the previous step
  }

  /** Still on the page, even if greyed out while the site checks it. */
  const stillShown = (el) => el.isConnected
    && (el.disabled || el.readOnly ? el.checkVisibility?.({ checkVisibilityCSS: true }) !== false : isVisible(el));

  let attempt = null; // { pw, value, timer }
  function endAttempt() {
    clearInterval(attempt?.timer);
    attempt = null;
  }

  function loginAttempt(pw, submitted) {
    if (!ready || !pw || filledByUs.get(pw) === pw.value) return;
    // A button press is normally followed by the submit it causes: one attempt, not two
    if (attempt?.pw === pw && attempt.value === pw.value) {
      attempt.submitted ||= submitted;
      return;
    }
    endAttempt();
    const a = { pw, value: pw.value, submitted, timer: null };
    attempt = a;
    const prepared = send({
      type: 'save:prepare',
      username: usernameFor(pw),
      password: pw.value,
      title: document.title || location.hostname,
    });
    const started = Date.now();
    let gone = 0;
    a.timer = setInterval(async () => {
      const age = Date.now() - started;
      gone = stillShown(pw) || passwordFields().length ? 0 : gone + 1;
      // A form that was really submitted but keeps its field on screen: ask anyway after a while
      if (gone < 2 && !(a.submitted && age > 4000)) {
        if (age > 30_000) endAttempt();
        return;
      }
      endAttempt();
      const r = await prepared;
      if (r.ok && !attempt) askToSave(r.host);
    }, 300);
  }

  function noteUsername(form) {
    const user = qsa(document, 'input').find((i) => i.value && !wasPw.has(i) && (form === undefined || i.form === form)
      && looksLikeUser(i) && isVisible(i));
    if (ready && user) send({ type: 'save:username', username: user.value });
  }

  function onLoginGesture(form, submitted) {
    const pw = typedPassword(form);
    if (pw) loginAttempt(pw, submitted);
    else if (!passwordFields().length) noteUsername(form);
  }

  document.addEventListener('submit', (e) => {
    if (e.isTrusted && e.target instanceof HTMLFormElement) onLoginGesture(e.target, true);
  }, true);

  const NOT_LOGIN_RE = /show|hide|reveal|toggle|forgot|cancel|back|close|إظهار|اظهار|إخفاء|اخفاء|نسيت|إلغاء|الغاء|رجوع|إغلاق/i;
  document.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    const b = e.composedPath().find((n) => n instanceof HTMLElement
      && Element.prototype.matches.call(n, 'button,input[type=submit],input[type=button],input[type=image],[role=button]'));
    if (!b) return;
    const label = [b.innerText || getAttr(b, 'value'), getAttr(b, 'aria-label'), getAttr(b, 'title')].join(' ');
    if (NOT_LOGIN_RE.test(label)) return;
    const form = b.form || Element.prototype.closest.call(b, 'form');
    onLoginGesture(form || undefined, false);
  }, true);

  document.addEventListener('keydown', (e) => {
    const el = e.composedPath()[0];
    if (!e.isTrusted || e.key !== 'Enter' || e.isComposing || !(el instanceof HTMLInputElement)) return;
    if (isPw(el) || wasPw.has(el) || looksLikeUser(el)) onLoginGesture(el.form, false);
  }, true);

  // ---------- When to appear ----------
  let ready = false;
  let asked = true; // until the background has answered
  let siteMuted = false;
  let dismissedAt = 0;

  /** A sign-in page: a visible password field that is not for choosing a NEW password, or a username-first step. */
  function signInField() {
    const ac = (el) => (getAttr(el, 'autocomplete') || '').toLowerCase();
    return visiblePw(document).find((p) => !p.value && !ac(p).includes('new-password'))
      || qsa(document, 'input').find((i) => isTexty(i) && /\busername\b/.test(ac(i)) && isVisible(i)) || null;
  }

  function look() {
    if (secondStep) finishSecondStep();
    const field = signInField();
    if (asked || siteMuted || ui || !field) return;
    asked = true; // once per page
    // Anchor directly below the detected username/password field instead of the far screen corner
    askToSignIn(field);
  }

  let queued = false;
  const lookSoon = () => {
    if (queued || (asked && !secondStep)) return;
    queued = true;
    setTimeout(() => {
      queued = false;
      look();
    }, 400);
  };

  send({ type: 'page:hello' }).then((r) => {
    if (!r.ok) return;
    uiLang = r.lang;
    ready = r.ready;
    if (!ready) return;
    siteMuted = Boolean(r.muted);
    asked = siteMuted || r.dismissed || Boolean(r.saveHost);
    if (r.saveHost) askToSave(r.saveHost);
    look();
    new MutationObserver(lookSoon).observe(document.documentElement, { childList: true, subtree: true });
    // Fields that appear through CSS alone do not trigger the observer
    for (const ms of [1500, 4000]) setTimeout(lookSoon, ms);
  });

  // Summoned explicitly by the user from the extension popup (also unmutes this page immediately)
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === 'page:showNow' && ready) {
      siteMuted = false;
      dismissedAt = 0;
      const anchor = (document.activeElement instanceof HTMLInputElement && isLoginField(document.activeElement))
        ? document.activeElement
        : signInField();
      askToSignIn(anchor);
      sendResponse({ ok: true });
      return false;
    }
    return false;
  });

  // Clicking a sign-in field opens the window right below it (never a scripted focus())
  let lastPointerTs = 0;
  document.addEventListener('pointerdown', (e) => {
    if (e.isTrusted) lastPointerTs = performance.now();
  }, true);
  document.addEventListener('focusin', (e) => {
    if (!ready || siteMuted || ui || secondStep || !e.isTrusted || performance.now() - lastPointerTs > 800) return;
    if (Date.now() - dismissedAt < 20_000) return; // just said no
    if (!e.target.value && isLoginField(e.target)) askToSignIn(e.target);
  }, true);

  window.addEventListener('scroll', place, true);
  window.addEventListener('resize', place);
  document.addEventListener('keydown', (e) => {
    if (e.isTrusted && e.key === 'Escape') closePanel();
  });
})();
