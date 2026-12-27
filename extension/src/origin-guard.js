/**
 * Strict HTTPS-only exact Origin Guard (scheme + Punycode host + port).
 * Zero tolerance: even a 0.000001% difference (subdomain, port, scheme, homograph) is rejected.
 */

export function normalizeOrigin(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return null;
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:') return null;
  if (!u.hostname || u.origin === 'null') return null;
  // URL.hostname already normalizes IDN to lowercase Punycode (xn--...) and strips default :443
  return u.origin.toLowerCase();
}

export function isHttpsOrigin(origin) {
  return normalizeOrigin(origin) !== null;
}

/**
 * accounts.google.com and mail.google.com: true. Only decides whether a pending "save?" question is
 * still shown after a login moved to another address. NEVER use it to release or match a password.
 */
export function looksSameSite(originA, originB) {
  const site = (o) => {
    const origin = normalizeOrigin(o);
    if (!origin) return null;
    const host = new URL(origin).hostname;
    if (/^[\d.]+$/.test(host) || host.startsWith('[')) return host;
    const parts = host.split('.');
    // example.com.sa, example.co.uk: the last three labels name the site
    const n = parts.at(-1).length === 2 && /^(com?|net|org|gov|edu|ac|sch|med)$/.test(parts.at(-2) || '') ? 3 : 2;
    return parts.slice(-n).join('.');
  };
  const a = site(originA);
  return a !== null && a === site(originB);
}

export function originsMatchStrict(originA, originB) {
  const a = normalizeOrigin(originA);
  const b = normalizeOrigin(originB);
  return a !== null && b !== null && a === b;
}
