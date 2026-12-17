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

export function originsMatchStrict(originA, originB) {
  const a = normalizeOrigin(originA);
  const b = normalizeOrigin(originB);
  return a !== null && b !== null && a === b;
}
