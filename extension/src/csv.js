/**
 * Reads password exports of Chrome, Edge, Brave, Opera, Firefox, Bitwarden and most managers
 * (columns are matched by name). Runs only in the import page; nothing is stored.
 */
import { normalizeOrigin } from './origin-guard.js';

export function parseCsv(text) {
  text = String(text).replace(/^\uFEFF/, '');
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; } else quoted = false;
      } else field += c;
    } else if (c === '"' && field === '') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); rows.push(row); row = []; field = '';
    } else field += c;
  }
  if (field !== '' || row.length) { row.push(field); rows.push(row); }
  return rows.filter((r) => r.some((x) => x.trim() !== ''));
}

const COLUMNS = {
  url: ['url', 'login_uri', 'website', 'origin', 'web site', 'uri', 'login url', 'site'],
  username: ['username', 'login_username', 'user', 'email', 'login', 'user name', 'login name'],
  password: ['password', 'login_password', 'pass'],
  title: ['name', 'title'],
  notes: ['note', 'notes', 'extra', 'comment', 'comments'],
};

/** Old exports hold http:// and bare host names. Filling only ever happens on https, so store that. */
function toHttpsOrigin(raw) {
  const url = raw.split(',')[0].trim(); // Bitwarden puts several addresses in one cell
  if (!url) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url.replace(/^http:/i, 'https:') : `https://${url}`;
  const origin = normalizeOrigin(withScheme);
  return origin && new URL(origin).hostname.includes('.') ? origin : null;
}

/** @returns {{ entries: object[], skipped: number }} skipped: no password, or no website (e.g. apps) */
export function csvToAccounts(text) {
  const rows = parseCsv(text);
  const header = (rows[0] || []).map((x) => x.trim().toLowerCase());
  const at = Object.fromEntries(Object.entries(COLUMNS).map(([k, names]) => [k, header.findIndex((h) => names.includes(h))]));
  if (at.password < 0 || at.url < 0) throw new Error('CSV columns not recognised');
  const cell = (r, k) => (at[k] >= 0 ? r[at[k]] ?? '' : '');
  const entries = new Map();
  let skipped = 0;
  for (const r of rows.slice(1)) {
    const origin = toHttpsOrigin(cell(r, 'url'));
    const password = cell(r, 'password'); // exactly as written: spaces can be part of a password
    if (!origin || !password) { skipped++; continue; }
    const username = cell(r, 'username').trim();
    entries.set(`${origin}\n${username}`, {
      origin, username, password, title: cell(r, 'title').trim(), notes: cell(r, 'notes'),
    });
  }
  return { entries: [...entries.values()], skipped };
}
