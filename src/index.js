// Residents' signature site for the parking gate: Cloudflare Worker.
// Every request passes through here, static pages included, so the security headers below are
// on every response. The database is Cloudflare D1.

import { SITE, publicConfig, totalApartments } from './config.js';
import {
  deriveKeys, encryptJson, decryptJson, pseudonym, sha256Hex, randomBytes, bytesToB64, bytesToB64Url,
  verifyPassword, hashPassword, randomPassword, timingSafeEqualStr,
} from './crypto.js';
import { verifyTotp, base32Encode, STEP_SECONDS } from './totp.js';
import { validateSubmission } from './validate.js';
import { hit, peek } from './ratelimit.js';
import { ensureSchema, vaultKey } from './schema.js';
import { ADMINS } from './admins.js';

// ---- responses -------------------------------------------------------------------------------

const SECURITY_HEADERS = {
  // Nothing loads from anywhere but this site: no inline scripts or styles, no third parties.
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  'Strict-Transport-Security': 'max-age=31536000',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Robots-Tag': 'noindex, nofollow',
};

class HttpError extends Error {
  constructor(status, code, extra, headers) {
    super(code);
    this.status = status; this.code = code; this.extra = extra || {}; this.headers = headers || {};
  }
}

function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers },
  });
}

function tooMany(retryAfter) {
  const s = Math.max(1, Math.min(3600, Math.ceil(retryAfter)));
  return new HttpError(429, 'rate', { retryAfter: s }, { 'Retry-After': String(s) });
}

function isLocal(url) {
  return url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
}

function secure(resp, url, isApi) {
  const h = new Headers(resp.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) h.set(k, v);
  if (isLocal(url)) h.delete('Strict-Transport-Security');
  if (!isApi && !h.has('Location')) {
    if (url.pathname.startsWith('/assets/fonts/')) h.set('Cache-Control', 'public, max-age=2592000');
    else if (url.pathname.startsWith('/admin')) h.set('Cache-Control', 'no-store');
    else h.set('Cache-Control', 'no-cache');
  }
  return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: h });
}

const NOT_FOUND_HTML = `<!DOCTYPE html>
<html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>העמוד לא נמצא</title><link rel="stylesheet" href="/assets/site.css"></head>
<body><main><div class="view"><section class="card stack"><h2>העמוד לא נמצא</h2>
<p>ייתכן שהכתובת הוקלדה לא נכון.</p><p><a href="/">חזרה לטופס החתימה</a></p></section></div></main></body></html>`;

// ---- entry point -----------------------------------------------------------------------------

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const isApi = url.pathname.startsWith('/api/');
    let resp;
    try {
      if (url.protocol === 'http:' && !isLocal(url)) {
        url.protocol = 'https:';
        resp = new Response(null, { status: 301, headers: { Location: url.toString() } });
      } else if (isApi) {
        resp = await api(request, env, url);
      } else {
        resp = await page(request, env);
      }
    } catch (err) {
      if (err instanceof HttpError) {
        resp = json({ ok: false, error: err.code, ...err.extra }, err.status, err.headers);
      } else {
        console.error('unhandled error:', err && err.stack ? err.stack : err);
        resp = json({ ok: false, error: 'server' }, 500);
      }
    }
    return secure(resp, url, isApi);
  },
};

async function page(request, env) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
  }
  const resp = await env.ASSETS.fetch(request);
  if (resp.status === 404) {
    return new Response(request.method === 'HEAD' ? null : NOT_FOUND_HTML, {
      status: 404, headers: { 'Content-Type': 'text/html; charset=utf-8' },
    });
  }
  return resp;
}

function need(request, method) {
  if (request.method !== method) throw new HttpError(405, 'method', null, { Allow: method });
}

async function api(request, env, url) {
  const p = url.pathname;
  if (p === '/api/config') { need(request, 'GET'); return json(publicConfig(env)); }
  await ready(env);
  if (p === '/api/health') { need(request, 'GET'); await getKeys(env); return json({ ok: true, v: BUILD, since: await installedAt(env) }); }
  if (p === '/api/sign') { need(request, 'POST'); return sign(request, env, url); }
  if (p === '/api/admin/login') { need(request, 'POST'); return login(request, env, url); }
  if (p === '/api/admin/logout') { need(request, 'POST'); return logout(request, env, url); }
  if (p === '/api/admin/me') { need(request, 'GET'); return me(request, env, url); }
  if (p === '/api/admin/responses') { need(request, 'GET'); return listResponses(request, env, url); }
  if (p === '/api/admin/details') { need(request, 'POST'); return details(request, env, url); }
  if (p === '/api/admin/password') { need(request, 'POST'); return changePassword(request, env, url); }
  if (p === '/api/admin/users') {
    if (request.method === 'GET') return listUsers(request, env, url);
    need(request, 'POST'); return manageUsers(request, env, url);
  }
  const del = /^\/api\/admin\/responses\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/.exec(p);
  if (del) { need(request, 'DELETE'); return remove(request, env, url, del[1]); }
  throw new HttpError(404, 'not_found');
}

// ---- request guards --------------------------------------------------------------------------

// Admin requests must come from this site's own pages: the browser-supplied Origin has to match,
// and the custom header cannot be added by a cross-site form or link.
function assertSameOrigin(request, url, originRequired) {
  const origin = request.headers.get('Origin');
  if (origin !== null ? origin !== url.origin : originRequired) throw new HttpError(403, 'origin');
  const site = request.headers.get('Sec-Fetch-Site');
  if (site !== null && site !== 'same-origin') throw new HttpError(403, 'origin');
  if (request.headers.get('X-Requested-With') !== 'gate') throw new HttpError(403, 'origin');
}

async function readJson(request, maxBytes) {
  const ct = (request.headers.get('Content-Type') || '').trim();
  if (!/^application\/json(\s*;|$)/i.test(ct)) throw new HttpError(415, 'content_type');
  const declared = Number(request.headers.get('Content-Length'));
  if (Number.isFinite(declared) && declared > maxBytes) throw new HttpError(413, 'too_large');
  if (!request.body) throw new HttpError(400, 'bad_json');
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch { /* already closed */ }
      throw new HttpError(413, 'too_large');
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) { buf.set(c, offset); offset += c.byteLength; }
  let data;
  try { data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buf)); }
  catch { throw new HttpError(400, 'bad_json'); }
  if (data === null || typeof data !== 'object' || Array.isArray(data)) throw new HttpError(400, 'bad_json');
  return data;
}

const nowSec = () => Math.floor(Date.now() / 1000);

// The tables are created by the Worker itself the first time it runs. The check is remembered
// per database for as long as this instance of the Worker lives.
const schemaChecked = new WeakMap();

async function ready(env) {
  if (!env.DB) throw new HttpError(503, 'not_configured');
  let p = schemaChecked.get(env.DB);
  if (!p) {
    p = ensureSchema(env.DB);
    schemaChecked.set(env.DB, p);
    p.catch(() => schemaChecked.delete(env.DB));
  }
  try { await p; }
  catch (err) { console.error('database setup problem:', err && err.message); throw new HttpError(503, 'not_configured'); }
}

// The data-encryption key. A DATA_KEY secret is used when one is set; otherwise the key is kept
// in the vault database, where it is created on first use.
const vaultKeys = new WeakMap();

async function masterKey(env) {
  if (typeof env.DATA_KEY === 'string' && env.DATA_KEY) return env.DATA_KEY;
  if (!env.VAULT) throw new Error('neither DATA_KEY nor the VAULT database is available');
  let p = vaultKeys.get(env.VAULT);
  if (!p) {
    p = vaultKey(
      env.VAULT,
      () => bytesToB64(randomBytes(32)),
      async () => Boolean(await env.DB.prepare('SELECT 1 AS x FROM responses LIMIT 1').first()),
      nowSec());
    vaultKeys.set(env.VAULT, p);
    p.catch(() => vaultKeys.delete(env.VAULT));
  }
  return p;
}

// For the health check: a version number of this code, and the moment the encryption key was
// created. That moment must stay the same for the life of the site. If it ever changes, the site
// has been pointed at a different (empty) key database.
const BUILD = 5;
const vaultSince = new WeakMap();

async function installedAt(env) {
  if (!env.VAULT) return null;
  if (vaultSince.has(env.VAULT)) return vaultSince.get(env.VAULT);
  let at = null;
  try { const row = await env.VAULT.prepare('SELECT created_at FROM vault WHERE id = 1').first(); at = row ? row.created_at : null; }
  catch { at = null; }
  if (at !== null) vaultSince.set(env.VAULT, at);
  return at;
}

async function getKeys(env) {
  if (!env.DB) throw new HttpError(503, 'not_configured');
  try { return await deriveKeys(await masterKey(env)); }
  catch (err) { console.error('encryption key problem:', err && err.message); throw new HttpError(503, 'not_configured'); }
}

// A keyed hash of the visitor's address: enough to count requests, useless for identifying anyone.
async function sourceId(request, keys) {
  return pseudonym(keys.mac, 'ip:' + (request.headers.get('CF-Connecting-IP') || 'local'));
}

function auditStmt(env, now, actor, action, detail, src) {
  return env.DB.prepare('INSERT INTO audit (at, actor, action, detail, src) VALUES (?1, ?2, ?3, ?4, ?5)')
    .bind(now, actor, action, detail || null, src || null);
}

// ---- residents: submit a signature -----------------------------------------------------------

async function sign(request, env, url) {
  assertSameOrigin(request, url, false);
  const keys = await getKeys(env);
  const now = nowSec();
  const src = await sourceId(request, keys);
  const L = SITE.limits;

  const perIp = await hit(env.DB, `sign:${src}`, 3600, now);
  if (perIp.n > L.signPerIpPerHour) throw tooMany(perIp.resetAt - now);
  // Housekeeping: now and then, drop counters whose window has passed.
  if (perIp.n === 1 && Math.random() < 0.1) await env.DB.prepare('DELETE FROM rate WHERE reset_at <= ?1').bind(now).run();

  const body = await readJson(request, L.bodyBytes);

  // Honeypot: a field real visitors never see. Bots that fill it get a normal-looking reply
  // and nothing is stored.
  if (typeof body.website === 'string' && body.website !== '') return json({ ok: true });

  if (env.RESIDENT_CODE) {
    const fails = await peek(env.DB, `code:${src}`, now);
    if (fails.n >= L.codeFailsPerIpPerHour) throw tooMany(fails.resetAt - now);
    const given = typeof body.code === 'string' ? body.code.trim().slice(0, 64) : '';
    if (!timingSafeEqualStr(given, env.RESIDENT_CODE)) {
      await hit(env.DB, `code:${src}`, 3600, now);
      return json({ ok: false, errors: { code: 'invalid' } }, 400);
    }
  }

  const v = validateSubmission(body, SITE.buildings);
  if (!v.ok) return json({ ok: false, errors: v.errors }, 400);

  const day = new Date(now * 1000).toISOString().slice(0, 10);
  const perDay = await hit(env.DB, `signday:${day}`, 2 * 86400, now);
  if (perDay.n > L.signPerDay) throw tooMany(3600);

  const { building, apt, role, answer, pii, strokes } = v.data;
  const id = crypto.randomUUID();
  const aad = `${id}|${building}|${apt}|${role}`;
  const encPii = await encryptJson(keys.aes, pii, aad + '|pii');
  const encSig = await encryptJson(keys.aes, strokes, aad + '|sig');

  const res = await env.DB.prepare(
    `INSERT INTO responses (id, building, apt, role, answer, pii, sig, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
     ON CONFLICT (building, apt, role) DO NOTHING`
  ).bind(id, building, apt, role, answer, encPii, encSig, now).run();

  if (!res.meta || !res.meta.changes) return json({ ok: false, errors: { apt: 'duplicate' }, role }, 409);
  return json({ ok: true });
}

// ---- admin: accounts and sessions ------------------------------------------------------------

// The admin accounts come from src/admins.js. An ADMIN_USERS secret, when set, replaces that list
// (JSON: [{ "u": name, "pw": password hash, "totp": optional fixed authenticator secret }]).
// An account without a fixed secret connects its authenticator app at the first sign-in.
let usersCache = { raw: null, list: null };

function cleanUsers(arr) {
  if (!Array.isArray(arr)) return [];
  return arr
    .filter((u) => u && typeof u.u === 'string' && /^[a-z0-9._-]{3,40}$/i.test(u.u) && typeof u.pw === 'string'
      && (u.totp === undefined || typeof u.totp === 'string'))
    .map((u) => ({ u: u.u.toLowerCase(), pw: u.pw, totp: u.totp || null, mustChange: u.mustChange === true }));
}

function adminUsers(env) {
  const raw = typeof env.ADMIN_USERS === 'string' && env.ADMIN_USERS ? env.ADMIN_USERS : '';
  if (usersCache.list && usersCache.raw === raw) return usersCache.list;
  let list = [];
  if (raw) { try { list = cleanUsers(JSON.parse(raw)); } catch { list = []; } }
  else list = cleanUsers(ADMINS);
  usersCache = { raw, list };
  return list;
}

const USERNAME = /^[a-z0-9._-]{3,40}$/;
const ROLES = ['admin', 'viewer']; // admin: everything. viewer: sees the responses, changes nothing.

// People type their name the way they think of it: "Dana Levi" is the account dana.levi.
function normalizeUsername(value) {
  return typeof value === 'string' ? value.trim().toLowerCase().replace(/\s+/g, '.').slice(0, 40) : '';
}

/**
 * The account behind a username, or null. Accounts added or changed on the site live in the
 * database and win over a built-in account of the same name; a removed account is a row with
 * active = 0, which also keeps a built-in one from coming back.
 *
 * mustChange: the password was handed out by someone else (a starting password, or one set by
 * an admin), so the user has to choose their own before anything else. issuedAt says when it was
 * handed out; a starting password that nobody used for a week stops working.
 */
async function findAccount(env, keys, username) {
  const builtin = adminUsers(env).find((u) => u.u === username) || null;
  if (!USERNAME.test(username)) return null;
  const row = await env.DB.prepare('SELECT pw, role, active, created_at, pw_changed_at FROM admins WHERE username = ?1').bind(username).first();
  if (!row) {
    return builtin ? { u: builtin.u, pw: builtin.pw, role: 'admin', totp: builtin.totp, builtin: true, mustChange: builtin.mustChange, issuedAt: null } : null;
  }
  if (!row.active) return null;
  let pw = null;
  try { pw = await decryptJson(keys.aes, row.pw, 'pw|' + username); } catch { pw = null; }
  if (typeof pw !== 'string') return null;
  return {
    u: username, pw, role: row.role === 'viewer' ? 'viewer' : 'admin', totp: builtin ? builtin.totp : null, builtin: false,
    mustChange: row.pw_changed_at == null, issuedAt: row.created_at,
  };
}

const TOTP_ISSUER = 'שער החניון - ניהול';

function totpUri(username, secret) {
  return `otpauth://totp/${encodeURIComponent(TOTP_ISSUER + ':' + username)}?secret=${secret}` +
    `&issuer=${encodeURIComponent(TOTP_ISSUER)}&algorithm=SHA1&digits=6&period=30`;
}

/**
 * The second factor of an account that has no fixed secret: reads it from the database, creating
 * it (unconfirmed) on the way if this is the account's first sign-in with the right password.
 */
async function storedTotp(env, keys, username, create, now) {
  const aad = 'totp|' + username;
  const read = () => env.DB.prepare('SELECT secret, confirmed_at FROM admin_totp WHERE username = ?1').bind(username).first();
  let row = await read();
  if (!row && create) {
    const fresh = base32Encode(randomBytes(20));
    await env.DB.prepare('INSERT INTO admin_totp (username, secret, created_at) VALUES (?1, ?2, ?3) ON CONFLICT (username) DO NOTHING')
      .bind(username, await encryptJson(keys.aes, fresh, aad), now).run();
    row = await read();
  }
  if (!row) return null;
  try { return { secret: await decryptJson(keys.aes, row.secret, aad), confirmed: row.confirmed_at != null }; }
  catch { return { secret: null, confirmed: row.confirmed_at != null }; }
}

// Checked when the username does not exist, so that a wrong username takes as long as a wrong
// password. It is the hash of a random value that was thrown away; nothing can log in with it.
const DUMMY_PW = 'pbkdf2-sha256:5000:hzTE+GENxfP/SbYzWT3avA==:x4tpD4gSpWOgkG1Q7YtAJ13mRsUS5Rsf0bBBy49089Q=';
const DUMMY_TOTP = 'KRUGS4ZANFZSAYJAMR2W23LZEBZWKY3SMV2A';

function cookieName(url) { return isLocal(url) ? 'gate_sid' : '__Host-gate_sid'; }

function sessionCookie(url, token, maxAge) {
  const base = `${cookieName(url)}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}`;
  return isLocal(url) ? base : base + '; Secure';
}

function readCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

async function login(request, env, url) {
  assertSameOrigin(request, url, true);
  const keys = await getKeys(env);
  const now = nowSec();
  const src = await sourceId(request, keys);
  const L = SITE.limits;

  const body = await readJson(request, 2048);
  const username = normalizeUsername(body.username);
  const password = typeof body.password === 'string' ? body.password.slice(0, 200) : '';
  const code = typeof body.code === 'string' ? body.code.replace(/\s/g, '').slice(0, 6) : '';

  const userKey = await pseudonym(keys.mac, 'user:' + username);
  const kIp = `lf:ip:${src}`, kUserIp = `lf:ui:${userKey}:${src}`, kUser = `lf:u:${userKey}`;
  const [fIp, fUserIp, fUser] = await Promise.all([peek(env.DB, kIp, now), peek(env.DB, kUserIp, now), peek(env.DB, kUser, now)]);
  if (fIp.n >= L.loginFailsPerIp) throw tooMany(fIp.resetAt - now);
  if (fUserIp.n >= L.loginFailsPerUserIp) throw tooMany(fUserIp.resetAt - now);
  if (fUser.n >= L.loginFailsPerUser) throw tooMany(fUser.resetAt - now);

  if (!adminUsers(env).length) throw new HttpError(503, 'not_configured');
  const known = await findAccount(env, keys, username);
  let user = known;
  // A starting password that was never used goes stale; an admin has to issue a new one.
  if (user && user.mustChange && user.issuedAt != null && now - user.issuedAt > SITE.limits.startingPasswordSeconds) user = null;

  // Both factors are always checked, whatever the outcome of the first.
  const pwOk = await verifyPassword(password, user ? user.pw : DUMMY_PW);
  const mustChange = Boolean(user && user.mustChange);

  let secret = DUMMY_TOTP, enrolling = false;
  if (user && user.totp) secret = user.totp;
  else {
    // The lookup also runs for a username that does not exist, so both cases do the same work.
    const stored = await storedTotp(env, keys, user ? user.u : username, Boolean(user) && pwOk, now);
    if (user && stored && stored.secret) { secret = stored.secret; enrolling = pwOk && !stored.confirmed; }
    // No usable secret (wrong password on a new account, or an unreadable record): nobody gets in.
    else user = null;
  }
  const counter = await verifyTotp(secret, code, now * 1000);

  // First sign-in: the password is right and no authenticator app is connected yet. Without a
  // code, hand out the secret so the app can be set up. This is not counted as a failed attempt.
  if (enrolling && !/^\d{6}$/.test(code)) {
    return json({ ok: false, enroll: { secret, uri: totpUri(user.u, secret) } });
  }

  let ok = Boolean(user) && pwOk && counter !== null;

  if (ok) {
    // A one-time code is accepted once. A second use, even within its 30 seconds, is refused.
    const used = await env.DB.prepare('INSERT INTO totp_used (username, counter) VALUES (?1, ?2) ON CONFLICT DO NOTHING')
      .bind(user.u, counter).run();
    if (!used.meta || !used.meta.changes) ok = false;
  }

  if (!ok) {
    await Promise.all([hit(env.DB, kIp, 900, now), hit(env.DB, kUserIp, 900, now), hit(env.DB, kUser, 3600, now)]);
    await auditStmt(env, now, known ? known.u : null, 'login_failed', known ? 'known user' : 'unknown user', src).run();
    if (enrolling) return json({ ok: false, error: 'credentials', enroll: { secret, uri: totpUri(user.u, secret) } }, 401);
    throw new HttpError(401, 'credentials');
  }

  if (enrolling) {
    // The code proves the app holds the secret: from now on it is required at every sign-in.
    await env.DB.batch([
      env.DB.prepare('UPDATE admin_totp SET confirmed_at = ?1 WHERE username = ?2 AND confirmed_at IS NULL').bind(now, user.u),
      auditStmt(env, now, user.u, 'totp_enrolled', null, src),
    ]);
  }

  const token = bytesToB64Url(randomBytes(32));
  const idHash = await sha256Hex(token);
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE expires_at <= ?1').bind(now),
    env.DB.prepare('DELETE FROM rate WHERE reset_at <= ?1').bind(now),
    env.DB.prepare('DELETE FROM totp_used WHERE counter < ?1').bind(Math.floor(now / STEP_SECONDS) - 20),
    env.DB.prepare('INSERT INTO sessions (id_hash, username, created_at, last_seen, expires_at) VALUES (?1, ?2, ?3, ?3, ?4)')
      .bind(idHash, user.u, now, now + SITE.session.absoluteSeconds),
    auditStmt(env, now, user.u, 'login', null, src),
  ]);
  return json({ ok: true, user: user.u, role: user.role, mustChange }, 200, { 'Set-Cookie': sessionCookie(url, token, SITE.session.absoluteSeconds) });
}

async function requireSession(request, env, url, allowMustChange = false) {
  const token = readCookie(request, cookieName(url));
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) throw new HttpError(401, 'auth');
  if (!env.DB) throw new HttpError(503, 'not_configured');
  const now = nowSec();
  const idHash = await sha256Hex(token);
  const s = await env.DB.prepare(
    `SELECT s.username, s.last_seen, s.expires_at, a.role AS role, a.active AS active, a.pw_changed_at AS changed
     FROM sessions s LEFT JOIN admins a ON a.username = s.username WHERE s.id_hash = ?1`).bind(idHash).first();
  // The account is looked up on every request, so removing an account or changing its role
  // takes effect at once.
  let role = null, mustChange = false;
  if (s && s.active != null) {
    role = s.active ? (s.role === 'viewer' ? 'viewer' : 'admin') : null;
    mustChange = s.changed == null;
  } else if (s) {
    const builtin = adminUsers(env).find((u) => u.u === s.username);
    role = builtin ? 'admin' : null;
    mustChange = Boolean(builtin && builtin.mustChange);
  }
  const alive = s && role && s.expires_at > now && s.last_seen + SITE.session.idleSeconds > now;
  if (!alive) {
    if (s) await env.DB.prepare('DELETE FROM sessions WHERE id_hash = ?1').bind(idHash).run();
    throw new HttpError(401, 'auth');
  }
  if (now - s.last_seen >= 60) {
    await env.DB.prepare('UPDATE sessions SET last_seen = ?1 WHERE id_hash = ?2').bind(now, idHash).run();
  }
  // Until the user has chosen their own password, the session opens nothing but the password form.
  if (mustChange && !allowMustChange) throw new HttpError(403, 'must_change');
  return { username: s.username, idHash, role, mustChange };
}

function requireAdmin(sess) {
  if (sess.role !== 'admin') throw new HttpError(403, 'forbidden');
}

async function logout(request, env, url) {
  assertSameOrigin(request, url, true);
  const token = readCookie(request, cookieName(url));
  if (token && /^[A-Za-z0-9_-]{43}$/.test(token) && env.DB) {
    const idHash = await sha256Hex(token);
    const s = await env.DB.prepare('SELECT username FROM sessions WHERE id_hash = ?1').bind(idHash).first();
    if (s) {
      await env.DB.batch([
        env.DB.prepare('DELETE FROM sessions WHERE id_hash = ?1').bind(idHash),
        auditStmt(env, nowSec(), s.username, 'logout', null, null),
      ]);
    }
  }
  return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie(url, 'x', 0) });
}

async function me(request, env, url) {
  assertSameOrigin(request, url, false);
  const sess = await requireSession(request, env, url, true);
  return json({ ok: true, user: sess.username, role: sess.role, mustChange: sess.mustChange });
}

// ---- admin: passwords and accounts -----------------------------------------------------------

/**
 * Asks for the signed-in user's own password again before a sensitive change, so that a session
 * left open on a phone is not enough to change a password or the list of accounts. Wrong
 * passwords are counted together with failed sign-ins.
 */
async function confirmPassword(request, env, keys, sess, password, now) {
  const L = SITE.limits;
  const src = await sourceId(request, keys);
  const userKey = await pseudonym(keys.mac, 'user:' + sess.username);
  const kIp = `lf:ip:${src}`, kUserIp = `lf:ui:${userKey}:${src}`, kUser = `lf:u:${userKey}`;
  const [fIp, fUserIp, fUser] = await Promise.all([peek(env.DB, kIp, now), peek(env.DB, kUserIp, now), peek(env.DB, kUser, now)]);
  if (fIp.n >= L.loginFailsPerIp) throw tooMany(fIp.resetAt - now);
  if (fUserIp.n >= L.loginFailsPerUserIp) throw tooMany(fUserIp.resetAt - now);
  if (fUser.n >= L.loginFailsPerUser) throw tooMany(fUser.resetAt - now);

  const account = await findAccount(env, keys, sess.username);
  const given = typeof password === 'string' ? password.slice(0, 200) : '';
  const ok = await verifyPassword(given, account ? account.pw : DUMMY_PW);
  if (!account || !ok) {
    await Promise.all([hit(env.DB, kIp, 900, now), hit(env.DB, kUserIp, 900, now), hit(env.DB, kUser, 3600, now)]);
    await auditStmt(env, now, sess.username, 'password_check_failed', null, src).run();
    throw new HttpError(403, 'password');
  }
  return { account, given, src };
}

// A password someone chose is never as strong as a random one. The floor follows the usual
// guidance for a password that is one of two factors and sits behind lockouts: eight characters
// or more of any kind, minus the ones everybody tries first.
const DIGIT_RUN = '01234567890123456789012345678901234567890';
const DIGIT_RUN_BACK = DIGIT_RUN.split('').reverse().join('');
const KEY_RUNS = ['qwertyuiopasdfghjklzxcvbnm', 'abcdefghijklmnopqrstuvwxyz', '1q2w3e4r5t6y7u8i9o0p', '1qaz2wsx3edc4rfv'];

function passwordProblem(pw, username) {
  if (typeof pw !== 'string' || pw.length < SITE.limits.passwordMin || pw.length > 200) return 'weak';
  if (new Set(pw).size < 5) return 'weak';                        // 11111111, 12121212, 11223344
  if (/^(.+?)\1+$/.test(pw)) return 'weak';                       // 12341234, abcabcabc
  const low = pw.toLowerCase();
  if (DIGIT_RUN.includes(low) || DIGIT_RUN_BACK.includes(low)) return 'weak'; // 12345678, 87654321
  const letters = low.replace(/[\d!.@#*_-]+$/, '');                // "password2026!" is still "password"
  if (letters.length >= 4 && KEY_RUNS.some((run) => run.includes(letters))) return 'weak';
  if (/^(?:password|passw0rd|letmein|welcome|iloveyou|admin|shaar|sisma)$/.test(letters)) return 'weak';
  // No part of the username (dana.levi: neither "dana" nor "levi").
  if (username.split(/[._-]+/).some((part) => part.length >= 4 && low.includes(part))) return 'weak';
  return null;
}

async function changePassword(request, env, url) {
  assertSameOrigin(request, url, true);
  const sess = await requireSession(request, env, url, true);
  const keys = await getKeys(env);
  const now = nowSec();
  const body = await readJson(request, 2048);
  const next = typeof body.next === 'string' ? body.next : '';
  const { account, given, src } = await confirmPassword(request, env, keys, sess, body.current, now);
  const problem = passwordProblem(next, sess.username);
  if (problem) return json({ ok: false, error: problem }, 400);
  if (next === given) return json({ ok: false, error: 'same' }, 400);

  const enc = await encryptJson(keys.aes, await hashPassword(next), 'pw|' + sess.username);
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO admins (username, pw, role, active, created_at, created_by, pw_changed_at) VALUES (?1, ?2, ?3, 1, ?4, ?1, ?4)
       ON CONFLICT (username) DO UPDATE SET pw = excluded.pw, pw_changed_at = excluded.pw_changed_at`)
      .bind(sess.username, enc, account.role, now),
    // Any other device that was signed in with the old password is signed out.
    env.DB.prepare('DELETE FROM sessions WHERE username = ?1 AND id_hash != ?2').bind(sess.username, sess.idHash),
    auditStmt(env, now, sess.username, 'password_changed', null, src),
  ]);
  return json({ ok: true });
}

/** Every account that can sign in: built-in ones that were not replaced, and active rows. */
async function allAccounts(env) {
  const { results } = await env.DB.prepare('SELECT username, role, active FROM admins').all();
  const rows = new Map(results.map((r) => [r.username, r]));
  const fixed = new Map(adminUsers(env).map((u) => [u.u, Boolean(u.totp)]));
  const list = [];
  for (const [u] of fixed) if (!rows.has(u)) list.push({ u, role: 'admin', builtin: true });
  for (const r of results) if (r.active) list.push({ u: r.username, role: r.role === 'viewer' ? 'viewer' : 'admin', builtin: false });
  for (const a of list) a.fixedTotp = fixed.get(a.u) === true;
  return list.sort((a, b) => (a.u < b.u ? -1 : a.u > b.u ? 1 : 0));
}

async function listUsers(request, env, url) {
  assertSameOrigin(request, url, false);
  const sess = await requireSession(request, env, url);
  requireAdmin(sess);
  const list = await allAccounts(env);
  const { results } = await env.DB.prepare('SELECT username, confirmed_at FROM admin_totp').all();
  const totp = new Map(results.map((r) => [r.username, r.confirmed_at != null]));
  return json({
    ok: true,
    users: list.map((a) => ({
      u: a.u, role: a.role, you: a.u === sess.username,
      // on: an authenticator app is connected. off: it will be connected at the next sign-in.
      totp: a.fixedTotp || totp.get(a.u) === true ? 'on' : 'off',
    })),
  });
}

async function manageUsers(request, env, url) {
  assertSameOrigin(request, url, true);
  const sess = await requireSession(request, env, url);
  requireAdmin(sess);
  const keys = await getKeys(env);
  const now = nowSec();
  const body = await readJson(request, 2048);
  const action = body.action;
  if (!['add', 'remove', 'reset-password', 'reset-totp'].includes(action)) throw new HttpError(400, 'bad_request');
  const target = normalizeUsername(body.username);
  if (!USERNAME.test(target)) return json({ ok: false, error: 'username' }, 400);
  if (action === 'add' && !ROLES.includes(body.role)) throw new HttpError(400, 'bad_request');
  // The starting password: the admin may choose one, otherwise a random one is made. Either way
  // the user must replace it at the first sign-in, and it stops working if unused for a week.
  const chosen = typeof body.initial === 'string' && body.initial !== '' ? body.initial : null;
  if ((action === 'add' || action === 'reset-password') && chosen !== null && passwordProblem(chosen, target)) {
    return json({ ok: false, error: 'weak_initial' }, 400);
  }

  const { src } = await confirmPassword(request, env, keys, sess, body.password, now);
  const existing = await findAccount(env, keys, target);
  const aad = 'pw|' + target;
  // Whatever happens to an account, its open sessions end. Its authenticator goes too, except
  // when only the password is replaced.
  const endSessions = env.DB.prepare('DELETE FROM sessions WHERE username = ?1').bind(target);
  const dropTotp = [
    env.DB.prepare('DELETE FROM admin_totp WHERE username = ?1').bind(target),
    env.DB.prepare('DELETE FROM totp_used WHERE username = ?1').bind(target),
  ];

  if (action === 'add') {
    if (existing) return json({ ok: false, error: 'exists' }, 409);
    if ((await allAccounts(env)).length >= SITE.limits.adminAccounts) return json({ ok: false, error: 'limit' }, 400);
    const temp = chosen !== null ? chosen : randomPassword(16);
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO admins (username, pw, role, active, created_at, created_by, pw_changed_at) VALUES (?1, ?2, ?3, 1, ?4, ?5, NULL)
         ON CONFLICT (username) DO UPDATE SET pw = excluded.pw, role = excluded.role, active = 1,
           created_at = excluded.created_at, created_by = excluded.created_by, pw_changed_at = NULL`)
        .bind(target, await encryptJson(keys.aes, await hashPassword(temp), aad), body.role, now, sess.username),
      endSessions, ...dropTotp,
      auditStmt(env, now, sess.username, 'user_added', `${target} (${body.role})`, src),
    ]);
    return json({ ok: true, username: target, role: body.role, password: temp });
  }

  if (!existing) throw new HttpError(404, 'not_found');
  // For your own account there is "change password"; removing yourself could leave nobody in charge.
  if (target === sess.username) return json({ ok: false, error: 'self' }, 400);

  if (action === 'remove') {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO admins (username, pw, role, active, created_at, created_by) VALUES (?1, ?2, ?3, 0, ?4, ?5)
         ON CONFLICT (username) DO UPDATE SET active = 0`)
        .bind(target, await encryptJson(keys.aes, DUMMY_PW, aad), existing.role, now, sess.username),
      endSessions, ...dropTotp,
      auditStmt(env, now, sess.username, 'user_removed', target, src),
    ]);
    return json({ ok: true, username: target });
  }

  if (action === 'reset-password') {
    const temp = chosen !== null ? chosen : randomPassword(16);
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO admins (username, pw, role, active, created_at, created_by, pw_changed_at) VALUES (?1, ?2, ?3, 1, ?4, ?5, NULL)
         ON CONFLICT (username) DO UPDATE SET pw = excluded.pw, pw_changed_at = NULL, created_at = excluded.created_at`)
        .bind(target, await encryptJson(keys.aes, await hashPassword(temp), aad), existing.role, now, sess.username),
      endSessions,
      auditStmt(env, now, sess.username, 'password_reset', target, src),
    ]);
    return json({ ok: true, username: target, password: temp });
  }

  // reset-totp: the user connects an authenticator app again at the next sign-in.
  if (existing.totp) return json({ ok: false, error: 'fixed' }, 400);
  await env.DB.batch([endSessions, ...dropTotp, auditStmt(env, now, sess.username, 'totp_reset', target, src)]);
  return json({ ok: true, username: target });
}

// ---- admin: the responses --------------------------------------------------------------------

const rowAad = (r) => `${r.id}|${r.building}|${r.apt}|${r.role}`;

async function listResponses(request, env, url) {
  assertSameOrigin(request, url, false);
  const sess = await requireSession(request, env, url);
  const keys = await getKeys(env);
  // Sent in pages, so that no single request has to decrypt every record.
  const size = SITE.limits.listPage;
  const from = url.searchParams.get('offset') || '0';
  if (!/^\d{1,6}$/.test(from)) throw new HttpError(400, 'bad_request');
  const offset = Number(from);
  const { results: found } = await env.DB.prepare(
    'SELECT id, building, apt, role, answer, pii, created_at FROM responses ORDER BY created_at DESC, id LIMIT ?1 OFFSET ?2')
    .bind(size + 1, offset).all();
  const results = found.slice(0, size);
  const next = found.length > size ? offset + size : null;
  const items = [];
  for (const r of results) {
    let p = null;
    try { p = await decryptJson(keys.aes, r.pii, rowAad(r) + '|pii'); } catch { p = null; }
    items.push({
      id: r.id, building: r.building, apt: r.apt, role: r.role, answer: r.answer, at: r.created_at,
      first: p ? p.first : '', last: p ? p.last : '', phone: p ? p.phone : '',
      tzEnd: p ? String(p.tz).slice(-3) : '', // the full ID number is only sent on request, and that is logged
      ownerName: p ? p.ownerName : '', reason: p ? p.reason : '', damaged: !p,
    });
  }
  return json({ ok: true, user: sess.username, role: sess.role, buildings: SITE.buildings, total: totalApartments(), items, next });
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

async function details(request, env, url) {
  assertSameOrigin(request, url, true);
  const sess = await requireSession(request, env, url);
  const keys = await getKeys(env);
  const body = await readJson(request, 4096);
  const ids = body.ids;
  if (!Array.isArray(ids) || ids.length < 1 || ids.length > SITE.limits.detailsPerRequest
      || !ids.every((x) => typeof x === 'string' && UUID.test(x))) throw new HttpError(400, 'bad_request');
  const purpose = body.purpose === 'export' ? 'export' : 'view';

  const marks = ids.map((_, i) => `?${i + 1}`).join(', ');
  const { results } = await env.DB.prepare(
    `SELECT id, building, apt, role, pii, sig FROM responses WHERE id IN (${marks})`).bind(...ids).all();
  const items = [];
  for (const r of results) {
    let tz = '', strokes = [];
    try { tz = (await decryptJson(keys.aes, r.pii, rowAad(r) + '|pii')).tz; } catch { tz = ''; }
    try { strokes = await decryptJson(keys.aes, r.sig, rowAad(r) + '|sig'); } catch { strokes = []; }
    items.push({ id: r.id, tz, strokes });
  }
  const refs = results.map((r) => `${r.building}-${r.apt}-${r.role}`).join(', ');
  await auditStmt(env, nowSec(), sess.username, purpose, refs, await sourceId(request, keys)).run();
  return json({ ok: true, items });
}

async function remove(request, env, url, id) {
  assertSameOrigin(request, url, true);
  const sess = await requireSession(request, env, url);
  requireAdmin(sess);
  const keys = await getKeys(env);
  const row = await env.DB.prepare('SELECT building, apt, role FROM responses WHERE id = ?1').bind(id).first();
  if (!row) throw new HttpError(404, 'not_found');
  await env.DB.batch([
    env.DB.prepare('DELETE FROM responses WHERE id = ?1').bind(id),
    auditStmt(env, nowSec(), sess.username, 'delete', `${row.building}-${row.apt}-${row.role}`, await sourceId(request, keys)),
  ]);
  return json({ ok: true });
}
