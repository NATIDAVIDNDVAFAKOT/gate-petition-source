// End-to-end tests of the Worker's request handling, run in-process against an in-memory
// database with a controlled clock. Covers the residents' API, the admin API and the guards.
import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../../src/index.js';
import { SITE } from '../../src/config.js';
import { hashPassword, bytesToB64, randomBytes, sha256Hex } from '../../src/crypto.js';
import { base32Encode, totpAt } from '../../src/totp.js';
import { makeD1 } from './d1-shim.mjs';

const ORIGIN = 'https://gate.example';
const PASSWORD = 'Test-Password-For-Unit-Tests-1';
const TOTP_BYTES = randomBytes(20);
const PW_HASH = await hashPassword(PASSWORD);
const PW_HASH_2 = await hashPassword('second-admin-password-xyz');
const TOTP_BYTES_2 = randomBytes(20);

let clock = 1_800_000_000_000;
const realNow = Date.now;
test.before(() => { Date.now = () => clock; });
test.after(() => { Date.now = realNow; });
const advance = (seconds) => { clock += seconds * 1000; };
const otp = (bytes = TOTP_BYTES, shift = 0) => totpAt(bytes, Math.floor(clock / 30000) + shift);

function makeEnv(extra = {}) {
  return {
    DB: makeD1(),
    ASSETS: { fetch: async (req) => new URL(req.url).pathname === '/missing'
      ? new Response(null, { status: 404 })
      : new Response('<!DOCTYPE html><title>x</title>', { headers: { 'Content-Type': 'text/html; charset=utf-8' } }) },
    DATA_KEY: bytesToB64(randomBytes(32)),
    ADMIN_USERS: JSON.stringify([
      { u: 'manager', pw: PW_HASH, totp: base32Encode(TOTP_BYTES) },
      { u: 'second', pw: PW_HASH_2, totp: base32Encode(TOTP_BYTES_2) },
    ]),
    ...extra,
  };
}

async function call(env, method, path, o = {}) {
  const headers = { ...(o.headers || {}) };
  if (o.ajax !== false) headers['X-Requested-With'] = 'gate';
  if (o.origin !== null && method !== 'GET') headers['Origin'] = o.origin || ORIGIN;
  if (o.cookie) headers['Cookie'] = o.cookie;
  headers['CF-Connecting-IP'] = o.ip || '203.0.113.10';
  let body;
  if (o.raw !== undefined) { body = o.raw; if (o.type !== null) headers['Content-Type'] = o.type || 'application/json'; }
  else if (o.body !== undefined) { body = JSON.stringify(o.body); headers['Content-Type'] = o.type || 'application/json'; }
  const res = await worker.fetch(new Request((o.base || ORIGIN) + path, { method, headers, body }), env, {});
  let data = null;
  const text = await res.text();
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, headers: res.headers, data };
}

const sig = [[100, 500, 300, 420, 500, 560, 700, 430, 900, 520], [200, 600, 400, 640, 600, 600]];
const person = (patch = {}) => ({
  building: 3, apt: 12, first: 'ישראל', last: 'ישראלי', phone: '050-1234567', tz: '123456782',
  role: 'owner', answer: 'yes', strokes: sig, consent: true, ...patch,
});

async function login(env, o = {}) {
  const r = await call(env, 'POST', '/api/admin/login', {
    body: { username: o.username || 'manager', password: o.password || PASSWORD, code: o.code || await otp(o.bytes) },
    ip: o.ip,
  });
  const set = r.headers.get('Set-Cookie') || '';
  return { ...r, cookie: set.split(';')[0], setCookie: set };
}

// ---------------------------------------------------------------------------------------------

test('every kind of response carries the security headers', async () => {
  const env = makeEnv();
  const responses = [
    await call(env, 'GET', '/'), await call(env, 'GET', '/missing'), await call(env, 'GET', '/api/config'),
    await call(env, 'GET', '/api/nope'), await call(env, 'POST', '/api/sign', { raw: 'not json' }),
    await call(env, 'GET', '/api/admin/responses'), await call(env, 'POST', '/'),
  ];
  for (const r of responses) {
    const csp = r.headers.get('Content-Security-Policy');
    assert.match(csp, /default-src 'none'/); assert.match(csp, /script-src 'self'/); assert.match(csp, /frame-ancestors 'none'/);
    assert.ok(!/unsafe-inline|unsafe-eval|\*/.test(csp), 'no unsafe sources');
    assert.equal(r.headers.get('X-Content-Type-Options'), 'nosniff');
    assert.equal(r.headers.get('X-Frame-Options'), 'DENY');
    assert.equal(r.headers.get('Referrer-Policy'), 'no-referrer');
    assert.match(r.headers.get('Strict-Transport-Security'), /max-age=31536000/);
    assert.equal(r.headers.get('X-Robots-Tag'), 'noindex, nofollow');
  }
  assert.equal(responses[1].status, 404);
  assert.equal(responses[3].status, 404);
  assert.equal(responses[6].status, 405);
});

test('plain http is redirected to https (except on localhost)', async () => {
  const env = makeEnv();
  const r = await call(env, 'GET', '/admin?x=1', { base: 'http://gate.example' });
  assert.equal(r.status, 301);
  assert.equal(r.headers.get('Location'), 'https://gate.example/admin?x=1');
  const post = await call(env, 'POST', '/api/sign', { base: 'http://gate.example', body: person() });
  assert.equal(post.status, 301, 'nothing is processed over plain http');
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 0);
  const local = await call(env, 'GET', '/', { base: 'http://localhost:8787' });
  assert.equal(local.status, 200);
  assert.equal(local.headers.get('Strict-Transport-Security'), null);
});

test('API replies are never cached; admin page is never cached', async () => {
  const env = makeEnv();
  assert.equal((await call(env, 'GET', '/api/config')).headers.get('Cache-Control'), 'no-store');
  assert.equal((await call(env, 'GET', '/admin')).headers.get('Cache-Control'), 'no-store');
  assert.equal((await call(env, 'GET', '/')).headers.get('Cache-Control'), 'no-cache');
});

test('a resident signs; personal details are encrypted in the database', async () => {
  const env = makeEnv();
  const r = await call(env, 'POST', '/api/sign', { body: person() });
  assert.equal(r.status, 200); assert.deepEqual(r.data, { ok: true });
  const row = env.DB.raw.prepare('SELECT * FROM responses').get();
  assert.equal(row.building, 3); assert.equal(row.apt, 12); assert.equal(row.role, 'owner'); assert.equal(row.answer, 'yes');
  assert.match(row.pii, /^v1\./); assert.match(row.sig, /^v1\./);
  const dump = JSON.stringify(env.DB.raw.prepare('SELECT * FROM responses').all()) + JSON.stringify(env.DB.raw.prepare('SELECT * FROM rate').all());
  for (const secret of ['ישראל', 'ישראלי', '123456782', '0501234567', '203.0.113.10']) assert.ok(!dump.includes(secret), `${secret} must not be stored in clear`);
});

test('one answer per apartment per role', async () => {
  const env = makeEnv();
  assert.equal((await call(env, 'POST', '/api/sign', { body: person() })).status, 200);
  const dup = await call(env, 'POST', '/api/sign', { body: person({ first: 'מישהו', last: 'אחר', tz: '39337423', answer: 'no', reason: 'מנסה לדרוס' }) });
  assert.equal(dup.status, 409); assert.deepEqual(dup.data, { ok: false, errors: { apt: 'duplicate' }, role: 'owner' });
  const tenant = await call(env, 'POST', '/api/sign', { body: person({ role: 'tenant', ownerName: 'ישראל ישראלי' }) });
  assert.equal(tenant.status, 200, 'the tenant of the same apartment may also answer');
  assert.equal((await call(env, 'POST', '/api/sign', { body: person({ role: 'tenant', ownerName: 'ישראל ישראלי' }) })).status, 409);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 2);
  assert.equal(env.DB.raw.prepare("SELECT answer FROM responses WHERE role='owner'").get().answer, 'yes', 'the first answer was not overwritten');
});

test('invalid submissions are refused with the failing fields named', async () => {
  const env = makeEnv();
  const r = await call(env, 'POST', '/api/sign', { body: person({ apt: 99, tz: '111111111', phone: 'x', first: '<script>' }) });
  assert.equal(r.status, 400);
  assert.deepEqual(Object.keys(r.data.errors).sort(), ['apt', 'first', 'phone', 'tz']);
  assert.equal(r.data.errors.apt, 'range');
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 0);
});

test('request guards on the residents\' endpoint', async () => {
  const env = makeEnv();
  const p = person();
  assert.equal((await call(env, 'POST', '/api/sign', { body: p, origin: 'https://evil.example' })).status, 403, 'foreign Origin');
  assert.equal((await call(env, 'POST', '/api/sign', { body: p, ajax: false })).status, 403, 'missing custom header');
  assert.equal((await call(env, 'POST', '/api/sign', { body: p, headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403, 'cross-site fetch');
  assert.equal((await call(env, 'POST', '/api/sign', { raw: JSON.stringify(p), type: 'text/plain' })).status, 415);
  assert.equal((await call(env, 'POST', '/api/sign', { raw: 'building=3&apt=12', type: 'application/x-www-form-urlencoded' })).status, 415);
  assert.equal((await call(env, 'POST', '/api/sign', { raw: '{"building":' })).status, 400, 'broken JSON');
  assert.equal((await call(env, 'POST', '/api/sign', { raw: '[1,2,3]' })).status, 400, 'array body');
  assert.equal((await call(env, 'POST', '/api/sign', { raw: 'null' })).status, 400);
  assert.equal((await call(env, 'POST', '/api/sign', { raw: '"x"' })).status, 400);
  assert.equal((await call(env, 'POST', '/api/sign', { raw: new Uint8Array([0xff, 0xfe, 0x7b, 0x7d]) })).status, 400, 'invalid UTF-8');
  assert.equal((await call(env, 'GET', '/api/sign')).status, 405);
  assert.equal((await call(env, 'PUT', '/api/sign', { body: p })).status, 405);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 0);
});

test('oversized bodies are refused before they are parsed', async () => {
  const env = makeEnv();
  const big = JSON.stringify(person({ reason: 'x'.repeat(60 * 1024) }));
  assert.equal((await call(env, 'POST', '/api/sign', { raw: big })).status, 413);
  // no Content-Length (streamed): the reader itself enforces the limit
  const stream = new ReadableStream({ start(c) { for (let i = 0; i < 8; i++) c.enqueue(new TextEncoder().encode('x'.repeat(10000))); c.close(); } });
  const res = await worker.fetch(new Request(ORIGIN + '/api/sign', {
    method: 'POST', duplex: 'half', body: stream,
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'gate', Origin: ORIGIN, 'CF-Connecting-IP': '203.0.113.11' },
  }), env, {});
  assert.equal(res.status, 413);
});

test('hostile JSON shapes do not break the server', async () => {
  const env = makeEnv();
  const deep = '['.repeat(5000) + ']'.repeat(5000);
  for (const raw of [
    `{"__proto__":{"role":"owner","consent":true},"constructor":{"prototype":{"x":1}}}`,
    `{"building":{"toString":"3"},"apt":{"valueOf":12}}`,
    `{"strokes":${deep}}`,
    JSON.stringify(person({ strokes: [[1e308, -1e308, 1, 2]] })),
    JSON.stringify(person({ building: '3; DROP TABLE responses' })),
    JSON.stringify(person({ apt: '12 OR 1=1' })),
  ]) {
    const r = await call(env, 'POST', '/api/sign', { raw });
    assert.equal(r.status, 400, raw.slice(0, 60));
  }
  assert.equal({}.role, undefined, 'Object.prototype was not polluted');
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 0);
});

test('SQL and markup in free text are stored as plain text and change nothing else', async () => {
  const env = makeEnv();
  const reason = `'); DROP TABLE responses;-- <img src=x onerror=alert(1)> " OR ""=" =HYPERLINK("http://evil","x")`;
  const r = await call(env, 'POST', '/api/sign', { body: person({ answer: 'no', reason }) });
  assert.equal(r.status, 200);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 1, 'table intact');
  const s = await login(env);
  const list = await call(env, 'GET', '/api/admin/responses', { cookie: s.cookie });
  assert.equal(list.data.items[0].reason, reason, 'returned byte for byte, to be shown as text');
});

test('honeypot: a bot that fills the hidden field gets "ok" and nothing is stored', async () => {
  const env = makeEnv();
  const r = await call(env, 'POST', '/api/sign', { body: person({ website: 'http://spam.example' }) });
  assert.equal(r.status, 200); assert.deepEqual(r.data, { ok: true });
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 0);
});

test('rate limit per address on submissions', async () => {
  const env = makeEnv();
  const ip = '198.51.100.7';
  for (let i = 0; i < SITE.limits.signPerIpPerHour; i++) {
    const r = await call(env, 'POST', '/api/sign', { body: person({ apt: 99 }), ip });
    assert.equal(r.status, 400, `request ${i + 1} is processed`);
  }
  const blocked = await call(env, 'POST', '/api/sign', { body: person(), ip });
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers.get('Retry-After')) > 0);
  assert.equal((await call(env, 'POST', '/api/sign', { body: person(), ip: '198.51.100.8' })).status, 200, 'other addresses are unaffected');
  advance(3601);
  assert.equal((await call(env, 'POST', '/api/sign', { body: person({ apt: 13 }), ip })).status, 200, 'allowed again after the window');
});

test('whole-site daily ceiling on accepted submissions', async () => {
  const env = makeEnv();
  const saved = SITE.limits.signPerDay;
  SITE.limits.signPerDay = 3;
  try {
    for (let apt = 1; apt <= 3; apt++) assert.equal((await call(env, 'POST', '/api/sign', { body: person({ apt }), ip: '198.51.100.' + apt })).status, 200);
    assert.equal((await call(env, 'POST', '/api/sign', { body: person({ apt: 4 }), ip: '198.51.100.44' })).status, 429);
  } finally { SITE.limits.signPerDay = saved; }
});

test('optional residents\' code', async () => {
  const env = makeEnv({ RESIDENT_CODE: '481516' });
  assert.equal((await call(env, 'GET', '/api/config')).data.codeRequired, true);
  const none = await call(env, 'POST', '/api/sign', { body: person() });
  assert.equal(none.status, 400); assert.deepEqual(none.data.errors, { code: 'invalid' });
  assert.equal((await call(env, 'POST', '/api/sign', { body: person({ code: '000000' }) })).status, 400);
  assert.equal((await call(env, 'POST', '/api/sign', { body: person({ code: ['481516'] }) })).status, 400);
  assert.equal((await call(env, 'POST', '/api/sign', { body: person({ code: ' 481516 ' }) })).status, 200);
  const ip = '198.51.100.99';
  for (let i = 0; i < SITE.limits.codeFailsPerIpPerHour; i++) assert.equal((await call(env, 'POST', '/api/sign', { body: person({ apt: 20, code: String(100000 + i) }), ip })).status, 400);
  assert.equal((await call(env, 'POST', '/api/sign', { body: person({ apt: 20, code: '481516' }), ip })).status, 429, 'guessing the code is throttled');
});

test('missing configuration gives a clear 503, not a crash', async () => {
  const noKey = makeEnv({ DATA_KEY: undefined });
  assert.equal((await call(noKey, 'POST', '/api/sign', { body: person() })).status, 503);
  const shortKey = makeEnv({ DATA_KEY: bytesToB64(randomBytes(8)) });
  assert.equal((await call(shortKey, 'POST', '/api/sign', { body: person() })).status, 503);
  const noAdmins = makeEnv({ ADMIN_USERS: 'not json' });
  const r = await call(noAdmins, 'POST', '/api/admin/login', { body: { username: 'manager', password: PASSWORD, code: await otp() } });
  assert.equal(r.status, 503);
  assert.equal((await call(makeEnv(), 'GET', '/')).status, 200, 'pages still load');
});

// ---- admin ----------------------------------------------------------------------------------

test('admin endpoints refuse anonymous callers', async () => {
  const env = makeEnv();
  await call(env, 'POST', '/api/sign', { body: person() });
  const id = env.DB.raw.prepare('SELECT id FROM responses').get().id;
  assert.equal((await call(env, 'GET', '/api/admin/me')).status, 401);
  assert.equal((await call(env, 'GET', '/api/admin/responses')).status, 401);
  assert.equal((await call(env, 'POST', '/api/admin/details', { body: { ids: [id] } })).status, 401);
  assert.equal((await call(env, 'DELETE', '/api/admin/responses/' + id)).status, 401);
  for (const cookie of ['__Host-gate_sid=', '__Host-gate_sid=' + 'A'.repeat(43), '__Host-gate_sid=../../etc', 'gate_sid=' + 'A'.repeat(43), "__Host-gate_sid=' OR '1'='1"]) {
    assert.equal((await call(env, 'GET', '/api/admin/responses', { cookie })).status, 401, cookie);
  }
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 1);
});

test('login needs the right username, password and one-time code, and failures look identical', async () => {
  const env = makeEnv();
  const cases = [
    { username: 'manager', password: 'wrong', code: await otp() },
    { username: 'manager', password: PASSWORD, code: '000000' === await otp() ? '111111' : '000000' },
    { username: 'nobody', password: PASSWORD, code: await otp() },
    { username: 'second', password: PASSWORD, code: await otp() },               // another admin's password
    { username: 'manager', password: PASSWORD, code: await otp(TOTP_BYTES_2) },   // another admin's code
    { username: '', password: '', code: '' },
    { username: { $ne: null }, password: { $ne: null }, code: { $ne: null } },
    { username: "manager' --", password: PASSWORD, code: await otp() },
  ];
  let i = 0;
  for (const body of cases) {
    const r = await call(env, 'POST', '/api/admin/login', { body, ip: '192.0.2.' + (++i) });
    assert.equal(r.status, 401, JSON.stringify(body));
    assert.deepEqual(r.data, { ok: false, error: 'credentials' });
    assert.equal(r.headers.get('Set-Cookie'), null);
  }
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM sessions').get().n, 0);
});

test('successful login sets a hardened cookie; only a hash of the token is stored', async () => {
  const env = makeEnv();
  const s = await login(env);
  assert.equal(s.status, 200); assert.deepEqual(s.data, { ok: true, user: 'manager', role: 'admin', mustChange: false });
  assert.match(s.setCookie, /^__Host-gate_sid=[A-Za-z0-9_-]{43}; /);
  for (const attr of ['Path=/', 'HttpOnly', 'Secure', 'SameSite=Strict', 'Max-Age=28800']) assert.ok(s.setCookie.includes(attr), attr);
  assert.ok(!/Domain=/i.test(s.setCookie));
  const token = s.cookie.split('=')[1];
  const row = env.DB.raw.prepare('SELECT * FROM sessions').get();
  assert.equal(row.id_hash, await sha256Hex(token));
  assert.ok(!JSON.stringify(row).includes(token));
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s.cookie })).data.user, 'manager');
});

test('on localhost the cookie works without https (development only)', async () => {
  const env = makeEnv();
  const r = await call(env, 'POST', '/api/admin/login', { base: 'http://localhost:8787', origin: 'http://localhost:8787', body: { username: 'manager', password: PASSWORD, code: await otp() } });
  assert.equal(r.status, 200);
  assert.match(r.headers.get('Set-Cookie'), /^gate_sid=/);
  assert.ok(!/Secure/.test(r.headers.get('Set-Cookie')));
});

test('a one-time code cannot be used twice', async () => {
  const env = makeEnv();
  const code = await otp();
  const first = await call(env, 'POST', '/api/admin/login', { body: { username: 'manager', password: PASSWORD, code } });
  assert.equal(first.status, 200);
  const replay = await call(env, 'POST', '/api/admin/login', { body: { username: 'manager', password: PASSWORD, code }, ip: '192.0.2.50' });
  assert.equal(replay.status, 401, 'same code, even with the right password, from another address');
  advance(30);
  assert.equal((await login(env)).status, 200, 'the next code works');
});

test('old and future codes outside the window are refused', async () => {
  const env = makeEnv();
  assert.equal((await login(env, { code: await otp(TOTP_BYTES, -3), ip: '192.0.2.61' })).status, 401);
  assert.equal((await login(env, { code: await otp(TOTP_BYTES, 3), ip: '192.0.2.62' })).status, 401);
  assert.equal((await login(env, { code: await otp(TOTP_BYTES, -1), ip: '192.0.2.63' })).status, 200, 'one step of clock drift is tolerated');
});

test('lock-out after repeated failures for one admin from one address', async () => {
  const env = makeEnv();
  const ip = '192.0.2.70';
  for (let i = 0; i < SITE.limits.loginFailsPerUserIp; i++) assert.equal((await login(env, { password: 'wrong-' + i, ip })).status, 401);
  const locked = await login(env, { ip });
  assert.equal(locked.status, 429, 'even the right credentials are refused while locked');
  assert.ok(Number(locked.headers.get('Retry-After')) > 0);
  assert.equal((await login(env, { ip: '192.0.2.71' })).status, 200, 'the admin can still sign in from their own address');
  advance(901);
  assert.equal((await login(env, { ip })).status, 200, 'lock ends after 15 minutes');
});

test('lock-out per address across usernames, and per username across addresses', async () => {
  const env = makeEnv();
  const ip = '192.0.2.80';
  for (let i = 0; i < SITE.limits.loginFailsPerIp; i++) assert.equal((await login(env, { username: 'guess' + i, ip })).status, 401);
  assert.equal((await login(env, { ip })).status, 429);

  const env2 = makeEnv();
  for (let i = 0; i < SITE.limits.loginFailsPerUser; i++) assert.equal((await login(env2, { password: 'wrong', ip: '192.0.3.' + (i + 1) })).status, 401);
  assert.equal((await login(env2, { ip: '192.0.4.1' })).status, 429, 'a distributed guessing run is capped too');
  assert.equal((await login(env2, { username: 'second', password: 'second-admin-password-xyz', bytes: TOTP_BYTES_2, ip: '192.0.4.1' })).status, 200, 'other admins are not locked');
});

test('login is protected against cross-site requests', async () => {
  const env = makeEnv();
  const body = { username: 'manager', password: PASSWORD, code: await otp() };
  assert.equal((await call(env, 'POST', '/api/admin/login', { body, origin: 'https://evil.example' })).status, 403);
  assert.equal((await call(env, 'POST', '/api/admin/login', { body, origin: null })).status, 403, 'Origin is required');
  assert.equal((await call(env, 'POST', '/api/admin/login', { body, ajax: false })).status, 403);
  assert.equal((await call(env, 'POST', '/api/admin/login', { raw: JSON.stringify(body), type: 'text/plain' })).status, 415);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM sessions').get().n, 0);
});

test('sessions end after 30 idle minutes and after 8 hours at most', async () => {
  const env = makeEnv();
  const s = await login(env);
  advance(29 * 60);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s.cookie })).status, 200);
  advance(31 * 60);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s.cookie })).status, 401, 'idle timeout');
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM sessions').get().n, 0, 'expired session row is removed');

  const s2 = await login(env);
  for (let m = 0; m < 8 * 60 - 20; m += 20) { advance(20 * 60); assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s2.cookie })).status, 200); }
  advance(21 * 60);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s2.cookie })).status, 401, 'absolute limit, even when active');
});

test('logout ends the session on the server; the old cookie is useless', async () => {
  const env = makeEnv();
  const s = await login(env);
  const out = await call(env, 'POST', '/api/admin/logout', { body: {}, cookie: s.cookie });
  assert.equal(out.status, 200);
  assert.match(out.headers.get('Set-Cookie'), /Max-Age=0/);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s.cookie })).status, 401);
  assert.equal((await call(env, 'GET', '/api/admin/responses', { cookie: s.cookie })).status, 401);
});

test('removing an admin from the configuration ends their sessions', async () => {
  const env = makeEnv();
  const s = await login(env);
  env.ADMIN_USERS = JSON.stringify([{ u: 'second', pw: PW_HASH_2, totp: base32Encode(TOTP_BYTES_2) }]);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s.cookie })).status, 401);
});

test('the list shows what is needed and holds back the full ID number and the signature', async () => {
  const env = makeEnv();
  await call(env, 'POST', '/api/sign', { body: person() });
  await call(env, 'POST', '/api/sign', { body: person({ building: 5, apt: 1, role: 'tenant', answer: 'no', first: 'רחל', last: 'לוי', tz: '39337423', reason: 'אין לי רכב' }) });
  const s = await login(env);
  const r = await call(env, 'GET', '/api/admin/responses', { cookie: s.cookie });
  assert.equal(r.status, 200); assert.equal(r.data.total, 108); assert.deepEqual(r.data.buildings, { 1: 36, 3: 36, 5: 36 });
  assert.equal(r.data.items.length, 2);
  const mine = r.data.items.find((x) => x.apt === 12);
  assert.deepEqual({ first: mine.first, last: mine.last, phone: mine.phone, tzEnd: mine.tzEnd, role: mine.role, answer: mine.answer },
    { first: 'ישראל', last: 'ישראלי', phone: '0501234567', tzEnd: '782', role: 'owner', answer: 'yes' });
  const text = JSON.stringify(r.data);
  assert.ok(!text.includes('123456782'), 'full ID number is not in the list');
  assert.ok(!text.includes('strokes') && !text.includes('"pii"') && !text.includes('"sig"'));
});

test('full details are returned on request, and every request is written to the audit log', async () => {
  const env = makeEnv();
  await call(env, 'POST', '/api/sign', { body: person() });
  const id = env.DB.raw.prepare('SELECT id FROM responses').get().id;
  const s = await login(env);
  const d = await call(env, 'POST', '/api/admin/details', { body: { ids: [id] }, cookie: s.cookie });
  assert.equal(d.status, 200);
  assert.deepEqual(d.data.items, [{ id, tz: '123456782', strokes: sig }]);
  await call(env, 'POST', '/api/admin/details', { body: { ids: [id], purpose: 'export' }, cookie: s.cookie });
  const audit = env.DB.raw.prepare('SELECT actor, action, detail FROM audit ORDER BY id').all();
  assert.deepEqual(audit.map((a) => a.action), ['login', 'view', 'export']);
  assert.equal(audit[1].actor, 'manager'); assert.equal(audit[1].detail, '3-12-owner');
  assert.ok(!JSON.stringify(audit).includes('123456782') && !JSON.stringify(audit).includes('ישראל'), 'no personal details in the log');
});

test('details endpoint validates its input', async () => {
  const env = makeEnv();
  const s = await login(env);
  const good = '11111111-2222-3333-4444-555555555555';
  for (const ids of [undefined, 'x', [], [1], ["' OR 1=1 --"], [good, 'x'], Array(SITE.limits.detailsPerRequest + 1).fill(good), [{ id: good }]]) {
    assert.equal((await call(env, 'POST', '/api/admin/details', { body: { ids }, cookie: s.cookie })).status, 400, String(JSON.stringify(ids)).slice(0, 40));
  }
  const ok = await call(env, 'POST', '/api/admin/details', { body: { ids: Array(SITE.limits.detailsPerRequest).fill(good) }, cookie: s.cookie });
  assert.equal(ok.status, 200); assert.deepEqual(ok.data.items, []);
});

test('admin actions are protected against cross-site requests even with a valid cookie', async () => {
  const env = makeEnv();
  await call(env, 'POST', '/api/sign', { body: person() });
  const id = env.DB.raw.prepare('SELECT id FROM responses').get().id;
  const s = await login(env);
  const c = s.cookie;
  assert.equal((await call(env, 'DELETE', '/api/admin/responses/' + id, { cookie: c, origin: 'https://evil.example' })).status, 403);
  assert.equal((await call(env, 'DELETE', '/api/admin/responses/' + id, { cookie: c, origin: null })).status, 403);
  assert.equal((await call(env, 'DELETE', '/api/admin/responses/' + id, { cookie: c, ajax: false })).status, 403);
  assert.equal((await call(env, 'POST', '/api/admin/details', { cookie: c, body: { ids: [id] }, headers: { 'Sec-Fetch-Site': 'same-site' } })).status, 403);
  assert.equal((await call(env, 'GET', '/api/admin/responses', { cookie: c, ajax: false })).status, 403);
  assert.equal((await call(env, 'GET', '/api/admin/responses', { cookie: c, headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403);
  assert.equal((await call(env, 'POST', '/api/admin/logout', { cookie: c, body: {}, origin: 'https://evil.example' })).status, 403);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 1, 'nothing was deleted');
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: c })).status, 200, 'still signed in');
});

test('delete removes the record for good and is logged', async () => {
  const env = makeEnv();
  await call(env, 'POST', '/api/sign', { body: person() });
  const id = env.DB.raw.prepare('SELECT id FROM responses').get().id;
  const s = await login(env);
  assert.equal((await call(env, 'DELETE', '/api/admin/responses/not-a-uuid', { cookie: s.cookie })).status, 404);
  assert.equal((await call(env, 'DELETE', '/api/admin/responses/11111111-2222-3333-4444-555555555555', { cookie: s.cookie })).status, 404);
  assert.equal((await call(env, 'GET', '/api/admin/responses/' + id, { cookie: s.cookie })).status, 405);
  assert.equal((await call(env, 'DELETE', '/api/admin/responses/' + id, { cookie: s.cookie })).status, 200);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 0);
  assert.equal((await call(env, 'DELETE', '/api/admin/responses/' + id, { cookie: s.cookie })).status, 404);
  assert.equal(env.DB.raw.prepare("SELECT detail FROM audit WHERE action='delete'").get().detail, '3-12-owner');
  assert.equal((await call(env, 'POST', '/api/sign', { body: person() })).status, 200, 'the apartment can sign again after a deletion');
});

test('a row whose ciphertext was tampered with is flagged, not trusted, and does not break the list', async () => {
  const env = makeEnv();
  await call(env, 'POST', '/api/sign', { body: person() });
  await call(env, 'POST', '/api/sign', { body: person({ apt: 13, tz: '39337423' }) });
  // an attacker with database access swaps the encrypted details between two rows
  const rows = env.DB.raw.prepare('SELECT id, pii FROM responses ORDER BY apt').all();
  env.DB.raw.prepare('UPDATE responses SET pii = ? WHERE id = ?').run(rows[1].pii, rows[0].id);
  const s = await login(env);
  const r = await call(env, 'GET', '/api/admin/responses', { cookie: s.cookie });
  assert.equal(r.status, 200);
  const swapped = r.data.items.find((x) => x.id === rows[0].id), intact = r.data.items.find((x) => x.id === rows[1].id);
  assert.equal(swapped.damaged, true); assert.equal(swapped.first, '');
  assert.equal(intact.damaged, false);
});

test('unknown routes and methods', async () => {
  const env = makeEnv();
  assert.equal((await call(env, 'GET', '/api/')).status, 404);
  assert.equal((await call(env, 'GET', '/api/admin')).status, 404);
  assert.equal((await call(env, 'GET', '/api/admin/audit')).status, 404);
  assert.equal((await call(env, 'POST', '/api/config', { body: {} })).status, 405);
  assert.equal((await call(env, 'DELETE', '/')).status, 405);
  assert.equal((await call(env, 'GET', '/api/admin/login')).status, 405);
});
