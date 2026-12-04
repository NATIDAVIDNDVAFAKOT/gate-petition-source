// The parts that let the site set itself up with no manual steps: the tables are created on
// first use, the encryption key is created in the vault database, and an admin connects the
// authenticator app at the first sign-in.
import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../../src/index.js';
import { ADMINS } from '../../src/admins.js';
import { hashPassword, verifyPassword } from '../../src/crypto.js';
import { base32Decode, totpAt } from '../../src/totp.js';
import { makeD1 } from './d1-shim.mjs';

const ORIGIN = 'https://gate.example';
const PASSWORD = 'Setup-Test-Password-123456';
const PW_HASH = await hashPassword(PASSWORD);

let clock = 1_900_000_000_000;
const realNow = Date.now;
test.before(() => { Date.now = () => clock; });
test.after(() => { Date.now = realNow; });
const advance = (seconds) => { clock += seconds * 1000; };
const codeFor = (secretB32, shift = 0) => totpAt(base32Decode(secretB32), Math.floor(clock / 30000) + shift);

const ASSETS = { fetch: async () => new Response('<!DOCTYPE html><title>x</title>', { headers: { 'Content-Type': 'text/html' } }) };

// A deployment with no secrets at all: an empty data database and an empty vault database.
function bareEnv(extra = {}) {
  return {
    DB: makeD1({ empty: true }), VAULT: makeD1({ empty: true }), ASSETS,
    ADMIN_USERS: JSON.stringify([{ u: 'admin', pw: PW_HASH }]),
    ...extra,
  };
}

async function call(env, method, path, o = {}) {
  const headers = { 'X-Requested-With': 'gate', 'CF-Connecting-IP': o.ip || '203.0.113.77' };
  if (method !== 'GET') headers['Origin'] = ORIGIN;
  if (o.cookie) headers['Cookie'] = o.cookie;
  let body;
  if (o.body !== undefined) { body = JSON.stringify(o.body); headers['Content-Type'] = 'application/json'; }
  const res = await worker.fetch(new Request(ORIGIN + path, { method, headers, body }), env, {});
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, headers: res.headers, data, cookie: (res.headers.get('Set-Cookie') || '').split(';')[0] };
}
const login = (env, body, ip) => call(env, 'POST', '/api/admin/login', { body: { username: 'admin', password: PASSWORD, code: '', ...body }, ip });

const sig = [[100, 500, 300, 420, 500, 560, 700, 430, 900, 520], [200, 600, 400, 640, 600, 600]];
const person = (patch = {}) => ({
  building: 1, apt: 7, first: 'ישראל', last: 'ישראלי', phone: '050-1234567', tz: '123456782',
  role: 'owner', answer: 'yes', strokes: sig, consent: true, ...patch,
});
const tables = (d1) => d1.raw.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((r) => r.name);

test('the tables are created on the first request, and the public config needs no database', async () => {
  const env = bareEnv();
  assert.equal((await call(env, 'GET', '/api/config')).status, 200);
  assert.deepEqual(tables(env.DB), [], 'reading the config does not touch the database');
  const h = await call(env, 'GET', '/api/health');
  assert.equal(h.status, 200); assert.equal(h.data.ok, true);
  assert.deepEqual(Object.keys(h.data).sort(), ['ok', 'since', 'v']);
  assert.equal(h.data.since, Math.floor(clock / 1000), 'the moment the key was created');
  advance(500);
  const later = await call({ ...env, DB: { ...env.DB }, VAULT: { ...env.VAULT } }, 'GET', '/api/health');
  assert.equal(later.data.since, h.data.since, 'and it never moves, also for a fresh instance');
  for (const t of ['responses', 'sessions', 'rate', 'totp_used', 'admin_totp', 'audit']) assert.ok(tables(env.DB).includes(t), t);
  assert.deepEqual(tables(env.VAULT), ['vault']);
});

test('a signature can be sent to a brand-new deployment and read back by the admin', async () => {
  const env = bareEnv();
  const s = await call(env, 'POST', '/api/sign', { body: person() });
  assert.equal(s.status, 200, JSON.stringify(s.data));
  const row = env.DB.raw.prepare('SELECT pii, sig FROM responses').get();
  assert.ok(!row.pii.includes('ישראל') && !row.pii.includes('123456782'), 'personal details are not stored in the clear');
  const first = await login(env);
  const l = await login(env, { code: await codeFor(first.data.enroll.secret) });
  assert.equal(l.status, 200);
  const list = await call(env, 'GET', '/api/admin/responses', { cookie: l.cookie });
  assert.equal(list.data.items.length, 1);
  assert.equal(list.data.items[0].first, 'ישראל'); assert.equal(list.data.items[0].damaged, false);
});

test('the encryption key is created once and then reused by every instance of the Worker', async () => {
  const env = bareEnv();
  await call(env, 'POST', '/api/sign', { body: person() });
  const key1 = env.VAULT.raw.prepare('SELECT data_key FROM vault').all();
  assert.equal(key1.length, 1);
  assert.equal(Buffer.from(key1[0].data_key, 'base64').length, 32);
  // A fresh instance has nothing in memory: same databases, new binding objects.
  const env2 = { ...env, DB: { ...env.DB }, VAULT: { ...env.VAULT } };
  const first = await login(env2);
  const l = await login(env2, { code: await codeFor(first.data.enroll.secret) });
  const list = await call(env2, 'GET', '/api/admin/responses', { cookie: l.cookie });
  assert.equal(list.data.items[0].damaged, false, 'the second instance decrypts what the first one stored');
  assert.deepEqual(env.VAULT.raw.prepare('SELECT data_key FROM vault').all(), key1, 'the key was not replaced');
});

test('two instances starting at the same moment end up with the same key', async () => {
  const base = bareEnv();
  const a = { ...base, DB: { ...base.DB }, VAULT: { ...base.VAULT } };
  const b = { ...base, DB: { ...base.DB }, VAULT: { ...base.VAULT } };
  const [ra, rb] = await Promise.all([
    call(a, 'POST', '/api/sign', { body: person({ apt: 1 }) }), call(b, 'POST', '/api/sign', { body: person({ apt: 2 }) })]);
  assert.equal(ra.status, 200); assert.equal(rb.status, 200);
  assert.equal(base.VAULT.raw.prepare('SELECT COUNT(*) AS n FROM vault').get().n, 1);
  const first = await login(base);
  const l = await login(base, { code: await codeFor(first.data.enroll.secret) });
  const list = await call(base, 'GET', '/api/admin/responses', { cookie: l.cookie });
  assert.equal(list.data.items.length, 2);
  assert.ok(list.data.items.every((i) => i.damaged === false), 'both rows are readable with the one key');
});

test('a missing key is never silently replaced once responses exist', async () => {
  const env = bareEnv();
  await call(env, 'POST', '/api/sign', { body: person() });
  const env2 = { ...env, DB: { ...env.DB }, VAULT: makeD1({ empty: true }) }; // the vault was lost
  const r = await call(env2, 'POST', '/api/sign', { body: person({ apt: 9 }) });
  assert.equal(r.status, 503); assert.equal(r.data.error, 'not_configured');
  assert.equal(env2.VAULT.raw.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE name = 'vault'").get().n, 1);
  assert.equal(env2.VAULT.raw.prepare('SELECT COUNT(*) AS n FROM vault').get().n, 0, 'no new key was written');
  assert.equal((await call(env2, 'GET', '/api/health')).status, 503);
});

test('with neither a key secret nor a vault the site reports that it is not set up', async () => {
  const env = bareEnv({ VAULT: undefined });
  assert.equal((await call(env, 'POST', '/api/sign', { body: person() })).status, 503);
  assert.equal((await call(env, 'GET', '/api/health')).status, 503);
  assert.equal((await call({ ASSETS }, 'GET', '/api/health')).status, 503);
});

test('first sign-in: the right password alone hands out the authenticator secret, and no session', async () => {
  const env = bareEnv();
  const r = await login(env);
  assert.equal(r.status, 200); assert.equal(r.data.ok, false);
  assert.match(r.data.enroll.secret, /^[A-Z2-7]{32}$/);
  assert.ok(r.data.enroll.uri.startsWith('otpauth://totp/'));
  assert.ok(r.data.enroll.uri.includes('secret=' + r.data.enroll.secret));
  assert.equal(r.headers.get('Set-Cookie'), null);
  const again = await login(env);
  assert.equal(again.data.enroll.secret, r.data.enroll.secret, 'the same secret until it is confirmed');
  const stored = env.DB.raw.prepare('SELECT secret, confirmed_at FROM admin_totp').get();
  assert.ok(!stored.secret.includes(r.data.enroll.secret), 'the secret is stored encrypted');
  assert.equal(stored.confirmed_at, null);
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) AS n FROM audit WHERE action = 'login_failed'").get().n, 0);
});

test('first sign-in: a wrong password never reveals the secret or whether the account is new', async () => {
  const env = bareEnv();
  const r = await login(env, { password: 'wrong-password' });
  assert.equal(r.status, 401); assert.equal(r.data.enroll, undefined);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM admin_totp').get().n, 0);
  const unknown = await call(env, 'POST', '/api/admin/login', { body: { username: 'nobody', password: PASSWORD, code: '' } });
  assert.equal(unknown.status, 401); assert.equal(unknown.data.enroll, undefined);
});

test('first sign-in: a wrong code is refused and counted; the right code connects the app and signs in', async () => {
  const env = bareEnv();
  const { secret } = (await login(env)).data.enroll;
  const bad = await login(env, { code: '000000' === await codeFor(secret) ? '111111' : '000000' });
  assert.equal(bad.status, 401); assert.equal(bad.data.enroll.secret, secret);
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) AS n FROM audit WHERE action = 'login_failed'").get().n, 1);
  assert.equal(env.DB.raw.prepare('SELECT confirmed_at FROM admin_totp').get().confirmed_at, null);

  const good = await login(env, { code: await codeFor(secret) });
  assert.equal(good.status, 200); assert.equal(good.data.ok, true); assert.equal(good.data.user, 'admin');
  assert.match(good.headers.get('Set-Cookie'), /__Host-gate_sid=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; SameSite=Strict; Max-Age=\d+; Secure/);
  assert.ok(env.DB.raw.prepare('SELECT confirmed_at FROM admin_totp').get().confirmed_at > 0);
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) AS n FROM audit WHERE action = 'totp_enrolled'").get().n, 1);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: good.cookie })).status, 200);
});

test('once the app is connected the secret is never shown again and a code is always required', async () => {
  const env = bareEnv();
  const { secret } = (await login(env)).data.enroll;
  assert.equal((await login(env, { code: await codeFor(secret) })).status, 200);
  advance(60);
  const noCode = await login(env);
  assert.equal(noCode.status, 401); assert.equal(noCode.data.enroll, undefined);
  const wrong = await login(env, { code: '12345' });
  assert.equal(wrong.status, 401); assert.equal(wrong.data.enroll, undefined);
  const code = await codeFor(secret);
  assert.equal((await login(env, { code })).status, 200);
  const replay = await login(env, { code });
  assert.equal(replay.status, 401, 'a used code is refused'); assert.equal(replay.data.enroll, undefined);
  advance(60);
  const badPw = await login(env, { password: 'wrong', code: await codeFor(secret) });
  assert.equal(badPw.status, 401);
});

test('the code that connected the app cannot be used a second time', async () => {
  const env = bareEnv();
  const { secret } = (await login(env)).data.enroll;
  const code = await codeFor(secret);
  assert.equal((await login(env, { code })).status, 200);
  assert.equal((await login(env, { code })).status, 401);
});

test('repeated wrong codes during the first sign-in are locked out like any other failed sign-in', async () => {
  const env = bareEnv();
  const { secret } = (await login(env)).data.enroll;
  const wrong = (await codeFor(secret)) === '999999' ? '888888' : '999999';
  let last;
  for (let i = 0; i < 9; i++) last = await login(env, { code: wrong });
  assert.equal(last.status, 429);
  assert.equal((await login(env, { code: await codeFor(secret) })).status, 429, 'even the right code waits out the lock');
});

test('an authenticator record that cannot be decrypted lets nobody in', async () => {
  const env = bareEnv();
  const { secret } = (await login(env)).data.enroll;
  assert.equal((await login(env, { code: await codeFor(secret) })).status, 200);
  env.DB.raw.prepare("UPDATE admin_totp SET secret = 'v1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'").run();
  advance(60);
  const r = await login(env, { code: await codeFor(secret) });
  assert.equal(r.status, 401); assert.equal(r.data.enroll, undefined);
});

test('the built-in admin list is used when no ADMIN_USERS secret is set', async () => {
  assert.ok(Array.isArray(ADMINS) && ADMINS.length >= 1);
  for (const a of ADMINS) {
    assert.match(a.u, /^[a-z0-9._-]{3,40}$/);
    assert.match(a.pw, /^pbkdf2-sha256:\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/);
    assert.equal(a.totp, undefined, 'no authenticator secret in the source code');
    assert.equal(await verifyPassword('', a.pw), false);
    assert.equal(await verifyPassword(a.u, a.pw), false);
  }
  const env = bareEnv({ ADMIN_USERS: undefined });
  const r = await call(env, 'POST', '/api/admin/login', { body: { username: ADMINS[0].u, password: 'not-the-password', code: '' } });
  assert.equal(r.status, 401, 'the account exists and refuses a wrong password');
  assert.equal(env.DB.raw.prepare("SELECT detail FROM audit WHERE action = 'login_failed'").get().detail, 'known user');
});

test('the admin list is sent in pages and every record arrives exactly once', async () => {
  const env = bareEnv();
  const total = 36 * 2 + 36 * 2 + 5; // more than two pages
  let n = 0;
  outer: for (const building of [1, 3, 5]) for (let apt = 1; apt <= 36; apt++) for (const role of ['owner', 'tenant']) {
    if (n >= total) break outer;
    const ip = `198.51.${Math.floor(n / 50)}.${n % 50 + 1}`; // spread over addresses, as real residents are
    const patch = role === 'owner' ? { building, apt } : { building, apt, role, answer: 'no' };
    const r = await call(env, 'POST', '/api/sign', { body: person(patch), ip });
    assert.equal(r.status, 200, JSON.stringify(r.data)); n++; advance(1);
  }
  const { secret } = (await login(env)).data.enroll;
  const l = await login(env, { code: await codeFor(secret) });
  const seen = new Set(); let offset = 0, pages = 0;
  for (;;) {
    const r = await call(env, 'GET', '/api/admin/responses' + (offset ? '?offset=' + offset : ''), { cookie: l.cookie });
    assert.equal(r.status, 200); pages++;
    assert.ok(r.data.items.length <= 60, 'a page holds at most 60 records');
    for (const it of r.data.items) { assert.ok(!seen.has(it.id)); seen.add(it.id); assert.equal(it.damaged, false); }
    if (r.data.next === null) break;
    assert.equal(r.data.next, offset + 60); offset = r.data.next;
  }
  assert.equal(seen.size, total); assert.equal(pages, 3);
  for (const bad of ['-1', 'abc', '1.5', '99999999', '']) {
    const r = await call(env, 'GET', '/api/admin/responses?offset=' + bad, { cookie: l.cookie });
    assert.equal(r.status, bad === '' ? 200 : 400, 'offset=' + bad);
  }
  assert.equal((await call(env, 'GET', '/api/admin/responses?offset=60')).status, 401, 'pages need a session too');
});

test('an unknown username does the same lookups as a known one and learns nothing', async () => {
  const env = bareEnv();
  const r = await call(env, 'POST', '/api/admin/login', { body: { username: 'ghost', password: PASSWORD, code: '123456' } });
  assert.equal(r.status, 401); assert.deepEqual(Object.keys(r.data).sort(), ['error', 'ok']);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM admin_totp').get().n, 0, 'no record is created for it');
});
