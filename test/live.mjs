// Smoke test against a running copy of the site (the real Workers runtime and a real D1 database).
//   1. npm run dev            (in another terminal)
//   2. TEST_USER=... TEST_PASS=... node test/live.mjs [http://localhost:8787]
// On a fresh database the test connects the "authenticator app" itself (first sign-in). If the
// account already has one connected, pass its secret as TEST_TOTP.
import assert from 'node:assert/strict';
import { base32Decode, totpAt } from '../src/totp.js';

const BASE = process.argv[2] || 'http://localhost:8787';
const { TEST_USER, TEST_PASS } = process.env;
let TEST_TOTP = process.env.TEST_TOTP || '';
assert.ok(TEST_USER && TEST_PASS, 'set TEST_USER and TEST_PASS');

let passed = 0;
const check = (name, cond, extra = '') => { assert.ok(cond, `${name} ${extra}`); passed++; console.log('  ok  ' + name); };
const code = (shift = 0) => totpAt(base32Decode(TEST_TOTP), Math.floor(Date.now() / 30000) + shift);

async function call(method, path, o = {}) {
  const headers = { ...(o.headers || {}) };
  if (o.ajax !== false) headers['X-Requested-With'] = 'gate';
  if (method !== 'GET' && o.origin !== null) headers.Origin = o.origin || BASE;
  if (o.cookie) headers.Cookie = o.cookie;
  if (o.ip) headers['CF-Connecting-IP'] = o.ip;
  let body;
  if (o.body !== undefined) { body = JSON.stringify(o.body); headers['Content-Type'] = 'application/json'; }
  const res = await fetch(BASE + path, { method, headers, body, redirect: 'manual' });
  const text = await res.text();
  let data = text; try { data = JSON.parse(text); } catch { /* not JSON */ }
  return { status: res.status, headers: res.headers, data, text };
}

const sig = [[100, 500, 300, 420, 500, 560, 700, 430, 900, 520], [200, 600, 400, 640, 600, 600]];
const person = (patch = {}) => ({ building: 1, apt: 31, first: 'בדיקה', last: 'חיה', phone: '0501234567', tz: '123456782', role: 'owner', answer: 'yes', strokes: sig, consent: true, ...patch });

console.log(`Testing ${BASE}`);

// --- pages and files ---
for (const [path, type] of [['/', 'text/html'], ['/admin', 'text/html'], ['/assets/site.css', 'text/css'], ['/assets/sign.js', 'javascript'], ['/assets/admin.js', 'javascript'],
  ['/assets/fonts/assistant-hebrew-wght-normal.woff2', 'font/woff2'], ['/favicon.svg', 'image/svg+xml'], ['/robots.txt', 'text/plain']]) {
  const r = await call('GET', path, { ajax: false });
  check(`GET ${path} is served as ${type}`, r.status === 200 && (r.headers.get('content-type') || '').includes(type), `(${r.status} ${r.headers.get('content-type')})`);
  check(`GET ${path} has the security headers`, /default-src 'none'/.test(r.headers.get('content-security-policy') || '') && r.headers.get('x-content-type-options') === 'nosniff' && r.headers.get('x-frame-options') === 'DENY');
}
check('admin page is not cached', (await call('GET', '/admin', { ajax: false })).headers.get('cache-control') === 'no-store');
check('fonts are cached', /max-age=2592000/.test((await call('GET', '/assets/fonts/assistant-hebrew-wght-normal.woff2', { ajax: false })).headers.get('cache-control')));

for (const path of ['/.dev.vars', '/.secrets.json', '/wrangler.jsonc', '/package.json', '/src/index.js', '/src/config.js', '/src/schema.js', '/src/admins.js', '/scripts/new-admin-password.mjs',
  '/.git/config', '/.wrangler/state', '/node_modules/wrangler/package.json', '/assets/../../.dev.vars', '/assets/%2e%2e/%2e%2e/.dev.vars', '/..%2f.dev.vars', '/assets/..%5c..%5c.dev.vars', '/test/live.mjs']) {
  const r = await call('GET', path, { ajax: false });
  check(`GET ${path} is not exposed`, (r.status === 404 || r.status === 400 || r.status === 307 || r.status === 308) && !/DATA_KEY|ADMIN_USERS|pbkdf2/.test(r.text), `(${r.status})`);
}
const index = (await call('GET', '/', { ajax: false })).text;
check('pages contain no inline script or style and no third-party address',
  !/<script(?![^>]*\bsrc=)[^>]*>/i.test(index) && !/<style/i.test(index) && !/\sstyle=/i.test(index) && !/\son[a-z]+=/i.test(index) && !/https?:\/\//i.test(index.replace(/http:\/\/www\.w3\.org[^"]*/g, '')));
const adminHtml = (await call('GET', '/admin', { ajax: false })).text;
check('admin page contains no inline script or style', !/<script(?![^>]*\bsrc=)[^>]*>/i.test(adminHtml) && !/<style/i.test(adminHtml) && !/\sstyle=/i.test(adminHtml) && !/\son[a-z]+=/i.test(adminHtml));

// --- residents ---
const cfg = await call('GET', '/api/config');
check('config', cfg.status === 200 && cfg.data.buildings['3'] === 36);
const ip = '198.18.' + Math.floor(Math.random() * 250) + '.' + Math.floor(Math.random() * 250);
const s1 = await call('POST', '/api/sign', { body: person(), ip });
check('a resident can sign', s1.status === 200 && s1.data.ok === true, JSON.stringify(s1.data));
const s2 = await call('POST', '/api/sign', { body: person({ first: 'אחר' }), ip });
check('second answer for the same apartment and role is refused', s2.status === 409 && s2.data.errors.apt === 'duplicate', JSON.stringify(s2.data));
const xss = `<img src=x onerror="window.__xss=1"> '); DROP TABLE responses;--`;
const s3 = await call('POST', '/api/sign', { body: person({ role: 'tenant', answer: 'no', reason: xss, ownerName: 'בעל הבית' }), ip });
check('tenant of the same apartment can answer', s3.status === 200, JSON.stringify(s3.data));
check('invalid input is refused', (await call('POST', '/api/sign', { body: person({ apt: 77 }), ip })).status === 400);
check('foreign origin is refused', (await call('POST', '/api/sign', { body: person({ apt: 2 }), ip, origin: 'https://evil.example' })).status === 403);
check('oversized body is refused', (await call('POST', '/api/sign', { body: person({ apt: 2, reason: 'x'.repeat(70000) }), ip })).status === 413);

// --- admin ---
check('anonymous list is refused', (await call('GET', '/api/admin/responses')).status === 401);
const lip = '198.19.' + Math.floor(Math.random() * 250) + '.' + Math.floor(Math.random() * 250);
const health = await call('GET', '/api/health');
check('the site reports that its database and key are ready', health.status === 200 && health.data.ok === true, JSON.stringify(health.data));
if (!TEST_TOTP) {
  const noPw = await call('POST', '/api/admin/login', { body: { username: TEST_USER, password: 'nope', code: '' }, ip: lip });
  check('first sign-in: a wrong password gets nothing', noPw.status === 401 && noPw.data.enroll === undefined);
  const en = await call('POST', '/api/admin/login', { body: { username: TEST_USER, password: TEST_PASS, code: '' }, ip: lip });
  check('first sign-in: the right password hands out the authenticator secret', en.status === 200 && en.data.ok === false && /^[A-Z2-7]{32}$/.test(en.data.enroll.secret), JSON.stringify(en.data));
  check('first sign-in: no session before a code is confirmed', !en.headers.get('set-cookie'));
  TEST_TOTP = en.data.enroll.secret;
}
check('wrong password is refused', (await call('POST', '/api/admin/login', { body: { username: TEST_USER, password: 'nope', code: await code() }, ip: lip })).status === 401);
const li = await call('POST', '/api/admin/login', { body: { username: TEST_USER, password: TEST_PASS, code: await code() }, ip: lip });
check('login with password and one-time code', li.status === 200, JSON.stringify(li.data));
const setCookie = li.headers.get('set-cookie') || '';
check('session cookie is HttpOnly and SameSite=Strict', /HttpOnly/.test(setCookie) && /SameSite=Strict/.test(setCookie) && /Path=\//.test(setCookie));
const cookie = setCookie.split(';')[0];
const reuse = await call('POST', '/api/admin/login', { body: { username: TEST_USER, password: TEST_PASS, code: await code() }, ip: lip });
check('the same code cannot be reused, and the secret is not shown again', reuse.status === 401 && reuse.data.enroll === undefined);
const noCode = await call('POST', '/api/admin/login', { body: { username: TEST_USER, password: TEST_PASS, code: '' }, ip: lip });
check('once connected, the password alone gets nothing', noCode.status === 401 && noCode.data.enroll === undefined);

const list = await call('GET', '/api/admin/responses', { cookie });
check('list is returned to the admin', list.status === 200 && list.data.items.length >= 2);
const mine = list.data.items.find((x) => x.building === 1 && x.apt === 31 && x.role === 'owner');
const tenant = list.data.items.find((x) => x.building === 1 && x.apt === 31 && x.role === 'tenant');
check('details decrypt correctly', mine && mine.first === 'בדיקה' && mine.tzEnd === '782' && tenant.reason === xss);
check('list holds back the full ID number', !JSON.stringify(list.data).includes('123456782'));
const det = await call('POST', '/api/admin/details', { body: { ids: [mine.id] }, cookie });
check('full details on request', det.status === 200 && det.data.items[0].tz === '123456782' && JSON.stringify(det.data.items[0].strokes) === JSON.stringify(sig));
check('cross-site delete is refused', (await call('DELETE', '/api/admin/responses/' + mine.id, { cookie, origin: 'https://evil.example' })).status === 403);
check('delete', (await call('DELETE', '/api/admin/responses/' + mine.id, { cookie })).status === 200);
check('delete (tenant)', (await call('DELETE', '/api/admin/responses/' + tenant.id, { cookie })).status === 200);
check('deleted record is gone', (await call('DELETE', '/api/admin/responses/' + mine.id, { cookie })).status === 404);
check('logout', (await call('POST', '/api/admin/logout', { body: {}, cookie })).status === 200);
check('old cookie no longer works', (await call('GET', '/api/admin/responses', { cookie })).status === 401);

console.log(`\n${passed} checks passed.`);
