// Accounts of the management page: changing a password, adding and removing users, resetting a
// password or an authenticator app, and what a "viewer" may and may not do.
import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../../src/index.js';
import { hashPassword, randomPassword } from '../../src/crypto.js';
import { base32Decode, totpAt } from '../../src/totp.js';
import { makeD1 } from './d1-shim.mjs';

const ORIGIN = 'https://gate.example';
const ROOT_PW = 'Root-Account-Password-01';
const ROOT_HASH = await hashPassword(ROOT_PW);

let clock = 1_950_000_000_000;
const realNow = Date.now;
test.before(() => { Date.now = () => clock; });
test.after(() => { Date.now = realNow; });
const advance = (seconds) => { clock += seconds * 1000; };
const codeFor = (secretB32) => totpAt(base32Decode(secretB32), Math.floor(clock / 30000));

const ASSETS = { fetch: async () => new Response('<!DOCTYPE html><title>x</title>', { headers: { 'Content-Type': 'text/html' } }) };
const newEnv = () => ({ DB: makeD1({ empty: true }), VAULT: makeD1({ empty: true }), ASSETS, ADMIN_USERS: JSON.stringify([{ u: 'admin', pw: ROOT_HASH }]) });

async function call(env, method, path, o = {}) {
  const headers = { 'X-Requested-With': 'gate', 'CF-Connecting-IP': o.ip || '203.0.113.9' };
  if (method !== 'GET') headers['Origin'] = ORIGIN;
  if (o.cookie) headers['Cookie'] = o.cookie;
  let body;
  if (o.body !== undefined) { body = JSON.stringify(o.body); headers['Content-Type'] = 'application/json'; }
  const res = await worker.fetch(new Request(ORIGIN + path, { method, headers, body }), env, {});
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, cookie: (res.headers.get('Set-Cookie') || '').split(';')[0] };
}

// Signs in, connecting the "authenticator app" on the way if the account has none yet.
const secrets = new WeakMap();
async function signIn(env, username, password) {
  const known = secrets.get(env) || new Map(); secrets.set(env, known);
  advance(31); // a fresh one-time code for every sign-in
  let secret = known.get(username);
  if (!secret) {
    const first = await call(env, 'POST', '/api/admin/login', { body: { username, password, code: '' } });
    if (!first.data.enroll) return first;
    secret = first.data.enroll.secret; known.set(username, secret);
  }
  return call(env, 'POST', '/api/admin/login', { body: { username, password, code: await codeFor(secret) } });
}
const forget = (env, username) => (secrets.get(env) || new Map()).delete(username);
// A new user's first visit: sign in with the starting password, then choose their own.
async function activate(env, username, starting, own = 'own-password-of-' + username.replace(/[^a-z]/g, 'x').split('').reverse().join('')) {
  const s = await signIn(env, username, starting);
  assert.equal(s.status, 200, JSON.stringify(s.data)); assert.equal(s.data.mustChange, true);
  const r = await call(env, 'POST', '/api/admin/password', { cookie: s.cookie, body: { current: starting, next: own } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  return { ...s, password: own };
}
const users = (env, cookie, body) => call(env, 'POST', '/api/admin/users', { cookie, body });
const audit = (env, action) => env.DB.raw.prepare('SELECT actor, detail FROM audit WHERE action = ?').all(action).map((r) => ({ ...r }));

const sig = [[100, 500, 300, 420, 500, 560, 700, 430, 900, 520], [200, 600, 400, 640, 600, 600]];
const person = (patch = {}) => ({
  building: 1, apt: 7, first: 'ישראל', last: 'ישראלי', phone: '050-1234567', tz: '123456782',
  role: 'owner', answer: 'yes', strokes: sig, consent: true, ...patch,
});

test('the built-in account is an admin and sees itself in the list of users', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  assert.equal(s.status, 200); assert.equal(s.data.role, 'admin');
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s.cookie })).data.role, 'admin');
  const list = await call(env, 'GET', '/api/admin/users', { cookie: s.cookie });
  assert.deepEqual(list.data.users, [{ u: 'admin', role: 'admin', you: true, totp: 'on' }]);
  assert.equal((await call(env, 'GET', '/api/admin/users')).status, 401);
});

test('changing a password: the old one stops working, the new one works, the hash is not stored in the clear', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const other = await signIn(env, 'admin', ROOT_PW); // a second device
  const next = 'my-own-new-passphrase';
  const r = await call(env, 'POST', '/api/admin/password', { cookie: s.cookie, body: { current: ROOT_PW, next } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const row = env.DB.raw.prepare('SELECT * FROM admins').get();
  assert.equal(row.username, 'admin'); assert.equal(row.role, 'admin'); assert.equal(row.active, 1);
  assert.ok(!row.pw.includes('pbkdf2') && !row.pw.includes(next), 'the hash is encrypted at rest');
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s.cookie })).status, 200, 'this device stays signed in');
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: other.cookie })).status, 401, 'other devices are signed out');
  assert.equal((await signIn(env, 'admin', ROOT_PW)).status, 401, 'the built-in password no longer works');
  const again = await signIn(env, 'admin', next);
  assert.equal(again.status, 200); assert.equal(again.data.role, 'admin');
  assert.deepEqual(audit(env, 'password_changed'), [{ actor: 'admin', detail: null }]);
});

test('changing a password needs the current one, and wrong tries are counted like failed sign-ins', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const pw = (current, next) => call(env, 'POST', '/api/admin/password', { cookie: s.cookie, body: { current, next } });
  const bad = await pw('not-my-password', 'a-perfectly-fine-password');
  assert.equal(bad.status, 403); assert.equal(bad.data.error, 'password');
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM admins').get().n, 0);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s.cookie })).status, 200, 'a wrong password does not end the session');
  for (let i = 0; i < 7; i++) await pw('not-my-password', 'a-perfectly-fine-password');
  const locked = await pw(ROOT_PW, 'a-perfectly-fine-password');
  assert.equal(locked.status, 429, 'after 8 wrong tries even the right password waits');
  assert.equal(audit(env, 'password_check_failed').length, 8);
  assert.equal((await call(env, 'POST', '/api/admin/password', { body: { current: ROOT_PW, next: 'a-perfectly-fine-password' } })).status, 401);
});

test('weak passwords are refused', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const pw = (next) => call(env, 'POST', '/api/admin/password', { cookie: s.cookie, body: { current: ROOT_PW, next } });
  for (const weak of ['short1!', '1234567', '12345678', '1234567890123', '87654321', '98765432', '11111111', '12121212', '11223344', '12341234',
    'aaaaaaaaaaaaaa', 'abababababab', 'abcabcabc', 'Password123', 'password', 'my-admin-secret', 'qwertyuiop', 'Qwerty2026!', 'abcdefgh', 'asdfghjk1',
    'welcome2026', '', 'x'.repeat(201), 12345678901]) {
    const r = await pw(weak);
    assert.equal(r.status, 400, String(weak)); assert.equal(r.data.error, 'weak', String(weak));
  }
  const same = await pw(ROOT_PW);
  assert.equal(same.status, 400); assert.equal(same.data.error, 'same');
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM admins').get().n, 0);
  for (const fine of ['83920175', 'kelev-gadol', 'סיסמה-בעברית-זה-בסדר']) {
    const r = await call(env, 'POST', '/api/admin/password', { cookie: s.cookie, body: { current: fine === '83920175' ? ROOT_PW : (fine === 'kelev-gadol' ? '83920175' : 'kelev-gadol'), next: fine } });
    assert.equal(r.status, 200, fine + ' ' + JSON.stringify(r.data));
  }
});

test('adding a user: a one-time password is returned, and the user connects an app at first sign-in', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const r = await users(env, s.cookie, { action: 'add', username: 'Dana.Levi', role: 'viewer', password: ROOT_PW });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.username, 'dana.levi'); assert.equal(r.data.role, 'viewer');
  assert.match(r.data.password, /^[A-HJ-NP-Za-km-z2-9]{16}$/);
  assert.deepEqual(audit(env, 'user_added'), [{ actor: 'admin', detail: 'dana.levi (viewer)' }]);
  const list = (await call(env, 'GET', '/api/admin/users', { cookie: s.cookie })).data.users;
  assert.deepEqual(list, [{ u: 'admin', role: 'admin', you: true, totp: 'on' }, { u: 'dana.levi', role: 'viewer', you: false, totp: 'off' }]);

  const first = await call(env, 'POST', '/api/admin/login', { body: { username: 'dana.levi', password: r.data.password, code: '' } });
  assert.equal(first.status, 200); assert.match(first.data.enroll.secret, /^[A-Z2-7]{32}$/);
  const d = await signIn(env, 'dana.levi', r.data.password);
  assert.equal(d.status, 200); assert.equal(d.data.role, 'viewer'); assert.equal(d.data.mustChange, true);
  const after = (await call(env, 'GET', '/api/admin/users', { cookie: s.cookie })).data.users;
  assert.equal(after[1].totp, 'on');
  const dup = await users(env, s.cookie, { action: 'add', username: 'dana.levi', role: 'admin', password: ROOT_PW });
  assert.equal(dup.status, 409); assert.equal(dup.data.error, 'exists');
  const root = await users(env, s.cookie, { action: 'add', username: 'admin', role: 'viewer', password: ROOT_PW });
  assert.equal(root.status, 409, 'a built-in name is taken too');
});

test('every change to the users needs the admin\'s own password and a valid request', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const noPw = await users(env, s.cookie, { action: 'add', username: 'newuser', role: 'viewer' });
  assert.equal(noPw.status, 403); assert.equal(noPw.data.error, 'password');
  const badPw = await users(env, s.cookie, { action: 'add', username: 'newuser', role: 'viewer', password: 'guess' });
  assert.equal(badPw.status, 403);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM admins').get().n, 0);
  for (const name of ['ab', 'a', 'עברית', '', 'x;drop', 'semi;colon', 'slash/name', 7]) {
    const r = await users(env, s.cookie, { action: 'add', username: name, role: 'viewer', password: ROOT_PW });
    assert.equal(r.status, 400, String(name)); assert.equal(r.data.error, 'username', String(name));
  }
  assert.equal((await users(env, s.cookie, { action: 'add', username: 'newuser', role: 'owner', password: ROOT_PW })).status, 400);
  assert.equal((await users(env, s.cookie, { action: 'promote', username: 'newuser', password: ROOT_PW })).status, 400);
  assert.equal((await users(env, s.cookie, { action: 'remove', username: 'nobody', password: ROOT_PW })).status, 404);
  assert.equal((await users(env, undefined, { action: 'add', username: 'newuser', role: 'viewer', password: ROOT_PW })).status, 401);
  const noOrigin = await worker.fetch(new Request(ORIGIN + '/api/admin/users', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: s.cookie, Origin: 'https://evil.example', 'X-Requested-With': 'gate' },
    body: JSON.stringify({ action: 'add', username: 'newuser', role: 'admin', password: ROOT_PW }) }), env, {});
  assert.equal(noOrigin.status, 403, 'not from another site');
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM admins').get().n, 0);
});

test('a viewer sees the responses but cannot delete, manage users, or learn who the users are', async () => {
  const env = newEnv();
  await call(env, 'POST', '/api/sign', { body: person() });
  const s = await signIn(env, 'admin', ROOT_PW);
  const add = await users(env, s.cookie, { action: 'add', username: 'viewer1', role: 'viewer', password: ROOT_PW });
  const v = await activate(env, 'viewer1', add.data.password);
  const list = await call(env, 'GET', '/api/admin/responses', { cookie: v.cookie });
  assert.equal(list.status, 200); assert.equal(list.data.role, 'viewer'); assert.equal(list.data.items.length, 1);
  const id = list.data.items[0].id;
  const det = await call(env, 'POST', '/api/admin/details', { cookie: v.cookie, body: { ids: [id] } });
  assert.equal(det.status, 200); assert.equal(det.data.items[0].tz, '123456782');
  const del = await call(env, 'DELETE', '/api/admin/responses/' + id, { cookie: v.cookie });
  assert.equal(del.status, 403); assert.equal(del.data.error, 'forbidden');
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM responses').get().n, 1);
  assert.equal((await call(env, 'GET', '/api/admin/users', { cookie: v.cookie })).status, 403);
  for (const action of ['add', 'remove', 'reset-password', 'reset-totp']) {
    const r = await users(env, v.cookie, { action, username: action === 'add' ? 'friend' : 'admin', role: 'admin', password: v.password });
    assert.equal(r.status, 403, action); assert.equal(r.data.error, 'forbidden', action);
  }
  // A viewer may change their own password, and stays a viewer.
  const own = await call(env, 'POST', '/api/admin/password', { cookie: v.cookie, body: { current: v.password, next: 'another-chosen-password' } });
  assert.equal(own.status, 200);
  const later = await signIn(env, 'viewer1', 'another-chosen-password');
  assert.equal(later.data.role, 'viewer'); assert.equal(later.data.mustChange, false);
  assert.equal((await call(env, 'DELETE', '/api/admin/responses/' + id, { cookie: s.cookie })).status, 200, 'the admin can delete');
});

test('removing a user ends their sessions at once and they cannot sign in again', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const add = await users(env, s.cookie, { action: 'add', username: 'helper', role: 'admin', password: ROOT_PW });
  const hs = await activate(env, 'helper', add.data.password);
  assert.equal((await call(env, 'GET', '/api/admin/users', { cookie: hs.cookie })).status, 200);
  const self = await users(env, s.cookie, { action: 'remove', username: 'admin', password: ROOT_PW });
  assert.equal(self.status, 400); assert.equal(self.data.error, 'self');
  const r = await users(env, s.cookie, { action: 'remove', username: 'helper', password: ROOT_PW });
  assert.equal(r.status, 200);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: hs.cookie })).status, 401);
  assert.equal((await signIn(env, 'helper', hs.password)).status, 401);
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) AS n FROM admin_totp WHERE username = 'helper'").get().n, 0);
  assert.deepEqual((await call(env, 'GET', '/api/admin/users', { cookie: s.cookie })).data.users.map((u) => u.u), ['admin']);
  assert.deepEqual(audit(env, 'user_removed'), [{ actor: 'admin', detail: 'helper' }]);
  // The name can be given out again: new password, new app, as a brand-new account.
  forget(env, 'helper');
  const back = await users(env, s.cookie, { action: 'add', username: 'helper', role: 'viewer', password: ROOT_PW });
  assert.equal(back.status, 200); assert.notEqual(back.data.password, add.data.password);
  assert.equal((await call(env, 'POST', '/api/admin/login', { body: { username: 'helper', password: hs.password, code: '' } })).status, 401);
  assert.equal((await signIn(env, 'helper', back.data.password)).data.role, 'viewer');
});

test('another admin can remove the built-in account, and it stays removed', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const add = await users(env, s.cookie, { action: 'add', username: 'netivot', role: 'admin', password: ROOT_PW });
  const n = await activate(env, 'netivot', add.data.password);
  const r = await users(env, n.cookie, { action: 'remove', username: 'admin', password: n.password });
  assert.equal(r.status, 200);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: s.cookie })).status, 401, 'its session ended');
  assert.equal((await signIn(env, 'admin', ROOT_PW)).status, 401, 'the built-in password is dead');
  // A fresh instance of the Worker reads the same answer from the database.
  const env2 = { ...env, DB: { ...env.DB }, VAULT: { ...env.VAULT } };
  assert.equal((await call(env2, 'POST', '/api/admin/login', { body: { username: 'admin', password: ROOT_PW, code: '' } })).status, 401);
  assert.deepEqual((await call(env, 'GET', '/api/admin/users', { cookie: n.cookie })).data.users, [{ u: 'netivot', role: 'admin', you: true, totp: 'on' }]);
});

test('resetting a password gives a new one-time password and keeps the user\'s app', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const add = await users(env, s.cookie, { action: 'add', username: 'forgetful', role: 'viewer', password: ROOT_PW });
  const fs = await activate(env, 'forgetful', add.data.password);
  const r = await users(env, s.cookie, { action: 'reset-password', username: 'forgetful', password: ROOT_PW });
  assert.equal(r.status, 200); assert.match(r.data.password, /^[A-HJ-NP-Za-km-z2-9]{16}$/); assert.notEqual(r.data.password, add.data.password);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: fs.cookie })).status, 401);
  assert.equal((await signIn(env, 'forgetful', fs.password)).status, 401, 'the forgotten password is dead');
  const again = await signIn(env, 'forgetful', r.data.password); // same authenticator secret as before
  assert.equal(again.status, 200); assert.equal(again.data.role, 'viewer');
  assert.equal(again.data.mustChange, true, 'a password set by an admin has to be replaced again');
  assert.equal((await users(env, s.cookie, { action: 'reset-password', username: 'admin', password: ROOT_PW })).data.error, 'self');
  assert.deepEqual(audit(env, 'password_reset'), [{ actor: 'admin', detail: 'forgetful' }]);
});

test('resetting an authenticator app makes the user connect a new one; the old codes stop working', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const add = await users(env, s.cookie, { action: 'add', username: 'newphone', role: 'admin', password: ROOT_PW });
  const ns = await activate(env, 'newphone', add.data.password);
  const oldSecret = secrets.get(env).get('newphone');
  const r = await users(env, s.cookie, { action: 'reset-totp', username: 'newphone', password: ROOT_PW });
  assert.equal(r.status, 200);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: ns.cookie })).status, 401);
  advance(31);
  const first = await call(env, 'POST', '/api/admin/login', { body: { username: 'newphone', password: ns.password, code: '' } });
  assert.equal(first.status, 200); assert.notEqual(first.data.enroll.secret, oldSecret);
  const old = await call(env, 'POST', '/api/admin/login', { body: { username: 'newphone', password: ns.password, code: await codeFor(oldSecret) } });
  assert.equal(old.status, 401, 'a code from the old app is refused');
  forget(env, 'newphone');
  const back = await signIn(env, 'newphone', ns.password);
  assert.equal(back.status, 200); assert.equal(back.data.mustChange, false, 'the password they chose still stands');
  assert.equal((await users(env, s.cookie, { action: 'reset-totp', username: 'admin', password: ROOT_PW })).data.error, 'self');
});

test('there is a ceiling on the number of accounts', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  for (let i = 1; i < 20; i++) {
    const r = await users(env, s.cookie, { action: 'add', username: 'user' + i, role: 'viewer', password: ROOT_PW });
    assert.equal(r.status, 200, 'user' + i);
  }
  const over = await users(env, s.cookie, { action: 'add', username: 'onemore', role: 'viewer', password: ROOT_PW });
  assert.equal(over.status, 400); assert.equal(over.data.error, 'limit');
});

test('random passwords use only unambiguous characters and do not repeat', () => {
  const seen = new Set();
  for (let i = 0; i < 200; i++) { const p = randomPassword(16); assert.match(p, /^[A-HJ-NP-Za-km-z2-9]{16}$/); seen.add(p); }
  assert.equal(seen.size, 200);
  assert.equal(randomPassword().length, 24);
});

// ---- the first sign-in of a new user ----

test('a new user can do nothing until they have chosen their own password', async () => {
  const env = newEnv();
  await call(env, 'POST', '/api/sign', { body: person() });
  const s = await signIn(env, 'admin', ROOT_PW);
  assert.equal(s.data.mustChange, false);
  const add = await users(env, s.cookie, { action: 'add', username: 'rookie', role: 'admin', password: ROOT_PW });
  const r = await signIn(env, 'rookie', add.data.password);
  assert.equal(r.status, 200); assert.equal(r.data.mustChange, true);
  const me = await call(env, 'GET', '/api/admin/me', { cookie: r.cookie });
  assert.equal(me.status, 200); assert.deepEqual(me.data, { ok: true, user: 'rookie', role: 'admin', mustChange: true });
  for (const [method, path, body] of [
    ['GET', '/api/admin/responses'], ['GET', '/api/admin/users'], ['POST', '/api/admin/details', { ids: ['00000000-0000-4000-8000-000000000000'] }],
    ['POST', '/api/admin/users', { action: 'add', username: 'friend', role: 'admin', password: add.data.password }],
    ['DELETE', '/api/admin/responses/00000000-0000-4000-8000-000000000000'],
  ]) {
    const res = await call(env, method, path, { cookie: r.cookie, body });
    assert.equal(res.status, 403, method + ' ' + path); assert.equal(res.data.error, 'must_change', method + ' ' + path);
  }
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) AS n FROM admins WHERE username = 'friend'").get().n, 0);
  // Choosing the starting password again, or a weak one, does not count.
  const pw = (next) => call(env, 'POST', '/api/admin/password', { cookie: r.cookie, body: { current: add.data.password, next } });
  assert.equal((await pw(add.data.password)).data.error, 'same');
  assert.equal((await pw('12345678')).data.error, 'weak');
  assert.equal((await call(env, 'GET', '/api/admin/responses', { cookie: r.cookie })).status, 403);
  assert.equal((await pw('a-very-private-phrase')).status, 200);
  const list = await call(env, 'GET', '/api/admin/responses', { cookie: r.cookie });
  assert.equal(list.status, 200); assert.equal(list.data.items.length, 1);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: r.cookie })).data.mustChange, false);
  const again = await signIn(env, 'rookie', 'a-very-private-phrase');
  assert.equal(again.data.mustChange, false);
  assert.equal((await signIn(env, 'rookie', add.data.password)).status, 401, 'the starting password is gone');
});

test('an admin can choose the starting password; a weak one is refused; it is still only a starting password', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  for (const weak of ['1234', '12345678', 'password', 'dana-1234567']) {
    const r = await users(env, s.cookie, { action: 'add', username: 'dana', role: 'viewer', password: ROOT_PW, initial: weak });
    assert.equal(r.status, 400, weak); assert.equal(r.data.error, 'weak_initial', weak);
  }
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM admins').get().n, 0);
  const r = await users(env, s.cookie, { action: 'add', username: 'dana', role: 'viewer', password: ROOT_PW, initial: 'shalom-2026' });
  assert.equal(r.status, 200); assert.equal(r.data.password, 'shalom-2026');
  assert.ok(!env.DB.raw.prepare("SELECT pw FROM admins WHERE username = 'dana'").get().pw.includes('shalom'), 'not stored in the clear');
  const d = await signIn(env, 'dana', 'shalom-2026');
  assert.equal(d.status, 200); assert.equal(d.data.mustChange, true);
  assert.equal((await call(env, 'GET', '/api/admin/responses', { cookie: d.cookie })).data.error, 'must_change');
  // The same goes for a password an admin sets later.
  await call(env, 'POST', '/api/admin/password', { cookie: d.cookie, body: { current: 'shalom-2026', next: 'danas-own-secret' } });
  const reset = await users(env, s.cookie, { action: 'reset-password', username: 'dana', password: ROOT_PW, initial: 'lehitraot-77' });
  assert.equal(reset.status, 200); assert.equal(reset.data.password, 'lehitraot-77');
  assert.equal((await users(env, s.cookie, { action: 'reset-password', username: 'dana', password: ROOT_PW, initial: '11111111' })).data.error, 'weak_initial');
  const d2 = await signIn(env, 'dana', 'lehitraot-77');
  assert.equal(d2.data.mustChange, true);
});

test('a starting password that nobody used stops working after a week', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const add = await users(env, s.cookie, { action: 'add', username: 'latecomer', role: 'viewer', password: ROOT_PW });
  advance(6 * 86400);
  const early = await call(env, 'POST', '/api/admin/login', { body: { username: 'latecomer', password: add.data.password, code: '' } });
  assert.equal(early.status, 200, 'still fine on day six'); assert.ok(early.data.enroll);
  advance(2 * 86400);
  const late = await call(env, 'POST', '/api/admin/login', { body: { username: 'latecomer', password: add.data.password, code: '' } });
  assert.equal(late.status, 401, 'refused on day eight'); assert.equal(late.data.enroll, undefined);
  // A new starting password from an admin starts the week again.
  const s2 = await signIn(env, 'admin', ROOT_PW);
  const reset = await users(env, s2.cookie, { action: 'reset-password', username: 'latecomer', password: ROOT_PW });
  const ok = await activate(env, 'latecomer', reset.data.password);
  // A password the user chose never goes stale.
  advance(60 * 86400);
  assert.equal((await signIn(env, 'latecomer', ok.password)).status, 200);
});

test('a built-in account can be marked as having only a starting password', async () => {
  const env = newEnv();
  env.ADMIN_USERS = JSON.stringify([{ u: 'admin', pw: ROOT_HASH }, { u: 'first.last', pw: await hashPassword('starting-pass-0001'), mustChange: true }]);
  const s = await signIn(env, 'first.last', 'starting-pass-0001');
  assert.equal(s.status, 200); assert.equal(s.data.role, 'admin'); assert.equal(s.data.mustChange, true);
  assert.equal((await call(env, 'GET', '/api/admin/responses', { cookie: s.cookie })).data.error, 'must_change');
  advance(30 * 86400); // a built-in starting password does not go stale: there is nobody to reissue it
  const later = await signIn(env, 'first.last', 'starting-pass-0001');
  assert.equal(later.status, 200);
  assert.equal((await call(env, 'POST', '/api/admin/password', { cookie: later.cookie, body: { current: 'starting-pass-0001', next: '30618527' } })).status, 200);
  assert.equal((await call(env, 'GET', '/api/admin/users', { cookie: later.cookie })).status, 200);
  assert.equal((await signIn(env, 'first.last', 'starting-pass-0001')).status, 401, 'the built-in starting password is dead');
  const own = await signIn(env, 'first.last', '30618527');
  assert.equal(own.status, 200); assert.equal(own.data.mustChange, false);
  assert.equal((await signIn(env, 'admin', ROOT_PW)).data.mustChange, false, 'an ordinary built-in account is not affected');
});

test('a username may be typed with spaces or capitals: it is the same account', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const add = await users(env, s.cookie, { action: 'add', username: '  Dana   Levi ', role: 'viewer', password: ROOT_PW });
  assert.equal(add.status, 200); assert.equal(add.data.username, 'dana.levi');
  const dup = await users(env, s.cookie, { action: 'add', username: 'dana levi', role: 'viewer', password: ROOT_PW });
  assert.equal(dup.status, 409);
  const first = await call(env, 'POST', '/api/admin/login', { body: { username: 'Dana Levi', password: add.data.password, code: '' } });
  assert.equal(first.status, 200); assert.ok(first.data.enroll);
  assert.ok(first.data.enroll.uri.includes('dana.levi'));
  const code = await codeFor(first.data.enroll.secret);
  const inn = await call(env, 'POST', '/api/admin/login', { body: { username: 'DANA LEVI', password: add.data.password, code } });
  assert.equal(inn.status, 200); assert.equal(inn.data.user, 'dana.levi');
  assert.equal((await users(env, s.cookie, { action: 'remove', username: 'Dana Levi', password: ROOT_PW })).status, 200);
});

test('a password may not contain a part of the username', async () => {
  const env = newEnv();
  env.ADMIN_USERS = JSON.stringify([{ u: 'dana.levi', pw: ROOT_HASH }]);
  const s = await signIn(env, 'dana levi', ROOT_PW);
  assert.equal(s.status, 200);
  const pw = (next) => call(env, 'POST', '/api/admin/password', { cookie: s.cookie, body: { current: ROOT_PW, next } });
  for (const weak of ['levi30618527', 'Dana-secret-2026', 'my.dana.levi']) assert.equal((await pw(weak)).data.error, 'weak', weak);
  assert.equal((await pw('30618527')).status, 200, 'eight digits that are not a pattern are accepted');
});
