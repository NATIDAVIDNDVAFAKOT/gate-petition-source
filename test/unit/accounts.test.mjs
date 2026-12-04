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
  for (const weak of ['short1!', '1234567890123', 'aaaaaaaaaaaaaa', 'abababababab', 'Password123', 'my-admin-secret', 'qwertyuiop', '', 'x'.repeat(201), 12345678901]) {
    const r = await pw(weak);
    assert.equal(r.status, 400, String(weak)); assert.equal(r.data.error, 'weak', String(weak));
  }
  const same = await pw(ROOT_PW);
  assert.equal(same.status, 400); assert.equal(same.data.error, 'same');
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM admins').get().n, 0);
  assert.equal((await pw('סיסמה-בעברית-זה-בסדר')).status, 200);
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
  assert.equal(d.status, 200); assert.equal(d.data.role, 'viewer');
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
  for (const name of ['ab', 'has space', 'עברית', 'a'.repeat(41), '', 'x;drop', 7]) {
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
  const v = await signIn(env, 'viewer1', add.data.password);
  assert.equal(v.status, 200);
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
    const r = await users(env, v.cookie, { action, username: action === 'add' ? 'friend' : 'admin', role: 'admin', password: add.data.password });
    assert.equal(r.status, 403, action); assert.equal(r.data.error, 'forbidden', action);
  }
  // A viewer may change their own password, and stays a viewer.
  const own = await call(env, 'POST', '/api/admin/password', { cookie: v.cookie, body: { current: add.data.password, next: 'viewer-chosen-password' } });
  assert.equal(own.status, 200);
  assert.equal((await signIn(env, 'viewer1', 'viewer-chosen-password')).data.role, 'viewer');
  assert.equal((await call(env, 'DELETE', '/api/admin/responses/' + id, { cookie: s.cookie })).status, 200, 'the admin can delete');
});

test('removing a user ends their sessions at once and they cannot sign in again', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const add = await users(env, s.cookie, { action: 'add', username: 'helper', role: 'admin', password: ROOT_PW });
  const hs = await signIn(env, 'helper', add.data.password);
  assert.equal((await call(env, 'GET', '/api/admin/users', { cookie: hs.cookie })).status, 200);
  const self = await users(env, s.cookie, { action: 'remove', username: 'admin', password: ROOT_PW });
  assert.equal(self.status, 400); assert.equal(self.data.error, 'self');
  const r = await users(env, s.cookie, { action: 'remove', username: 'helper', password: ROOT_PW });
  assert.equal(r.status, 200);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: hs.cookie })).status, 401);
  assert.equal((await signIn(env, 'helper', add.data.password)).status, 401);
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) AS n FROM admin_totp WHERE username = 'helper'").get().n, 0);
  assert.deepEqual((await call(env, 'GET', '/api/admin/users', { cookie: s.cookie })).data.users.map((u) => u.u), ['admin']);
  assert.deepEqual(audit(env, 'user_removed'), [{ actor: 'admin', detail: 'helper' }]);
  // The name can be given out again: new password, new app, as a brand-new account.
  forget(env, 'helper');
  const back = await users(env, s.cookie, { action: 'add', username: 'helper', role: 'viewer', password: ROOT_PW });
  assert.equal(back.status, 200); assert.notEqual(back.data.password, add.data.password);
  assert.equal((await call(env, 'POST', '/api/admin/login', { body: { username: 'helper', password: add.data.password, code: '' } })).status, 401);
  assert.equal((await signIn(env, 'helper', back.data.password)).data.role, 'viewer');
});

test('another admin can remove the built-in account, and it stays removed', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const add = await users(env, s.cookie, { action: 'add', username: 'netivot', role: 'admin', password: ROOT_PW });
  const n = await signIn(env, 'netivot', add.data.password);
  const r = await users(env, n.cookie, { action: 'remove', username: 'admin', password: add.data.password });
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
  const fs = await signIn(env, 'forgetful', add.data.password);
  const r = await users(env, s.cookie, { action: 'reset-password', username: 'forgetful', password: ROOT_PW });
  assert.equal(r.status, 200); assert.match(r.data.password, /^[A-HJ-NP-Za-km-z2-9]{16}$/); assert.notEqual(r.data.password, add.data.password);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: fs.cookie })).status, 401);
  assert.equal((await signIn(env, 'forgetful', add.data.password)).status, 401);
  const again = await signIn(env, 'forgetful', r.data.password); // same authenticator secret as before
  assert.equal(again.status, 200); assert.equal(again.data.role, 'viewer');
  assert.equal((await users(env, s.cookie, { action: 'reset-password', username: 'admin', password: ROOT_PW })).data.error, 'self');
  assert.deepEqual(audit(env, 'password_reset'), [{ actor: 'admin', detail: 'forgetful' }]);
});

test('resetting an authenticator app makes the user connect a new one; the old codes stop working', async () => {
  const env = newEnv();
  const s = await signIn(env, 'admin', ROOT_PW);
  const add = await users(env, s.cookie, { action: 'add', username: 'newphone', role: 'admin', password: ROOT_PW });
  const ns = await signIn(env, 'newphone', add.data.password);
  const oldSecret = secrets.get(env).get('newphone');
  const r = await users(env, s.cookie, { action: 'reset-totp', username: 'newphone', password: ROOT_PW });
  assert.equal(r.status, 200);
  assert.equal((await call(env, 'GET', '/api/admin/me', { cookie: ns.cookie })).status, 401);
  advance(31);
  const first = await call(env, 'POST', '/api/admin/login', { body: { username: 'newphone', password: add.data.password, code: '' } });
  assert.equal(first.status, 200); assert.notEqual(first.data.enroll.secret, oldSecret);
  const old = await call(env, 'POST', '/api/admin/login', { body: { username: 'newphone', password: add.data.password, code: await codeFor(oldSecret) } });
  assert.equal(old.status, 401, 'a code from the old app is refused');
  forget(env, 'newphone');
  assert.equal((await signIn(env, 'newphone', add.data.password)).status, 200);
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
