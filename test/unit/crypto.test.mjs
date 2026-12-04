import test from 'node:test';
import assert from 'node:assert/strict';
import {
  deriveKeys, encryptJson, decryptJson, pseudonym, hashPassword, verifyPassword,
  timingSafeEqual, timingSafeEqualStr, bytesToB64, b64ToBytes, randomBytes, sha256Hex,
} from '../../src/crypto.js';
import { base32Encode, base32Decode, totpAt, verifyTotp } from '../../src/totp.js';

const KEY_A = bytesToB64(randomBytes(32));
const KEY_B = bytesToB64(randomBytes(32));

test('base64 round trip', () => {
  const b = randomBytes(1000);
  assert.deepEqual(b64ToBytes(bytesToB64(b)), b);
});

test('encrypt / decrypt round trip, Hebrew included', async () => {
  const { aes } = await deriveKeys(KEY_A);
  const value = { first: 'ישראל', tz: '123456782', reason: 'טקסט "עם" סימנים <>&' };
  const blob = await encryptJson(aes, value, 'row-1|pii');
  assert.ok(blob.startsWith('v1.'));
  assert.ok(!blob.includes('123456782'));
  assert.deepEqual(await decryptJson(aes, blob, 'row-1|pii'), value);
});

test('each encryption uses a fresh nonce', async () => {
  const { aes } = await deriveKeys(KEY_A);
  const a = await encryptJson(aes, { x: 1 }, 'aad'), b = await encryptJson(aes, { x: 1 }, 'aad');
  assert.notEqual(a, b);
});

test('ciphertext moved to another row does not decrypt', async () => {
  const { aes } = await deriveKeys(KEY_A);
  const blob = await encryptJson(aes, { x: 1 }, 'row-1|pii');
  await assert.rejects(decryptJson(aes, blob, 'row-2|pii'));
});

test('tampered ciphertext does not decrypt', async () => {
  const { aes } = await deriveKeys(KEY_A);
  const blob = await encryptJson(aes, { x: 1 }, 'aad');
  const raw = b64ToBytes(blob.slice(3)); raw[raw.length - 1] ^= 1;
  await assert.rejects(decryptJson(aes, 'v1.' + bytesToB64(raw), 'aad'));
});

test('a different master key does not decrypt', async () => {
  const a = await deriveKeys(KEY_A), b = await deriveKeys(KEY_B);
  const blob = await encryptJson(a.aes, { x: 1 }, 'aad');
  await assert.rejects(decryptJson(b.aes, blob, 'aad'));
});

test('short or missing master key is refused', async () => {
  await assert.rejects(deriveKeys(bytesToB64(randomBytes(16))));
  await assert.rejects(deriveKeys(''));
  await assert.rejects(deriveKeys(undefined));
});

test('pseudonym is stable, keyed and not reversible by eye', async () => {
  const a = await deriveKeys(KEY_A), b = await deriveKeys(KEY_B);
  const p1 = await pseudonym(a.mac, 'ip:1.2.3.4');
  assert.equal(p1, await pseudonym(a.mac, 'ip:1.2.3.4'));
  assert.notEqual(p1, await pseudonym(a.mac, 'ip:1.2.3.5'));
  assert.notEqual(p1, await pseudonym(b.mac, 'ip:1.2.3.4'));
  assert.match(p1, /^[0-9a-f]{24}$/);
});

test('password hashing', async () => {
  const h = await hashPassword('correct horse battery staple');
  assert.match(h, /^pbkdf2-sha256:5000:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/);
  assert.equal(await verifyPassword('correct horse battery staple', h), true);
  assert.equal(await verifyPassword('correct horse battery stapl', h), false);
  assert.equal(await verifyPassword('', h), false);
  assert.notEqual(h, await hashPassword('correct horse battery staple'), 'salted');
  for (const junk of ['', 'x', 'pbkdf2-sha256:5000:AAAA', 'pbkdf2-sha256:1:AAAA:AAAA', 'pbkdf2-sha256:99999999:AAAA:AAAA', 'md5:1:a:b', null, undefined, 5]) {
    assert.equal(await verifyPassword('x', junk), false, String(junk));
  }
});

test('constant-time comparison gives the right answers', () => {
  assert.equal(timingSafeEqualStr('abc', 'abc'), true);
  assert.equal(timingSafeEqualStr('abc', 'abd'), false);
  assert.equal(timingSafeEqualStr('abc', 'abcd'), false);
  assert.equal(timingSafeEqualStr('', ''), true);
  assert.equal(timingSafeEqualStr('', 'a'), false);
  assert.equal(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2])), true);
  assert.equal(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 1, 2])), false);
});

test('sha256', async () => {
  assert.equal(await sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('base32', () => {
  assert.equal(base32Encode(new TextEncoder().encode('foobar')), 'MZXW6YTBOI');
  assert.deepEqual(base32Decode('MZXW6YTBOI'), new TextEncoder().encode('foobar'));
  assert.deepEqual(base32Decode('mzxw 6ytb-oi=='), new TextEncoder().encode('foobar'));
  assert.throws(() => base32Decode('1!'));
});

test('TOTP matches the RFC 6238 test vectors (SHA-1)', async () => {
  const secret = new TextEncoder().encode('12345678901234567890');
  // RFC 6238 Appendix B gives 8-digit values; the 6-digit code is the last six digits.
  const vectors = [[59, '287082'], [1111111109, '081804'], [1111111111, '050471'], [1234567890, '005924'], [2000000000, '279037'], [20000000000, '353130']];
  for (const [t, code] of vectors) assert.equal(await totpAt(secret, Math.floor(t / 30)), code, `T=${t}`);
});

test('TOTP verification window and rejections', async () => {
  const secretBytes = randomBytes(20), secret = base32Encode(secretBytes);
  const now = 1_800_000_000_000, c = Math.floor(now / 30000);
  assert.equal(await verifyTotp(secret, await totpAt(secretBytes, c), now), c);
  assert.equal(await verifyTotp(secret, await totpAt(secretBytes, c - 1), now), c - 1);
  assert.equal(await verifyTotp(secret, await totpAt(secretBytes, c + 1), now), c + 1);
  const old = await totpAt(secretBytes, c - 3);
  const inWindow = [await totpAt(secretBytes, c - 1), await totpAt(secretBytes, c), await totpAt(secretBytes, c + 1)];
  if (!inWindow.includes(old)) assert.equal(await verifyTotp(secret, old, now), null, 'a code from 90 seconds ago is refused');
  for (const bad of ['', '12345', '1234567', 'abcdef', null, undefined, 123456, '12 456']) assert.equal(await verifyTotp(secret, bad, now), null, String(bad));
  assert.equal(await verifyTotp('not base32 !!!', '000000', now), null);
});
