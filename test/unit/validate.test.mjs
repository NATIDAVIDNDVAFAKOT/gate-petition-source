import test from 'node:test';
import assert from 'node:assert/strict';
import { validTZ, validPhone, cleanText, cleanStrokes, validateSubmission } from '../../src/validate.js';

const B = { 1: 36, 3: 36, 5: 36 };
const sig = [[100, 500, 300, 420, 500, 560, 700, 430, 900, 520], [200, 600, 400, 640, 600, 600]];
const base = () => ({
  building: 3, apt: 12, first: 'ישראל', last: 'ישראלי', phone: '050-1234567', tz: '123456782',
  role: 'owner', answer: 'yes', strokes: sig, consent: true,
});

test('Israeli ID check digit', () => {
  assert.equal(validTZ('123456782'), true);
  assert.equal(validTZ('123456789'), false);
  assert.equal(validTZ('000000000'), false);
  assert.equal(validTZ('111111111'), false);
  assert.equal(validTZ('12345'), false);
  assert.equal(validTZ('1234567890'), false);
  assert.equal(validTZ(123456782), false);
  assert.equal(validTZ('12345678a'), false);
  assert.equal(validTZ('39337423'), validTZ('039337423')); // leading zero may be omitted
});

test('phone numbers', () => {
  for (const ok of ['0501234567', '0541234567', '0771234567', '021234567', '031234567', '0891234567'.slice(0, 9)]) assert.equal(validPhone(ok), true, ok);
  for (const bad of ['', '501234567', '05012345678', '050123456', '0612345678', '0000000000', 'abcdefghij']) assert.equal(validPhone(bad), false, bad);
});

test('cleanText strips control and direction-override characters', () => {
  assert.equal(cleanText('  שלום \u202Eעולם\u0000 ', 50), 'שלום עולם');
  assert.equal(cleanText('a\nb\tc', 50), 'a b c');
  assert.equal(cleanText('x'.repeat(51), 50), null);
  assert.equal(cleanText(12, 50), null);
});

test('signature strokes', () => {
  assert.ok(cleanStrokes(sig));
  assert.equal(cleanStrokes([]), null);
  assert.equal(cleanStrokes('x'), null);
  assert.equal(cleanStrokes([[1, 2, 3]]), null, 'odd length');
  assert.equal(cleanStrokes([[1, 2, 3, 1001]]), null, 'out of range');
  assert.equal(cleanStrokes([[1, 2, 3, 4.5, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]]), null, 'non-integer');
  assert.equal(cleanStrokes([[1, 2, '3', 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]]), null, 'string inside');
  assert.equal(cleanStrokes([[500, 500, 501, 501, 502, 502, 503, 503, 504, 504, 505, 505, 506, 506, 507, 507]]), null, 'a dot is not a signature');
  assert.equal(cleanStrokes([[0, 0, 1000, 1000]]), null, 'too few points');
  assert.equal(cleanStrokes(Array.from({ length: 81 }, () => [0, 0, 500, 500])), null, 'too many strokes');
  assert.equal(cleanStrokes([Array.from({ length: 5002 }, (_, i) => i % 1000)]), null, 'stroke too long');
  assert.equal(cleanStrokes(Array.from({ length: 6 }, () => Array.from({ length: 1000 }, (_, i) => i % 1000))), null, 'too many points in total');
  assert.ok(cleanStrokes(Array.from({ length: 5 }, () => Array.from({ length: 1000 }, (_, i) => i % 1000))), '2500 points are accepted');
  assert.equal(cleanStrokes([[NaN, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]]), null);
  assert.equal(cleanStrokes([{ length: 16 }]), null, 'array-like object');
});

test('owner approves: accepted and normalised', () => {
  const r = validateSubmission(base(), B);
  assert.equal(r.ok, true);
  assert.deepEqual(r.data.pii, { first: 'ישראל', last: 'ישראלי', phone: '0501234567', tz: '123456782', ownerName: '', reason: '' });
  assert.equal(r.data.building, 3); assert.equal(r.data.apt, 12);
});

test('apartment as a string of digits is accepted, 8-digit ID is padded', () => {
  const r = validateSubmission({ ...base(), apt: '7', tz: '39337423' }, B);
  if (validTZ('39337423')) { assert.equal(r.ok, true); assert.equal(r.data.apt, 7); assert.equal(r.data.pii.tz, '039337423'); }
});

test('owner refuses: reason is required', () => {
  assert.deepEqual(validateSubmission({ ...base(), answer: 'no' }, B).errors, { reason: 'required' });
  assert.equal(validateSubmission({ ...base(), answer: 'no', reason: 'יקר מדי' }, B).ok, true);
});

test('tenant willing to pay: owner name is required', () => {
  assert.deepEqual(validateSubmission({ ...base(), role: 'tenant' }, B).errors, { ownerName: 'required' });
  const r = validateSubmission({ ...base(), role: 'tenant', ownerName: 'ישראל ישראלי' }, B);
  assert.equal(r.ok, true); assert.equal(r.data.pii.ownerName, 'ישראל ישראלי');
});

test('tenant not willing: owner name and reason are optional', () => {
  assert.equal(validateSubmission({ ...base(), role: 'tenant', answer: 'no' }, B).ok, true);
  const r = validateSubmission({ ...base(), role: 'tenant', answer: 'no', reason: 'אין לי רכב', ownerName: "ג'ורג' בן-דוד" }, B);
  assert.equal(r.ok, true); assert.equal(r.data.pii.ownerName, "ג'ורג' בן-דוד");
});

test('a reason sent by an approving owner is dropped, not stored', () => {
  const r = validateSubmission({ ...base(), reason: 'לא רלוונטי', ownerName: 'מישהו אחר' }, B);
  assert.equal(r.ok, true); assert.equal(r.data.pii.reason, ''); assert.equal(r.data.pii.ownerName, '');
});

test('rejections', () => {
  const bad = (patch, field) => {
    const r = validateSubmission({ ...base(), ...patch }, B);
    assert.equal(r.ok, false, JSON.stringify(patch));
    assert.ok(field in r.errors, `${field} in ${JSON.stringify(r.errors)}`);
  };
  bad({ building: 2 }, 'building');
  bad({ building: '__proto__' }, 'building');
  bad({ building: 'constructor' }, 'building');
  bad({ building: null }, 'building');
  bad({ building: { toString: '3' } }, 'building'); bad({ building: [3] }, 'building'); bad({ building: true }, 'building'); bad({ building: 3.5 }, 'building'); bad({ building: '03x' }, 'building');
  bad({ apt: 0 }, 'apt'); bad({ apt: 37 }, 'apt'); bad({ apt: -1 }, 'apt'); bad({ apt: 1.5 }, 'apt'); bad({ apt: '1e1' }, 'apt'); bad({ apt: [12] }, 'apt');
  bad({ first: 'א' }, 'first'); bad({ first: '<script>alert(1)</script>' }, 'first'); bad({ first: "Robert'); DROP TABLE responses;--" }, 'first');
  bad({ first: '=cmd|calc' }, 'first'); bad({ first: 'א'.repeat(41) }, 'first'); bad({ first: 123 }, 'first'); bad({ first: { toString: () => 'דוד' } }, 'first');
  bad({ last: '' }, 'last'); bad({ last: '12' }, 'last');
  bad({ phone: '12345' }, 'phone'); bad({ phone: 501234567 }, 'phone');
  bad({ tz: '123456789' }, 'tz'); bad({ tz: 123456782 }, 'tz');
  bad({ role: 'admin' }, 'role'); bad({ answer: 'maybe' }, 'answer'); bad({ answer: true }, 'answer');
  bad({ strokes: null }, 'sig'); bad({ consent: 'true' }, 'consent'); bad({ consent: undefined }, 'consent');
  bad({ answer: 'no', reason: 'x'.repeat(501) }, 'reason');
  bad({ role: 'tenant', ownerName: '<img src=x onerror=alert(1)>' }, 'ownerName');
  assert.equal(validateSubmission(null, B).ok, false);
  assert.equal(validateSubmission([], B).ok, false);
  assert.equal(validateSubmission('x', B).ok, false);
});

test('real-world name shapes are accepted', () => {
  for (const last of ['בן-דוד', 'בן־דוד', "ג'ורג'", 'אבו ג׳אבר', 'ד"ר לוי', 'O’Brien', 'Müller-Schmidt', 'Иванов', 'عبد الله', 'ז.ק. כהן']) {
    assert.equal(validateSubmission({ ...base(), last }, B).ok, true, last);
  }
});

test('range error is distinguished from a malformed apartment', () => {
  assert.equal(validateSubmission({ ...base(), apt: 37 }, B).errors.apt, 'range');
  assert.equal(validateSubmission({ ...base(), apt: 'abc' }, B).errors.apt, 'invalid');
});

test('free text keeps awkward characters as plain text', () => {
  const reason = `<b>"יקר"</b> & 'מסוכן'; =SUM(A1) -- \\`;
  const r = validateSubmission({ ...base(), answer: 'no', reason }, B);
  assert.equal(r.ok, true); assert.equal(r.data.pii.reason, reason);
});

test('unknown fields are ignored', () => {
  const r = validateSubmission({ ...base(), admin: true, id: 'x', created_at: 1 }, B);
  assert.equal(r.ok, true);
  assert.deepEqual(Object.keys(r.data).sort(), ['answer', 'apt', 'building', 'pii', 'role', 'strokes']);
});
