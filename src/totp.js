// Time-based one-time passwords (RFC 6238): 6 digits, 30-second steps, HMAC-SHA1.
// This is what Google Authenticator, Microsoft Authenticator, Authy and similar apps produce.

import { timingSafeEqualStr } from './crypto.js';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export const STEP_SECONDS = 30;

export function base32Encode(bytes) {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  const clean = String(text).toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('invalid base32');
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}

export async function totpAt(secretBytes, counter) {
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = c % 256; c = Math.floor(c / 256); }
  const key = await crypto.subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const offset = mac[mac.length - 1] & 15;
  const bin = ((mac[offset] & 127) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return String(bin % 1000000).padStart(6, '0');
}

/**
 * Checks a 6-digit code against the secret, accepting one step either side of "now" to allow
 * for clock drift. Returns the matching time-step counter, or null. Every candidate is always
 * computed and compared so the timing does not reveal which one matched.
 */
export async function verifyTotp(secretB32, code, nowMs = Date.now(), window = 1) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) code = 'xxxxxx';
  let secret;
  try { secret = base32Decode(secretB32); } catch { secret = new Uint8Array(20); }
  if (secret.length < 10) secret = new Uint8Array(20);
  const current = Math.floor(nowMs / 1000 / STEP_SECONDS);
  let matched = null;
  for (let w = -window; w <= window; w++) {
    const candidate = await totpAt(secret, current + w);
    if (timingSafeEqualStr(candidate, code) && matched === null) matched = current + w;
  }
  return matched;
}
