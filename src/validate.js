// Server-side validation of a resident's submission. Nothing from the browser is trusted:
// every field is type-checked, cleaned, length-limited and checked against the site settings.
// Pure functions only, so they are easy to unit-test.

/** Israeli ID number: 9 digits (leading zeros may be omitted) with a check digit. */
export function validTZ(s) {
  if (typeof s !== 'string' || !/^\d{8,9}$/.test(s)) return false;
  s = s.padStart(9, '0');
  if (/^(\d)\1{8}$/.test(s)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) {
    let n = Number(s[i]) * ((i % 2) + 1);
    if (n > 9) n -= 9;
    sum += n;
  }
  return sum % 10 === 0;
}

export function validPhone(digits) {
  return typeof digits === 'string' && /^0(5\d{8}|7\d{8}|[23489]\d{7})$/.test(digits);
}

// Control characters and invisible direction-override characters are removed: they have no
// place in a name and can be used to disguise text in the admin view or in an exported sheet.
const INVISIBLE = /[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u2028-\u202F\u2060-\u206F\uFEFF\uFFF9-\uFFFB]/g;

export function cleanText(v, max) {
  if (typeof v !== 'string') return null;
  if (v.length > max * 4) return null;
  const s = v.normalize('NFC').replace(INVISIBLE, ' ').replace(/\s+/g, ' ').trim();
  return s.length > max ? null : s;
}

// Letters (any script) and the few marks that appear in real names: space, hyphen, dot,
// apostrophe, the Hebrew geresh / gershayim and the Hebrew hyphen (maqaf).
const NAME = /^[\p{L}\p{M}][\p{L}\p{M} .'’"׳״־\-]*$/u;

function name(v, max) {
  const s = cleanText(v, max);
  if (s === null || s.length < 2 || !NAME.test(s)) return null;
  return s;
}

/**
 * The drawn signature arrives as strokes: each stroke is a flat array [x0, y0, x1, y1, ...]
 * of integers between 0 and 1000. Only numbers are accepted, so nothing a browser could
 * execute or render as markup can be stored here.
 */
export function cleanStrokes(v) {
  if (!Array.isArray(v) || v.length < 1 || v.length > 80) return null;
  let points = 0, minX = 1000, maxX = 0, minY = 1000, maxY = 0;
  const out = [];
  for (const stroke of v) {
    if (!Array.isArray(stroke) || stroke.length < 2 || stroke.length % 2 !== 0 || stroke.length > 5000) return null;
    const s = new Array(stroke.length);
    for (let i = 0; i < stroke.length; i++) {
      const n = stroke[i];
      if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > 1000) return null;
      s[i] = n;
      if (i % 2 === 0) { if (n < minX) minX = n; if (n > maxX) maxX = n; }
      else { if (n < minY) minY = n; if (n > maxY) maxY = n; }
    }
    points += stroke.length / 2;
    if (points > 2500) return null;
    out.push(s);
  }
  if (points < 8) return null;
  if ((maxX - minX) + (maxY - minY) < 60) return null; // a dot is not a signature
  return out;
}

/**
 * @returns {{ok: true, data: object} | {ok: false, errors: Record<string, string>}}
 */
export function validateSubmission(input, buildings) {
  const errors = {};
  if (input === null || typeof input !== 'object' || Array.isArray(input)) return { ok: false, errors: { form: 'invalid' } };

  // Only a whole number, or a string of digits, can name a building. Anything else (objects,
  // arrays, booleans) is refused without being converted.
  const bRaw = input.building;
  const bKey = typeof bRaw === 'number' && Number.isInteger(bRaw) && bRaw >= 0 ? String(bRaw)
    : (typeof bRaw === 'string' && /^\d{1,3}$/.test(bRaw) ? String(Number(bRaw)) : '');
  const maxApt = bKey && Object.prototype.hasOwnProperty.call(buildings, bKey) ? buildings[bKey] : 0;
  const building = Number(bKey);
  if (!maxApt) errors.building = 'invalid';

  const apt = typeof input.apt === 'number' ? input.apt : (typeof input.apt === 'string' && /^\d{1,3}$/.test(input.apt) ? Number(input.apt) : NaN);
  if (!Number.isInteger(apt) || apt < 1) errors.apt = 'invalid';
  else if (maxApt && apt > maxApt) errors.apt = 'range';

  const first = name(input.first, 40);
  if (first === null) errors.first = 'invalid';
  const last = name(input.last, 40);
  if (last === null) errors.last = 'invalid';

  const phone = typeof input.phone === 'string' && input.phone.length <= 30 ? input.phone.replace(/\D/g, '') : '';
  if (!validPhone(phone)) errors.phone = 'invalid';

  const tzRaw = typeof input.tz === 'string' && input.tz.length <= 20 ? input.tz.replace(/\D/g, '') : '';
  if (!validTZ(tzRaw)) errors.tz = 'invalid';
  const tz = tzRaw.padStart(9, '0');

  const role = input.role;
  if (role !== 'owner' && role !== 'tenant') errors.role = 'invalid';
  const answer = input.answer;
  if (answer !== 'yes' && answer !== 'no') errors.answer = 'invalid';

  let reason = '', ownerName = '';
  if (!errors.role && !errors.answer) {
    const reasonIn = input.reason == null || input.reason === '' ? '' : cleanText(input.reason, 500);
    const ownerIn = input.ownerName == null || input.ownerName === '' ? '' : name(input.ownerName, 80);
    if (role === 'owner') {
      if (answer === 'no') {
        if (reasonIn === null || reasonIn.length < 3) errors.reason = 'required'; else reason = reasonIn;
      }
    } else {
      if (answer === 'yes') {
        if (!ownerIn) errors.ownerName = 'required'; else ownerName = ownerIn;
      } else {
        if (ownerIn === null) errors.ownerName = 'invalid'; else ownerName = ownerIn;
        if (reasonIn === null) errors.reason = 'invalid'; else reason = reasonIn;
      }
    }
  }

  const strokes = cleanStrokes(input.strokes);
  if (strokes === null) errors.sig = 'required';
  if (input.consent !== true) errors.consent = 'required';

  if (Object.keys(errors).length) return { ok: false, errors };
  return {
    ok: true,
    data: { building, apt, role, answer, pii: { first, last, phone, tz, ownerName, reason }, strokes },
  };
}
