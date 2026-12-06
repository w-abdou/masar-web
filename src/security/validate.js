'use strict';
/**
 * SR7 – Server-side input validation (allow-lists, lengths, types).
 * The client-side HTML attributes are only for convenience; this is the real check.
 * All database access additionally uses parameterised statements.
 */

const str = (v) => (typeof v === 'string' ? v : '');

// Letters (any script, incl. Arabic), spaces, apostrophe, hyphen, dot.
const NAME_RE = /^[\p{L}][\p{L}\p{M} .'-]{1,59}$/u;
const EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}$/;
const PHONE_RE = /^\+201[0125][0-9]{8}$/;                // Egyptian mobile numbers
const SEARCH_RE = /^[\p{L}\p{N} .,'()-]{1,60}$/u;      // destination search text
const PLACE_RE = /^[\p{L}\p{N} .,'()-]{2,60}$/u;
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
const AMOUNT_RE = /^\d{1,5}(\.\d{1,2})?$/;

const v = {
  fullName(input) {
    const s = str(input).trim().replace(/\s+/g, ' ');
    if (!NAME_RE.test(s)) return { error: 'Enter your full name (letters, spaces, apostrophes and hyphens only, 2–60 characters).' };
    return { value: s };
  },
  email(input) {
    const s = str(input).trim().toLowerCase();
    if (s.length > 254 || !EMAIL_RE.test(s) || s.includes('..')) return { error: 'Enter a valid email address.' };
    return { value: s };
  },
  phone(input) {
    const s = str(input).replace(/[\s-]/g, '');
    if (!PHONE_RE.test(s)) return { error: 'Enter an Egyptian mobile number like +201012345678.' };
    return { value: s };
  },
  search(input) {
    const s = str(input).trim().replace(/\s+/g, ' ');
    if (s === '') return { value: '' };
    if (!SEARCH_RE.test(s)) return { error: 'Search can only contain letters, numbers, spaces and . , \' ( ) -' };
    return { value: s };
  },
  place(input) {
    const s = str(input).trim().replace(/\s+/g, ' ');
    if (s === '') return { value: null };
    if (!PLACE_RE.test(s)) return { error: 'Place names can only contain letters, numbers, spaces and . , \' ( ) -' };
    return { value: s };
  },
  oneOf(input, allowed, fallback) {
    return allowed.includes(input) ? input : fallback;
  },
  id(input) {
    const s = str(input);
    if (!/^[1-9][0-9]{0,9}$/.test(s)) return { error: 'Invalid id.' };
    return { value: Number(s) };
  },
  token(input) {
    const s = str(input);
    return TOKEN_RE.test(s) ? { value: s } : { error: 'Invalid or expired link.' };
  },
  /** Money in EGP → integer piastres, within [min, max]. */
  amount(input, min, max) {
    const s = str(input).trim();
    if (!AMOUNT_RE.test(s)) return { error: `Enter an amount between EGP ${min} and EGP ${max}.` };
    const piastres = Math.round(Number(s) * 100);
    if (!Number.isSafeInteger(piastres) || piastres < min * 100 || piastres > max * 100) {
      return { error: `Enter an amount between EGP ${min} and EGP ${max}.` };
    }
    return { value: piastres };
  },
  idempotencyKey(input) {
    const s = str(input);
    return /^[0-9a-f-]{36}$/.test(s) ? { value: s } : { error: 'Invalid request. Reload the page and try again.' };
  },
  checkbox: (input) => (input === 'on' || input === '1' ? 1 : 0),
};

module.exports = v;
