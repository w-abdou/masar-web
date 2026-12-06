'use strict';
/**
 * SR1 – Password storage (bcrypt, cost 12, per-password salt) and
 * Password Policy Enforcement (extra control).
 */
const bcrypt = require('bcryptjs');

// Small deny-list of the most common / breached passwords plus app-specific words.
const COMMON = new Set([
  'password', 'password1', 'password123', '123456', '12345678', '123456789', '1234567890', 'qwerty', 'qwerty123',
  'abc123', '111111', '123123', 'iloveyou', 'admin', 'admin123', 'welcome', 'welcome1', 'letmein', 'monkey',
  'dragon', 'football', 'baseball', 'sunshine', 'princess', 'passw0rd', 'p@ssw0rd', 'p@ssword1', 'changeme',
  'masar', 'masar123', 'masar2026', 'cairo', 'cairo123', 'egypt', 'egypt123', 'metro123', 'qwertyuiop',
  'zaq12wsx', '1q2w3e4r', '1qaz2wsx', 'superman', 'trustno1', 'master', 'hello123', 'freedom', 'whatever',
].map((s) => s.toLowerCase()));

const POLICY_TEXT = 'At least 10 characters with an uppercase letter, a lowercase letter, a number and a symbol.';

/** Returns an array of problems (empty = OK). */
function checkPolicy(password, { email = '', name = '' } = {}) {
  const problems = [];
  if (typeof password !== 'string' || password.length === 0) return ['Password is required.'];
  if (password.length < 10) problems.push('Use at least 10 characters.');
  if (Buffer.byteLength(password, 'utf8') > 72) problems.push('Use at most 72 bytes (about 64 characters).');
  if (!/[a-z]/.test(password)) problems.push('Add a lowercase letter.');
  if (!/[A-Z]/.test(password)) problems.push('Add an uppercase letter.');
  if (!/[0-9]/.test(password)) problems.push('Add a number.');
  if (!/[^A-Za-z0-9]/.test(password)) problems.push('Add a symbol.');
  if (/(.)\1{3,}/.test(password)) problems.push('Avoid repeating the same character 4+ times.');
  const lower = password.toLowerCase();
  const stripped = lower.replace(/[^a-z0-9]/g, '');
  if (COMMON.has(lower) || COMMON.has(stripped) || COMMON.has(stripped.replace(/\d+$/, ''))) {
    problems.push('This password is too common.');
  }
  const local = String(email).split('@')[0].toLowerCase();
  if (local.length >= 4 && lower.includes(local)) problems.push('Do not include your email address.');
  for (const part of String(name).toLowerCase().split(/\s+/)) {
    if (part.length >= 4 && lower.includes(part)) { problems.push('Do not include your name.'); break; }
  }
  return problems;
}

function createPasswords(config) {
  // Used for unknown emails so the response time does not reveal whether an account exists.
  const dummyHash = bcrypt.hashSync('dummy-password-for-timing', config.bcryptCost);
  return {
    hash: (pw) => bcrypt.hash(pw, config.bcryptCost),
    verify: (pw, hash) => bcrypt.compare(String(pw || ''), hash || dummyHash),
  };
}

module.exports = { checkPolicy, createPasswords, POLICY_TEXT };
