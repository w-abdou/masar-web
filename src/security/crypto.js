'use strict';
/**
 * SR9 – encryption of sensitive data at rest (AES-256-GCM) and helpers for
 * tokens, hashing and HMAC integrity (SR10 audit chain, SR12 route data).
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function loadMasterKey(config) {
  if (config.dataKey) {
    if (!/^[0-9a-fA-F]{64}$/.test(config.dataKey)) {
      throw new Error('DATA_KEY must be 64 hex characters (32 bytes)');
    }
    return Buffer.from(config.dataKey, 'hex');
  }
  const keyFile = path.join(config.dataDir, '.secret.key');
  if (fs.existsSync(keyFile)) {
    return Buffer.from(fs.readFileSync(keyFile, 'utf8').trim(), 'hex');
  }
  const key = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, key.toString('hex'), { mode: 0o600 });
  return key;
}

function deriveKey(master, label) {
  return Buffer.from(crypto.hkdfSync('sha256', master, Buffer.alloc(0), `masar:${label}`, 32));
}

function createCrypto(config) {
  const master = loadMasterKey(config);
  const encKey = deriveKey(master, 'field-encryption');
  const macKey = deriveKey(master, 'integrity-mac');

  return {
    /** AES-256-GCM. Output: v1.<iv>.<tag>.<ciphertext> (base64url) */
    encrypt(plain) {
      if (plain === null || plain === undefined || plain === '') return null;
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', encKey, iv);
      const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
      const tag = cipher.getAuthTag();
      return ['v1', iv.toString('base64url'), tag.toString('base64url'), ct.toString('base64url')].join('.');
    },
    decrypt(blob) {
      if (!blob) return null;
      const [v, iv, tag, ct] = String(blob).split('.');
      if (v !== 'v1') throw new Error('Unknown ciphertext version');
      const d = crypto.createDecipheriv('aes-256-gcm', encKey, Buffer.from(iv, 'base64url'));
      d.setAuthTag(Buffer.from(tag, 'base64url'));
      return Buffer.concat([d.update(Buffer.from(ct, 'base64url')), d.final()]).toString('utf8');
    },
    mac(data) {
      return crypto.createHmac('sha256', macKey).update(data).digest('hex');
    },
  };
}

const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

module.exports = { createCrypto, randomToken, sha256, safeEqual };
