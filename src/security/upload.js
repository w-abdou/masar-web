'use strict';
/**
 * Secure File Upload (extra control) – profile photo.
 *  - Memory storage, 1 file, max 2 MB, no other fields beyond _csrf.
 *  - Allow-list of types, verified by MAGIC BYTES (the client's MIME type and
 *    file name are never trusted). SVG/HTML/scripts are rejected.
 *  - Saved outside the public folder under a random server-generated name.
 *  - Served only to its owner with a fixed Content-Type and nosniff.
 */
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const TYPES = {
  png: { mime: 'image/png', test: (b) => b.length > 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) },
  jpg: { mime: 'image/jpeg', test: (b) => b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  webp: { mime: 'image/webp', test: (b) => b.length > 12 && b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WEBP' },
};
const ALLOWED_CLIENT_MIME = new Set(['image/png', 'image/jpeg', 'image/webp']);

function detectType(buf) {
  for (const [ext, t] of Object.entries(TYPES)) if (t.test(buf)) return ext;
  return null;
}

/** Extra check: reject images whose body contains markup/script markers (polyglots). */
function looksLikePolyglot(buf) {
  const s = buf.toString('latin1').toLowerCase();
  return ['<script', '<?php', '<html', '<svg', 'javascript:'].some((m) => s.includes(m));
}

function createUpload(config) {
  const dir = path.join(config.dataDir, 'uploads');

  const parser = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: config.upload.maxBytes, files: 1, fields: 2, fieldSize: 200, parts: 3 },
    fileFilter: (req, file, cb) => {
      if (file.fieldname !== 'avatar' || !ALLOWED_CLIENT_MIME.has(file.mimetype)) {
        req.uploadRejected = 'Only PNG, JPEG or WebP images are allowed.';
        return cb(null, false);
      }
      cb(null, true);
    },
  }).single('avatar');

  /** Validate an accepted buffer; returns { error } or { filename }. */
  function store(file) {
    if (!file || !file.buffer || file.buffer.length === 0) return { error: 'Choose an image to upload.' };
    const ext = detectType(file.buffer);
    if (!ext) return { error: 'The file is not a valid PNG, JPEG or WebP image.' };
    if (TYPES[ext].mime !== file.mimetype && !(ext === 'jpg' && file.mimetype === 'image/jpeg')) {
      return { error: 'The file content does not match its type.' };
    }
    if (looksLikePolyglot(file.buffer)) return { error: 'The image contains disallowed content.' };
    const filename = `${crypto.randomUUID()}.${ext}`;
    fs.writeFileSync(path.join(dir, filename), file.buffer, { mode: 0o600 });
    return { filename };
  }

  function remove(filename) {
    if (!filename || !/^[0-9a-f-]{36}\.(png|jpg|webp)$/.test(filename)) return;
    fs.rm(path.join(dir, filename), { force: true }, () => {});
  }

  function send(res, filename) {
    if (!filename || !/^[0-9a-f-]{36}\.(png|jpg|webp)$/.test(filename)) return res.status(404).end();
    const ext = filename.split('.').pop();
    const full = path.join(dir, filename);
    if (!fs.existsSync(full)) return res.status(404).end();
    res.setHeader('Content-Type', TYPES[ext].mime);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', 'inline; filename="avatar"');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.setHeader('Cache-Control', 'private, no-store');
    fs.createReadStream(full).pipe(res);
  }

  return { parser, store, remove, send };
}

module.exports = { createUpload, detectType };
