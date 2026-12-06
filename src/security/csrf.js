'use strict';
/**
 * CSRF protection (extra control #1).
 *  - Synchronizer token: a random per-session token must be sent with every
 *    state-changing request (hidden form field "_csrf" or "X-CSRF-Token" header).
 *  - Origin / Referer check as defence in depth.
 *  - SameSite=Strict session cookie (see sessions.js) as a third layer.
 */
const { safeEqual } = require('./crypto');

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

function createCsrf({ audit, multipartRoutes = [] }) {
  function originOk(req) {
    const expected = `${req.protocol}://${req.get('host')}`;
    const origin = req.get('origin');
    if (origin) return origin === expected;
    const referer = req.get('referer');
    if (referer) {
      try { return new URL(referer).origin === expected; } catch { return false; }
    }
    return true; // non-browser clients: token check below still applies
  }

  function tokenOk(req) {
    const sent = (req.body && typeof req.body._csrf === 'string' && req.body._csrf) || req.get('x-csrf-token');
    return Boolean(req.session && sent && safeEqual(sent, req.session.csrf_token));
  }

  function reject(req, res) {
    audit.log(req, 'csrf.reject', 'failure', { severity: 'warn', details: { path: req.path, method: req.method } });
    res.status(403).render('error', {
      title: 'Request blocked',
      message: 'This form has expired or did not come from Masar. Please go back, reload the page and try again.',
      ref: null,
    });
  }

  /** Global middleware – runs after the urlencoded/json body parsers. */
  function protect(req, res, next) {
    if (SAFE.has(req.method)) return next();
    if (!originOk(req)) return reject(req, res);
    const isMultipart = /^multipart\//i.test(req.get('content-type') || '');
    if (isMultipart) {
      // Only routes that verify the token themselves AFTER parsing may accept multipart.
      if (multipartRoutes.includes(req.path)) return next();
      return reject(req, res);
    }
    if (!tokenOk(req)) return reject(req, res);
    next();
  }

  /** For multipart routes: call after multer has parsed the body. */
  function verifyAfterParse(req, res, next) {
    if (!tokenOk(req)) return reject(req, res);
    next();
  }

  return { protect, verifyAfterParse };
}

module.exports = { createCsrf };
