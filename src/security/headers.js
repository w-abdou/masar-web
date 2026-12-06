'use strict';
/**
 * Secure HTTP Headers (extra control) via helmet, plus no-store caching for
 * every authenticated page so personal data is not kept in browser/proxy caches (SR9).
 */
const helmet = require('helmet');

function securityHeaders(config) {
  const csp = {
    useDefaults: false,
    directives: {
      'default-src': ["'self'"],
      'script-src': ["'self'"],
      'style-src': ["'self'"],
      'img-src': ["'self'", 'data:'],
      'font-src': ["'self'"],
      'connect-src': ["'self'"],
      'object-src': ["'none'"],
      'base-uri': ["'self'"],
      'form-action': ["'self'"],
      'frame-ancestors': ["'none'"],
    },
  };
  if (config.https) csp.directives['upgrade-insecure-requests'] = [];

  return helmet({
    contentSecurityPolicy: csp,
    strictTransportSecurity: config.https ? { maxAge: 31536000, includeSubDomains: true } : false,
    referrerPolicy: { policy: 'same-origin' },   // 'no-referrer' would make browsers send "Origin: null" on form posts
    crossOriginEmbedderPolicy: false,
    xFrameOptions: { action: 'deny' },
  });
}

function extraHeaders(req, res, next) {
  res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=(), payment=(), usb=()');
  next();
}

/** After session load: private pages must never be cached. */
function noStoreWhenAuthed(req, res, next) {
  if (req.user || req.path.startsWith('/admin') || req.path.startsWith('/profile') || req.path.startsWith('/wallet')) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
  }
  next();
}

module.exports = { securityHeaders, extraHeaders, noStoreWhenAuthed };
