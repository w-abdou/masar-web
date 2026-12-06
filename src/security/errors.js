'use strict';
/**
 * Secure Error Handling (extra control).
 * Users see a generic message plus a reference id; the details (stack trace,
 * error code) are written only to the server log and the audit log.
 */
const crypto = require('crypto');

function notFound(req, res) {
  res.status(404).render('error', { title: 'Page not found', message: 'We could not find that page.', ref: null });
}

function createErrorHandler({ audit }) {
  // eslint-disable-next-line no-unused-vars
  return function errorHandler(err, req, res, next) {
    let status = Number(err.status || err.statusCode) || 500;
    if (status < 400 || status > 599) status = 500;
    const ref = crypto.randomBytes(4).toString('hex').toUpperCase();

    let message = 'Something went wrong on our side. Please try again later.';
    if (err.type === 'entity.too.large' || err.code === 'LIMIT_FILE_SIZE') { status = 413; message = 'The data you sent is too large.'; }
    else if (err.type === 'entity.parse.failed' || err.type === 'encoding.unsupported') { status = 400; message = 'The request could not be read.'; }
    else if (err.name === 'MulterError') { status = 400; message = 'The upload could not be accepted.'; }
    else if (status >= 400 && status < 500) { message = 'The request could not be processed.'; }

    // Full detail stays on the server.
    console.error(`[error ${ref}] ${req.method} ${req.originalUrl} -> ${status}:`, status >= 500 ? err.stack : err.message);
    try {
      audit.log(req, 'app.error', 'failure', { severity: status >= 500 ? 'warn' : 'info', details: { ref, status, path: req.path } });
    } catch { /* never let logging break the error page */ }

    if (res.headersSent) return;
    res.status(status).render('error', { title: status >= 500 ? 'Unexpected error' : 'Request error', message, ref });
  };
}

module.exports = { notFound, createErrorHandler };
