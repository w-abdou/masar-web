'use strict';
/**
 * SR2 / SR13 – Rate limiting (extra control: Login Rate Limiting).
 * Per-IP limits on sign-in, sign-up, password reset, route search and a global cap.
 * Per-ACCOUNT lockout after repeated failures lives in routes/auth.js.
 */
const { rateLimit } = require('express-rate-limit');

function createLimiters(config, audit) {
  const make = (name, windowMs, limit, message) => rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: (req, res) => {
      audit.log(req, 'rate.limited', 'failure', { severity: 'warn', details: { limiter: name, path: req.path } });
      res.status(429).render('error', { title: 'Too many requests', message, ref: null });
    },
  });

  return {
    login: make('login', 15 * 60000, config.rate.loginPer15Min, 'Too many sign-in attempts from your network. Please wait 15 minutes and try again.'),
    signup: make('signup', 60 * 60000, config.rate.signupPerHour, 'Too many accounts created from your network. Please try again later.'),
    forgot: make('forgot', 60 * 60000, config.rate.forgotPerHour, 'Too many password reset requests. Please try again later.'),
    search: make('search', 60000, config.rate.searchPerMin, 'You are searching too quickly. Please wait a minute.'),
    global: make('global', 15 * 60000, config.rate.globalPer15Min, 'Too many requests. Please slow down.'),
  };
}

module.exports = { createLimiters };
