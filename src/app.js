'use strict';
const express = require('express');
const path = require('path');

const { loadConfig } = require('./config');
const { openDb, seed } = require('./db');
const { createCrypto } = require('./security/crypto');
const { createAudit } = require('./security/audit');
const { createSessions } = require('./security/sessions');
const { createCsrf } = require('./security/csrf');
const { createPasswords } = require('./security/password');
const { createRbac } = require('./security/rbac');
const { createLimiters } = require('./security/rateLimit');
const { createUpload } = require('./security/upload');
const { securityHeaders, extraHeaders, noStoreWhenAuthed } = require('./security/headers');
const { notFound, createErrorHandler } = require('./security/errors');
const { createMailer } = require('./mailer');
const messages = require('./messages');
const fmt = require('./format');

function createApp(overrides = {}) {
  const config = loadConfig(overrides);
  if (!config.publicUrl) config.publicUrl = `${config.https ? 'https' : 'http'}://localhost:${config.port}`;

  const db = openDb(config);
  const crypto = createCrypto(config);
  seed(db, crypto, config);

  const audit = createAudit(db, crypto, config);
  const sessions = createSessions(db, config);
  const csrf = createCsrf({ audit, multipartRoutes: ['/profile/avatar'] });
  const passwords = createPasswords(config);
  const rbac = createRbac({ audit });
  const limiters = createLimiters(config, audit);
  const upload = createUpload(config);
  const mailer = createMailer(config);

  const ctx = { config, db, crypto, audit, sessions, csrf, passwords, rbac, limiters, upload, mailer, messages };

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', false);           // req.ip is the real socket address; X-Forwarded-For is ignored
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, '..', 'views'));
  if (config.env === 'production') app.set('view cache', true);

  app.use(securityHeaders(config));
  app.use(extraHeaders);
  app.use(express.static(path.join(__dirname, '..', 'public'), { index: false, dotfiles: 'deny', maxAge: '1h' }));
  app.use(limiters.global);
  app.use(sessions.load);
  app.use(noStoreWhenAuthed);
  app.use(express.urlencoded({ extended: false, limit: '20kb', parameterLimit: 30 }));
  app.use(express.json({ limit: '20kb' }));
  app.use(csrf.protect);

  app.use((req, res, next) => {
    res.locals.fmt = fmt;
    res.locals.path = req.path;
    res.locals.notice = messages.msg(req.query.msg);
    res.locals.alert = messages.err(req.query.err);
    res.locals.dark = Boolean(req.user && req.user.pref_dark);
    res.locals.lang = req.user ? req.user.pref_lang : 'en';
    next();
  });

  app.use(require('./routes/auth')(ctx));
  app.use(require('./routes/home')(ctx));
  app.use(require('./routes/journey')(ctx));
  app.use(require('./routes/wallet')(ctx));
  app.use(require('./routes/profile')(ctx));
  app.use('/admin', require('./routes/admin')(ctx));

  app.use(notFound);
  app.use(createErrorHandler({ audit }));

  const timer = setInterval(() => sessions.purgeExpired(), 5 * 60000);
  timer.unref();

  return { app, ctx, close: () => { clearInterval(timer); db.close(); } };
}

module.exports = { createApp };
