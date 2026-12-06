'use strict';
/**
 * Splash, Sign Up, Sign In, email verification, forgot/reset password, sign out.
 * Implements SR1, SR2, SR3, SR4, SR11 and FR1–FR3.
 */
const express = require('express');
const crypto = require('crypto');
const v = require('../security/validate');
const { checkPolicy, POLICY_TEXT } = require('../security/password');
const { randomToken, sha256 } = require('../security/crypto');

const GENERIC_LOGIN_ERROR = 'Incorrect email or password.';

module.exports = function authRoutes(ctx) {
  const { db, config, audit, sessions, passwords, rbac, limiters, mailer } = ctx;
  const r = express.Router();

  const q = {
    userByEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
    userById: db.prepare('SELECT * FROM users WHERE id = ?'),
    failed: db.prepare('UPDATE users SET failed_logins = ? , locked_until = ? WHERE id = ?'),
    okLogin: db.prepare('UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?'),
    insUser: db.prepare(`INSERT INTO users (email, password_hash, full_name, role, email_verified, password_changed_at, created_at)
      VALUES (?, ?, ?, 'citizen', 0, ?, ?)`),
    insCard: db.prepare('INSERT INTO cards (user_id, card_number_enc, last4, valid_thru) VALUES (?,?,?,?)'),
    delTokens: db.prepare('DELETE FROM email_tokens WHERE user_id = ? AND purpose = ? AND used_at IS NULL'),
    insToken: db.prepare('INSERT INTO email_tokens (user_id, token_hash, purpose, expires_at) VALUES (?,?,?,?)'),
    getToken: db.prepare('SELECT * FROM email_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?'),
    useToken: db.prepare('UPDATE email_tokens SET used_at = ? WHERE id = ?'),
    recentToken: db.prepare('SELECT 1 FROM email_tokens WHERE user_id = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?'),
    verify: db.prepare('UPDATE users SET email_verified = 1 WHERE id = ?'),
    setPw: db.prepare('UPDATE users SET password_hash = ?, password_changed_at = ?, failed_logins = 0, locked_until = 0 WHERE id = ?'),
    emailTaken: db.prepare('SELECT 1 FROM users WHERE email = ?'),
    applyEmail: db.prepare('UPDATE users SET email = pending_email, pending_email = NULL, email_verified = 1 WHERE id = ?'),
  };

  function issueToken(userId, purpose, minutes) {
    q.delTokens.run(userId, purpose);
    const raw = randomToken(32);
    q.insToken.run(userId, sha256(raw), purpose, Date.now() + minutes * 60000);
    return raw;
  }
  ctx.issueToken = issueToken;

  const link = (p, token) => `${config.publicUrl}${p}?token=${encodeURIComponent(token)}`;

  // --- Bot protection for sign-up (SR11): honeypot field + signed form-timing trap.
  const formStamp = () => { const ts = String(Date.now()); return `${ts}.${ctx.crypto.mac(`signup:${ts}`).slice(0, 32)}`; };
  function looksLikeBot(body) {
    if (body.website) return 'honeypot';
    const [ts, mac] = String(body._t || '').split('.');
    if (!ts || !mac || ctx.crypto.mac(`signup:${ts}`).slice(0, 32) !== mac) return 'bad-stamp';
    const age = Date.now() - Number(ts);
    if (age < (config.minFormMs ?? 2000)) return 'too-fast';
    if (age > 2 * 3600000) return 'stale';
    return null;
  }

  // ---------------- Splash ----------------
  r.get('/', (req, res) => res.render('splash', { title: 'Masar' }));

  // ---------------- Sign In ----------------
  r.get('/signin', rbac.requireGuest, sessions.ensure, (req, res) => {
    const notice = res.locals.notice || (req.query.expired ? ctx.messages.msg('expired') : null);
    res.render('signin', { title: 'Sign In', email: '', error: null, notice });
  });

  r.post('/signin', limiters.login, rbac.requireGuest, async (req, res) => {
    const body = req.body || {};
    const emailCheck = v.email(body.email);
    const password = typeof body.password === 'string' ? body.password.slice(0, 200) : '';
    const fail = (status = 401) => res.status(status).render('signin', {
      title: 'Sign In', email: emailCheck.value || '', error: GENERIC_LOGIN_ERROR, notice: null,
    });

    const user = emailCheck.value ? q.userByEmail.get(emailCheck.value) : null;
    const now = Date.now();

    // Always run bcrypt so response time is the same for unknown emails (SR3).
    const pwOk = await passwords.verify(password, user ? user.password_hash : null);

    if (!user) {
      audit.log(req, 'auth.login', 'failure', { email: emailCheck.value, details: { reason: 'unknown_email' } });
      audit.checkFailureBurst(req, 'auth.login');
      return fail();
    }
    if (user.locked_until > now) {
      audit.log(req, 'auth.login', 'failure', { user, details: { reason: 'locked' } });
      audit.checkFailureBurst(req, 'auth.login');
      return fail();
    }
    if (!pwOk) {
      const failures = user.failed_logins + 1;
      if (failures >= config.lockout.maxFailures) {
        q.failed.run(0, now + config.lockout.lockMinutes * 60000, user.id);
        audit.log(req, 'auth.lockout', 'locked', { user, severity: 'alert', details: { minutes: config.lockout.lockMinutes } });
        mailer.send(user.email, 'Masar: sign-in paused on your account',
          `We noticed ${failures} failed sign-in attempts. Sign-in is paused for ${config.lockout.lockMinutes} minutes.\nIf this wasn't you, reset your password: ${config.publicUrl}/forgot`);
      } else {
        q.failed.run(failures, 0, user.id);
      }
      audit.log(req, 'auth.login', 'failure', { user, details: { reason: 'bad_password', failures } });
      audit.checkFailureBurst(req, 'auth.login');
      return fail();
    }
    if (!user.email_verified) {
      if (!q.recentToken.get(user.id, 'verify', now + 50 * 60000)) {
        const t = issueToken(user.id, 'verify', 60);
        mailer.send(user.email, 'Verify your Masar account', `Confirm your email to start using Masar:\n${link('/verify', t)}\n\nThis link expires in 60 minutes.`);
      }
      audit.log(req, 'auth.login', 'failure', { user, details: { reason: 'unverified' } });
      return res.status(403).render('signin', { title: 'Sign In', email: user.email, error: null, notice: ctx.messages.msg('verify_first') });
    }

    q.okLogin.run(user.id);
    sessions.signIn(req, res, user.id);          // new session id → no fixation
    audit.log(req, 'auth.login', 'success', { user });
    res.redirect(303, user.role === 'admin' ? '/admin' : '/home');
  });

  // ---------------- Sign Up ----------------
  r.get('/signup', rbac.requireGuest, sessions.ensure, (req, res) => {
    res.render('signup', { title: 'Create Account', form: {}, errors: {}, policy: POLICY_TEXT, stamp: formStamp() });
  });

  r.post('/signup', limiters.signup, rbac.requireGuest, async (req, res) => {
    const body = req.body || {};
    const bot = looksLikeBot(body);
    if (bot) {
      audit.log(req, 'auth.signup', 'blocked', { severity: 'warn', details: { reason: bot } });
      // Pretend it worked – do not teach the bot what tripped.
      return res.redirect(303, '/signin?msg=verify_sent');
    }

    const name = v.fullName(body.full_name);
    const email = v.email(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    const errors = {};
    if (name.error) errors.full_name = name.error;
    if (email.error) errors.email = email.error;
    const pwProblems = checkPolicy(password, { email: email.value, name: name.value });
    if (pwProblems.length) errors.password = pwProblems.join(' ');
    if (body.terms !== 'on') errors.terms = 'You must agree to the Terms of Service and Privacy Policy.';

    if (Object.keys(errors).length) {
      audit.log(req, 'auth.signup', 'failure', { email: email.value, details: { fields: Object.keys(errors) } });
      return res.status(400).render('signup', {
        title: 'Create Account', errors, policy: POLICY_TEXT, stamp: formStamp(),
        form: { full_name: typeof body.full_name === 'string' ? body.full_name.slice(0, 80) : '', email: typeof body.email === 'string' ? body.email.slice(0, 254) : '', terms: body.terms === 'on' },
      });
    }

    // Hash in both branches so timing does not reveal existing accounts.
    const hash = await passwords.hash(password);
    const existing = q.userByEmail.get(email.value);
    if (existing) {
      mailer.send(existing.email, 'Someone tried to create a Masar account with your email',
        `Someone tried to sign up with this email address. If it was you, sign in or reset your password: ${config.publicUrl}/forgot`);
      audit.log(req, 'auth.signup', 'duplicate', { email: email.value });
    } else {
      const now = Date.now();
      const id = db.transaction(() => {
        const uid = q.insUser.run(email.value, hash, name.value, now, now).lastInsertRowid;
        const pan = `5078${String(crypto.randomInt(0, 1e12)).padStart(12, '0')}`;
        const exp = new Date(); exp.setFullYear(exp.getFullYear() + 3);
        q.insCard.run(uid, ctx.crypto.encrypt(pan), pan.slice(-4), `${String(exp.getMonth() + 1).padStart(2, '0')}/${String(exp.getFullYear()).slice(-2)}`);
        return uid;
      })();
      const t = issueToken(id, 'verify', 60);
      mailer.send(email.value, 'Verify your Masar account', `Welcome to Masar, ${name.value}!\nConfirm your email to start using Masar:\n${link('/verify', t)}\n\nThis link expires in 60 minutes.`);
      audit.log(req, 'auth.signup', 'success', { email: email.value, details: { user_id: id } });
    }
    // Same response either way (SR3) and redirect to Sign In (FR2).
    res.redirect(303, '/signin?msg=verify_sent');
  });

  // ---------------- Email verification / email change ----------------
  r.get('/verify', (req, res) => {
    const tok = v.token(req.query.token);
    const row = tok.value ? q.getToken.get(sha256(tok.value), Date.now()) : null;
    if (!row || !['verify', 'change_email'].includes(row.purpose)) {
      audit.log(req, 'auth.verify', 'failure', { details: { reason: 'bad_token' } });
      return res.status(400).render('error', { title: 'Link not valid', message: ctx.messages.err('bad_link'), ref: null });
    }
    const user = q.userById.get(row.user_id);
    q.useToken.run(Date.now(), row.id);
    if (row.purpose === 'verify') {
      q.verify.run(user.id);
      audit.log(req, 'auth.verify', 'success', { user });
      return res.redirect(303, '/signin?msg=verified');
    }
    if (!user.pending_email || q.emailTaken.get(user.pending_email)) {
      return res.status(400).render('error', { title: 'Link not valid', message: ctx.messages.err('bad_link'), ref: null });
    }
    const old = user.email;
    q.applyEmail.run(user.id);
    sessions.revokeAll(user.id);               // sign out everywhere after an email change
    audit.log(req, 'profile.email_change', 'success', { user, details: { from: old.replace(/(.{2}).*@/, '$1***@'), to: user.pending_email.replace(/(.{2}).*@/, '$1***@') } });
    mailer.send(old, 'Your Masar email was changed', `The email on your Masar account was changed. If this wasn't you, contact support immediately.`);
    res.redirect(303, '/signin?msg=email_changed');
  });

  // ---------------- Forgot / reset password ----------------
  r.get('/forgot', rbac.requireGuest, sessions.ensure, (req, res) => res.render('forgot', { title: 'Forgot Password', error: null }));

  r.post('/forgot', limiters.forgot, rbac.requireGuest, (req, res) => {
    const email = v.email((req.body || {}).email);
    if (email.value) {
      const user = q.userByEmail.get(email.value);
      if (user) {
        const t = issueToken(user.id, 'reset', 30);
        mailer.send(user.email, 'Reset your Masar password', `Use this link within 30 minutes to choose a new password:\n${link('/reset', t)}\n\nIf you did not ask for this, ignore this email.`);
      }
      audit.log(req, 'auth.reset_request', user ? 'sent' : 'unknown', { email: email.value });
    }
    res.redirect(303, '/signin?msg=reset_sent');   // generic either way (SR3)
  });

  r.get('/reset', sessions.ensure, (req, res) => {
    const tok = v.token(req.query.token);
    const row = tok.value ? q.getToken.get(sha256(tok.value), Date.now()) : null;
    if (!row || row.purpose !== 'reset') return res.status(400).render('error', { title: 'Link not valid', message: ctx.messages.err('bad_link'), ref: null });
    res.render('reset', { title: 'Choose a new password', token: tok.value, error: null, policy: POLICY_TEXT });
  });

  r.post('/reset', async (req, res) => {
    const body = req.body || {};
    const tok = v.token(body.token);
    const row = tok.value ? q.getToken.get(sha256(tok.value), Date.now()) : null;
    if (!row || row.purpose !== 'reset') return res.status(400).render('error', { title: 'Link not valid', message: ctx.messages.err('bad_link'), ref: null });
    const user = q.userById.get(row.user_id);
    const pw = typeof body.password === 'string' ? body.password : '';
    let problems = checkPolicy(pw, { email: user.email, name: user.full_name });
    if (pw !== body.confirm) problems = problems.concat('The passwords do not match.');
    if (problems.length) return res.status(400).render('reset', { title: 'Choose a new password', token: tok.value, error: problems.join(' '), policy: POLICY_TEXT });

    q.setPw.run(await passwords.hash(pw), Date.now(), user.id);
    q.useToken.run(Date.now(), row.id);
    q.verify.run(user.id);                     // they proved control of the inbox
    sessions.revokeAll(user.id);
    audit.log(req, 'auth.password_reset', 'success', { user });
    mailer.send(user.email, 'Your Masar password was changed', 'Your password was just reset. If this wasn\'t you, contact support immediately.');
    res.redirect(303, '/signin?msg=reset');
  });

  // ---------------- Sign out ----------------
  r.post('/signout', rbac.requireAuth, (req, res) => {
    audit.log(req, 'auth.logout', 'success');
    sessions.destroy(req, res);
    res.setHeader('Clear-Site-Data', '"cache", "storage"');
    res.redirect(303, '/signin?msg=signedout');
  });

  return r;
};
