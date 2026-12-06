'use strict';
/**
 * Profile (FR8–FR10).
 * SR14: changing password/email and deleting the account require the current password.
 * SR9:  phone and saved places are encrypted; deletion erases files, rows and browser data.
 * Secure File Upload: profile photo (see security/upload.js).
 */
const express = require('express');
const v = require('../security/validate');
const { checkPolicy, POLICY_TEXT } = require('../security/password');

module.exports = function profileRoutes(ctx) {
  const { db, rbac, audit, passwords, sessions, crypto, upload, csrf, mailer, config } = ctx;
  const r = express.Router();

  const q = {
    full: db.prepare('SELECT * FROM users WHERE id = ?'),
    stats: db.prepare("SELECT COUNT(CASE WHEN kind = 'fare' THEN 1 END) trips, COALESCE(SUM(amount_piastres),0) balance FROM ledger WHERE user_id = ?"),
    info: db.prepare('UPDATE users SET full_name = ?, phone_enc = ?, home_place_enc = ?, work_place_enc = ? WHERE id = ?'),
    prefs: db.prepare('UPDATE users SET pref_push = ?, pref_email = ?, pref_dark = ?, pref_lang = ? WHERE id = ?'),
    setPw: db.prepare('UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?'),
    pending: db.prepare('UPDATE users SET pending_email = ? WHERE id = ?'),
    taken: db.prepare('SELECT 1 FROM users WHERE email = ?'),
    avatar: db.prepare('UPDATE users SET avatar_file = ? WHERE id = ?'),
    admins: db.prepare("SELECT COUNT(*) c FROM users WHERE role = 'admin'"),
    del: db.prepare('DELETE FROM users WHERE id = ?'),
    failed: db.prepare('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?'),
  };

  function render(req, res, status = 200, extra = {}) {
    const u = q.full.get(req.user.id);
    const s = q.stats.get(u.id);
    res.status(status).render('profile', {
      title: 'Profile', tab: 'profile', policy: POLICY_TEXT,
      profile: {
        full_name: u.full_name, email: u.email, pending_email: u.pending_email, role: u.role,
        phone: crypto.decrypt(u.phone_enc) || '', home: crypto.decrypt(u.home_place_enc) || '', work: crypto.decrypt(u.work_place_enc) || '',
        joined: u.created_at, avatar: Boolean(u.avatar_file),
        push: u.pref_push, emailUpd: u.pref_email, dark: u.pref_dark, lang: u.pref_lang,
      },
      trips: s.trips, balance: s.balance, errors: {}, open: null,
      ...extra,
    });
  }

  /** Re-authentication with the current password (SR14). Repeated failures lock the account. */
  async function reauth(req, res, password) {
    const u = q.full.get(req.user.id);
    if (await passwords.verify(typeof password === 'string' ? password : '', u.password_hash)) {
      q.failed.run(0, 0, u.id);
      return true;
    }
    const failures = u.failed_logins + 1;
    audit.log(req, 'auth.reauth', 'failure', { details: { failures } });
    audit.checkFailureBurst(req, 'auth.reauth');
    if (failures >= config.lockout.maxFailures) {
      q.failed.run(0, Date.now() + config.lockout.lockMinutes * 60000, u.id);
      audit.log(req, 'auth.lockout', 'locked', { severity: 'alert', details: { via: 'reauth' } });
      sessions.revokeAll(u.id);
      sessions.destroy(req, res);
      res.redirect(303, '/signin?expired=1');
      return null;
    }
    q.failed.run(failures, 0, u.id);
    return false;
  }

  r.get('/profile', rbac.requireAuth, (req, res) => render(req, res, 200, { open: v.oneOf(req.query.edit, ['info', 'password', 'email', 'delete'], null) }));

  r.post('/profile/info', rbac.requireAuth, (req, res) => {
    const b = req.body || {};
    const name = v.fullName(b.full_name);
    const phone = b.phone ? v.phone(b.phone) : { value: null };
    const home = v.place(b.home_place);
    const work = v.place(b.work_place);
    const errors = {};
    if (name.error) errors.full_name = name.error;
    if (phone.error) errors.phone = phone.error;
    if (home.error) errors.home_place = home.error;
    if (work.error) errors.work_place = work.error;
    if (Object.keys(errors).length) return render(req, res, 400, { errors, open: 'info' });
    q.info.run(name.value, crypto.encrypt(phone.value), crypto.encrypt(home.value), crypto.encrypt(work.value), req.user.id);
    audit.log(req, 'profile.update', 'success', { details: { fields: ['full_name', 'phone', 'home_place', 'work_place'] } });
    res.redirect(303, '/profile?msg=saved');
  });

  r.post('/profile/password', rbac.requireAuth, async (req, res) => {
    const b = req.body || {};
    const ok = await reauth(req, res, b.current_password);
    if (ok === null) return;
    if (!ok) return render(req, res, 400, { errors: { current_password: ctx.messages.err('reauth') }, open: 'password' });
    const u = q.full.get(req.user.id);
    const pw = typeof b.new_password === 'string' ? b.new_password : '';
    let problems = checkPolicy(pw, { email: u.email, name: u.full_name });
    if (pw === b.current_password) problems = problems.concat('Choose a password you have not used here before.');
    if (pw !== b.confirm_password) problems = problems.concat('The new passwords do not match.');
    if (problems.length) return render(req, res, 400, { errors: { new_password: problems.join(' ') }, open: 'password' });

    q.setPw.run(await passwords.hash(pw), Date.now(), u.id);
    sessions.revokeAll(u.id);
    sessions.signIn(req, res, u.id);          // fresh session for this device only
    audit.log(req, 'profile.password_change', 'success');
    mailer.send(u.email, 'Your Masar password was changed', 'Your password was just changed and other devices were signed out. If this wasn\'t you, reset your password now.');
    res.redirect(303, '/profile?msg=password_changed');
  });

  r.post('/profile/email', rbac.requireAuth, async (req, res) => {
    const b = req.body || {};
    const ok = await reauth(req, res, b.current_password);
    if (ok === null) return;
    if (!ok) return render(req, res, 400, { errors: { email_password: ctx.messages.err('reauth') }, open: 'email' });
    const email = v.email(b.new_email);
    if (email.error) return render(req, res, 400, { errors: { new_email: email.error }, open: 'email' });
    if (email.value === req.user.email) return render(req, res, 400, { errors: { new_email: 'That is already your email address.' }, open: 'email' });

    if (q.taken.get(email.value)) {
      // Do not reveal that the address belongs to someone else.
      mailer.send(email.value, 'Masar email change request', 'Someone tried to move a Masar account to this address, but it already has an account. No change was made.');
    } else {
      q.pending.run(email.value, req.user.id);
      const t = ctx.issueToken(req.user.id, 'change_email', 60);
      mailer.send(email.value, 'Confirm your new Masar email', `Confirm this address for your Masar account:\n${config.publicUrl}/verify?token=${t}\n\nThis link expires in 60 minutes.`);
      mailer.send(req.user.email, 'Masar email change requested', 'A request was made to change the email on your account. If this wasn\'t you, change your password now.');
    }
    audit.log(req, 'profile.email_change', 'requested');
    res.redirect(303, '/profile?msg=email_pending');
  });

  r.post('/profile/preferences', rbac.requireAuth, (req, res) => {
    const b = req.body || {};
    q.prefs.run(v.checkbox(b.push), v.checkbox(b.email_updates), v.checkbox(b.dark_mode), v.oneOf(b.lang, ['en', 'ar'], 'en'), req.user.id);
    audit.log(req, 'profile.preferences', 'success');
    res.redirect(303, '/profile?msg=saved');
  });

  r.post('/profile/clear-cache', rbac.requireAuth, (req, res) => {
    res.setHeader('Clear-Site-Data', '"cache", "storage"');
    audit.log(req, 'profile.clear_cache', 'success');
    res.redirect(303, '/profile?msg=cache_cleared');
  });

  // Multipart: parse first (memory only), THEN check the CSRF token, THEN validate the bytes.
  r.post('/profile/avatar', rbac.requireAuth, (req, res, next) => {
    upload.parser(req, res, (err) => {
      if (err) {
        audit.log(req, 'profile.avatar', 'rejected', { details: { reason: err.code || 'parse' } });
        return res.redirect(303, `/profile?err=${err.code === 'LIMIT_FILE_SIZE' ? 'upload_size' : 'upload_invalid'}`);
      }
      next();
    });
  }, csrf.verifyAfterParse, (req, res) => {
    if (req.uploadRejected) {
      audit.log(req, 'profile.avatar', 'rejected', { details: { reason: 'type' } });
      return res.redirect(303, '/profile?err=upload_invalid');
    }
    if (!req.file) return res.redirect(303, '/profile?err=upload_missing');
    const saved = upload.store(req.file);
    if (saved.error) {
      audit.log(req, 'profile.avatar', 'rejected', { severity: 'warn', details: { reason: saved.error } });
      return res.redirect(303, '/profile?err=upload_invalid');
    }
    const old = q.full.get(req.user.id).avatar_file;
    q.avatar.run(saved.filename, req.user.id);
    upload.remove(old);
    audit.log(req, 'profile.avatar', 'success');
    res.redirect(303, '/profile?msg=avatar_saved');
  });

  r.get('/profile/avatar', rbac.requireAuth, (req, res) => upload.send(res, q.full.get(req.user.id).avatar_file));

  r.post('/profile/delete', rbac.requireAuth, async (req, res) => {
    const b = req.body || {};
    const ok = await reauth(req, res, b.current_password);
    if (ok === null) return;
    if (!ok) return render(req, res, 400, { errors: { delete_password: ctx.messages.err('reauth') }, open: 'delete' });
    if (b.confirm !== 'DELETE') return render(req, res, 400, { errors: { delete_confirm: 'Type DELETE to confirm.' }, open: 'delete' });
    const u = q.full.get(req.user.id);
    if (u.role === 'admin' && q.admins.get().c <= 1) return res.redirect(303, '/profile?err=last_admin');

    audit.log(req, 'account.delete', 'success', { details: { user_id: u.id } });
    upload.remove(u.avatar_file);
    sessions.revokeAll(u.id);
    q.del.run(u.id);                             // cascades: sessions, tokens, card, ledger
    mailer.send(u.email, 'Your Masar account was deleted', 'Your account and its data have been deleted. We\'re sorry to see you go.');
    sessions.destroy(req, res);
    res.setHeader('Clear-Site-Data', '"cache", "cookies", "storage"');
    res.redirect(303, '/signin?msg=deleted');
  });

  return r;
};
