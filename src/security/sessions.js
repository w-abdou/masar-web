'use strict';
/**
 * SR4 / SR14 – Session management + Secure Cookie Configuration.
 *  - 256-bit random token in the cookie; only its SHA-256 is stored server-side.
 *  - Idle timeout + absolute timeout; validated on EVERY request.
 *  - New session on sign-in (prevents session fixation).
 *  - Revoked on sign-out, password change, email change and account deletion.
 *  - Cookie: HttpOnly, SameSite=Strict, Path=/, Secure + __Host- prefix on HTTPS.
 */
const { randomToken, sha256 } = require('./crypto');

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k && !(k in out)) {
      try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
    }
  }
  return out;
}

const USER_COLUMNS = `id, email, pending_email, full_name, role, email_verified, avatar_file, pref_push, pref_email,
  pref_dark, pref_lang, phone_enc, home_place_enc, work_place_enc, password_changed_at, created_at`;

function createSessions(db, config) {
  const cookieName = config.https ? '__Host-masar_sid' : 'masar_sid';
  const idleMs = config.session.idleMinutes * 60000;
  const absMs = config.session.absoluteHours * 3600000;
  const anonMs = config.session.anonMinutes * 60000;

  const q = {
    get: db.prepare('SELECT * FROM sessions WHERE id_hash = ?'),
    ins: db.prepare(`INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, last_seen, expires_at, ip, user_agent)
      VALUES (?,?,?,?,?,?,?,?)`),
    touch: db.prepare('UPDATE sessions SET last_seen = ? WHERE id_hash = ?'),
    del: db.prepare('DELETE FROM sessions WHERE id_hash = ?'),
    delUser: db.prepare('DELETE FROM sessions WHERE user_id = ?'),
    delUserExcept: db.prepare('DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?'),
    user: db.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE id = ?`),
    purge: db.prepare('DELETE FROM sessions WHERE expires_at < ? OR (user_id IS NULL AND last_seen < ?) OR (user_id IS NOT NULL AND last_seen < ?)'),
  };

  function setCookie(res, token, maxAgeSec) {
    const parts = [`${cookieName}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict'];
    if (config.https) parts.push('Secure');
    if (maxAgeSec !== undefined) parts.push(`Max-Age=${maxAgeSec}`);
    res.append('Set-Cookie', parts.join('; '));
  }
  function clearCookie(res) { setCookie(res, '', 0); }

  function create(req, res, userId) {
    const token = randomToken(32);
    const now = Date.now();
    const expires = now + (userId ? absMs : anonMs);
    q.ins.run(sha256(token), userId, randomToken(32), now, now, expires, req.ip, String(req.get('user-agent') || '').slice(0, 200));
    setCookie(res, token, userId ? Math.floor(absMs / 1000) : undefined);
    req.session = q.get.get(sha256(token));
    req.user = userId ? q.user.get(userId) : null;
    res.locals.csrfToken = req.session.csrf_token;
    return req.session;
  }

  /** Middleware: validate the session cookie on every request. */
  function load(req, res, next) {
    req.session = null;
    req.user = null;
    const token = parseCookies(req.headers.cookie)[cookieName];
    if (token && /^[A-Za-z0-9_-]{43}$/.test(token)) {
      const id = sha256(token);
      const s = q.get.get(id);
      const now = Date.now();
      if (s) {
        const idleLimit = s.user_id ? idleMs : anonMs;
        let valid = now < s.expires_at && now - s.last_seen < idleLimit;
        let user = null;
        if (valid && s.user_id) {
          user = q.user.get(s.user_id);
          // Session created before the last password change → revoked
          if (!user || user.password_changed_at > s.created_at) valid = false;
        }
        if (valid) {
          q.touch.run(now, id);
          req.session = s;
          req.user = user;
        } else {
          q.del.run(id);
          clearCookie(res);
          req.sessionExpired = Boolean(s.user_id);
        }
      } else {
        clearCookie(res);
      }
    } else if (token) {
      clearCookie(res);
    }
    res.locals.csrfToken = req.session ? req.session.csrf_token : null;
    res.locals.user = req.user;
    next();
  }

  /** Guarantee an (anonymous) session so forms have a CSRF token. */
  function ensure(req, res, next) {
    if (!req.session) create(req, res, null);
    next();
  }

  function signIn(req, res, userId) {
    if (req.session) q.del.run(req.session.id_hash);   // rotate: old id is dead
    const s = create(req, res, userId);
    res.locals.user = req.user;
    return s;
  }

  function destroy(req, res) {
    if (req.session) q.del.run(req.session.id_hash);
    req.session = null;
    req.user = null;
    clearCookie(res);
  }

  const revokeAll = (userId) => q.delUser.run(userId);
  const revokeOthers = (userId, keepHash) => q.delUserExcept.run(userId, keepHash);
  const purgeExpired = () => { const now = Date.now(); q.purge.run(now, now - anonMs, now - idleMs); };

  return { load, ensure, signIn, destroy, revokeAll, revokeOthers, purgeExpired, cookieName, parseCookies };
}

module.exports = { createSessions, parseCookies };
