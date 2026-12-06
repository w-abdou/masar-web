'use strict';
/**
 * Admin area – RBAC protected (SR5, SR12).
 * Only admins may change station/route data; every write re-signs the row and is audited.
 */
const express = require('express');
const v = require('../security/validate');
const { routeChecksum } = require('../db');

module.exports = function adminRoutes(ctx) {
  const { db, rbac, audit, crypto } = ctx;
  const r = express.Router();
  r.use(rbac.requireRole('admin'));

  const q = {
    users: db.prepare('SELECT id, email, full_name, role, email_verified, locked_until, created_at FROM users ORDER BY id'),
    counts: db.prepare(`SELECT (SELECT COUNT(*) FROM users) users,
      (SELECT COUNT(*) FROM sessions WHERE user_id IS NOT NULL) sessions,
      (SELECT COUNT(*) FROM audit_log WHERE severity = 'alert' AND ts > ?) alerts,
      (SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login' AND outcome = 'failure' AND ts > ?) failed`),
    alerts: db.prepare("SELECT * FROM audit_log WHERE severity IN ('warn','alert') ORDER BY id DESC LIMIT 8"),
    unlock: db.prepare('UPDATE users SET locked_until = 0, failed_logins = 0 WHERE id = ?'),
    setRole: db.prepare('UPDATE users SET role = ? WHERE id = ?'),
    user: db.prepare('SELECT id, email, role FROM users WHERE id = ?'),
    admins: db.prepare("SELECT COUNT(*) c FROM users WHERE role = 'admin'"),
    stations: db.prepare('SELECT * FROM stations ORDER BY id'),
    routes: db.prepare('SELECT * FROM routes ORDER BY id'),
    route: db.prepare('SELECT * FROM routes WHERE id = ?'),
    updStation: db.prepare('UPDATE stations SET status = ?, crowd = ?, next_min = ? WHERE id = ?'),
    updRoute: db.prepare('UPDATE routes SET duration_min = ?, fare_piastres = ?, crowd = ?, checksum = ?, updated_by = ?, updated_at = ? WHERE id = ?'),
  };

  r.get('/', (req, res) => {
    const day = Date.now() - 86400000;
    res.render('admin/dashboard', {
      title: 'Admin', counts: q.counts.get(day, day), alerts: q.alerts.all(), users: q.users.all(),
      chain: audit.verifyChain(), now: Date.now(),
    });
  });

  r.post('/users/:id/unlock', (req, res) => {
    const id = v.id(req.params.id);
    const target = id.value && q.user.get(id.value);
    if (!target) return res.status(404).render('error', { title: 'Not found', message: 'User not found.', ref: null });
    q.unlock.run(target.id);
    audit.log(req, 'admin.unlock', 'success', { details: { target: target.id } });
    res.redirect(303, '/admin?msg=unlocked');
  });

  r.post('/users/:id/role', (req, res) => {
    const id = v.id(req.params.id);
    const role = v.oneOf((req.body || {}).role, ['citizen', 'admin'], null);
    const target = id.value && q.user.get(id.value);
    if (!target || !role) return res.status(400).render('error', { title: 'Invalid request', message: 'Invalid user or role.', ref: null });
    if (target.id === req.user.id) return res.redirect(303, '/admin?err=self_role');
    if (target.role === 'admin' && role !== 'admin' && q.admins.get().c <= 1) return res.redirect(303, '/admin?err=last_admin');
    q.setRole.run(role, target.id);
    ctx.sessions.revokeAll(target.id);          // privileges change → force a fresh sign-in
    audit.log(req, 'admin.role_change', 'success', { severity: 'warn', details: { target: target.id, from: target.role, to: role } });
    res.redirect(303, '/admin?msg=role_changed');
  });

  r.get('/network', (req, res) => {
    const routes = q.routes.all().map((x) => ({ ...x, modes: JSON.parse(x.modes), intact: routeChecksum(crypto, x) === x.checksum }));
    res.render('admin/network', { title: 'Network data', stations: q.stations.all(), routes });
  });

  r.post('/stations/:id', (req, res) => {
    const b = req.body || {};
    const id = v.id(req.params.id);
    const status = v.oneOf(b.status, ['active', 'delayed', 'closed'], null);
    const crowd = v.oneOf(b.crowd, ['low', 'medium', 'high'], null);
    const next = /^\d{1,2}$/.test(String(b.next_min || '')) ? Number(b.next_min) : null;
    if (id.error || !status || !crowd || next === null) return res.status(400).render('error', { title: 'Invalid data', message: 'Check the station values and try again.', ref: null });
    const info = q.updStation.run(status, crowd, next, id.value);
    if (!info.changes) return res.status(404).render('error', { title: 'Not found', message: 'Station not found.', ref: null });
    audit.log(req, 'admin.station_update', 'success', { details: { station: id.value, status, crowd, next } });
    res.redirect(303, '/admin/network?msg=network_saved');
  });

  r.post('/routes/:id', (req, res) => {
    const b = req.body || {};
    const id = v.id(req.params.id);
    const row = id.value && q.route.get(id.value);
    const duration = /^\d{1,3}$/.test(String(b.duration_min || '')) ? Number(b.duration_min) : 0;
    const fare = v.amount(b.fare, 1, 100);
    const crowd = v.oneOf(b.crowd, ['low', 'medium', 'high'], null);
    if (!row || duration < 1 || duration > 300 || fare.error || !crowd) {
      return res.status(400).render('error', { title: 'Invalid data', message: 'Check the route values and try again.', ref: null });
    }
    const updated = { ...row, duration_min: duration, fare_piastres: fare.value, crowd };
    q.updRoute.run(duration, fare.value, crowd, routeChecksum(crypto, updated), req.user.id, Date.now(), row.id);
    audit.log(req, 'admin.route_update', 'success', { details: { route: row.id, duration, fare: fare.value, crowd } });
    res.redirect(303, '/admin/network?msg=network_saved');
  });

  r.get('/audit', (req, res) => {
    const severity = v.oneOf(req.query.severity, ['all', 'info', 'warn', 'alert'], 'all');
    const rows = severity === 'all'
      ? db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT 200').all()
      : db.prepare('SELECT * FROM audit_log WHERE severity = ? ORDER BY id DESC LIMIT 200').all(severity);
    res.render('admin/audit', { title: 'Audit log', rows, severity, chain: audit.verifyChain() });
  });

  return r;
};
