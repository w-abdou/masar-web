'use strict';
/**
 * Journey Details (FR6) + paying a fare.
 * SR12: route data is HMAC-signed; a tampered row is refused and raises an alert.
 * SR6: the fare comes from the database, never from the client.
 */
const express = require('express');
const v = require('../security/validate');
const { routeChecksum } = require('../db');
const fmt = require('../format');

module.exports = function journeyRoutes(ctx) {
  const { db, rbac, audit, crypto } = ctx;
  const r = express.Router();

  const q = {
    route: db.prepare('SELECT * FROM routes WHERE id = ?'),
    first: db.prepare('SELECT * FROM routes ORDER BY id LIMIT 1'),
    balance: db.prepare('SELECT COALESCE(SUM(amount_piastres), 0) b FROM ledger WHERE user_id = ?'),
    insTx: db.prepare(`INSERT INTO ledger (user_id, amount_piastres, kind, title, subtitle, icon, idempotency_key, created_at)
      VALUES (?, ?, 'fare', ?, ?, ?, ?, ?)`),
  };

  function loadVerified(req, id) {
    const row = id ? q.route.get(id) : q.first.get();
    if (!row) return { missing: true };
    if (routeChecksum(crypto, row) !== row.checksum) {
      audit.log(req, 'integrity.route', 'mismatch', { severity: 'alert', details: { route_id: row.id } });
      return { tampered: true };
    }
    return { route: { ...row, modes: JSON.parse(row.modes), legs: JSON.parse(row.legs) } };
  }

  r.get('/journey', rbac.requireAuth, (req, res) => {
    const id = req.query.route ? v.id(req.query.route) : { value: null };
    if (id.error) return res.status(400).render('error', { title: 'Route not found', message: 'That route does not exist.', ref: null });
    const found = loadVerified(req, id.value);
    if (found.missing) return res.status(404).render('error', { title: 'Route not found', message: 'That route does not exist.', ref: null });
    if (found.tampered) {
      return res.status(503).render('error', { title: 'Route unavailable', message: 'This route failed an integrity check and has been withheld. Our team has been alerted.', ref: null });
    }
    const route = found.route;
    const when = v.oneOf(req.query.when, ['now', 'arrive'], 'now');
    let start = Date.now();
    let arriveInput = '';
    if (when === 'arrive' && /^([01]\d|2[0-3]):[0-5]\d$/.test(String(req.query.at || ''))) {
      arriveInput = req.query.at;
      const [h, m] = arriveInput.split(':').map(Number);
      // Build "today at h:m" in Cairo time.
      const cairoNow = new Date(new Date().toLocaleString('en-US', { timeZone: fmt.TZ }));
      const offset = Date.now() - cairoNow.getTime();
      const target = new Date(cairoNow); target.setHours(h, m, 0, 0);
      start = target.getTime() + offset - route.duration_min * 60000;
    }
    res.render('journey', {
      title: 'Journey Details', tab: 'journey', route, when, arriveInput,
      departAt: start, arriveAt: start + route.duration_min * 60000,
      idemKey: require('crypto').randomUUID(),
    });
  });

  r.post('/journey/:id/pay', rbac.requireAuth, (req, res) => {
    const id = v.id(req.params.id);
    const key = v.idempotencyKey((req.body || {}).idempotency_key);
    if (id.error || key.error) return res.status(400).render('error', { title: 'Payment not processed', message: key.error || id.error, ref: null });
    const found = loadVerified(req, id.value);
    if (!found.route) return res.status(404).render('error', { title: 'Route not found', message: 'That route does not exist.', ref: null });
    const fare = found.route.fare_piastres;                       // server-side price only
    const outcome = db.transaction(() => {
      if (q.balance.get(req.user.id).b < fare) return 'insufficient';
      try {
        q.insTx.run(req.user.id, -fare, `${found.route.modes.join(' + ')}`, `${found.route.origin} → ${found.route.destination}`, 'metro', key.value, Date.now());
        return 'ok';
      } catch (e) {
        if (String(e.code).startsWith('SQLITE_CONSTRAINT')) return 'duplicate';
        throw e;
      }
    })();
    audit.log(req, 'wallet.fare', outcome === 'ok' ? 'success' : outcome, { details: { route_id: id.value, amount: fare } });
    if (outcome === 'insufficient') return res.redirect(303, `/journey?route=${id.value}&err=insufficient`);
    res.redirect(303, outcome === 'ok' ? '/wallet?msg=paid' : '/wallet?msg=duplicate');
  });

  return r;
};
