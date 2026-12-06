'use strict';
/**
 * Tickets / Digital Wallet (FR7).
 * SR5: every query is scoped to req.user.id (no IDOR).
 * SR6: balance = SUM(ledger) on the server; top-ups use a unique idempotency key.
 * SR9: only the last 4 digits of the card are ever sent to the browser.
 */
const express = require('express');
const crypto = require('crypto');
const v = require('../security/validate');

module.exports = function walletRoutes(ctx) {
  const { db, rbac, audit, config } = ctx;
  const r = express.Router();

  const q = {
    card: db.prepare('SELECT last4, valid_thru FROM cards WHERE user_id = ?'),
    balance: db.prepare('SELECT COALESCE(SUM(amount_piastres), 0) b FROM ledger WHERE user_id = ?'),
    recent: db.prepare('SELECT * FROM ledger WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT ?'),
    tx: db.prepare('SELECT * FROM ledger WHERE id = ? AND user_id = ?'),
    txExists: db.prepare('SELECT user_id FROM ledger WHERE id = ?'),
    monthFares: db.prepare("SELECT COUNT(*) c, COALESCE(SUM(-amount_piastres),0) s FROM ledger WHERE user_id = ? AND kind = 'fare' AND created_at >= ?"),
    insTopup: db.prepare(`INSERT INTO ledger (user_id, amount_piastres, kind, title, subtitle, icon, idempotency_key, created_at)
      VALUES (?, ?, 'topup', 'Add Funds', 'Masar Pass top-up', 'wallet', ?, ?)`),
  };

  function walletView(req, res, status = 200, formError = null) {
    const monthStart = new Date(); monthStart.setDate(1); monthStart.setHours(0, 0, 0, 0);
    const m = q.monthFares.get(req.user.id, monthStart.getTime());
    res.status(status).render('wallet', {
      title: 'Tickets', tab: 'tickets',
      card: q.card.get(req.user.id) || { last4: '----', valid_thru: '--/--' },
      balance: q.balance.get(req.user.id).b,
      recent: q.recent.all(req.user.id, 6),
      monthTrips: m.c,
      idemKey: crypto.randomUUID(),
      limits: config.wallet,
      formError,
    });
  }

  r.get('/wallet', rbac.requireAuth, (req, res) => walletView(req, res));

  r.post('/wallet/topup', rbac.requireAuth, (req, res) => {
    const body = req.body || {};
    const amount = v.amount(body.amount, config.wallet.minTopUp, config.wallet.maxTopUp);
    const key = v.idempotencyKey(body.idempotency_key);
    if (amount.error || key.error) {
      audit.log(req, 'wallet.topup', 'rejected', { details: { reason: 'validation' } });
      return walletView(req, res, 400, amount.error || key.error);
    }
    // Any "balance" or "price" field the client sends is simply ignored.
    const outcome = db.transaction(() => {
      if (q.balance.get(req.user.id).b + amount.value > config.wallet.maxBalance * 100) return 'cap';
      try {
        q.insTopup.run(req.user.id, amount.value, key.value, Date.now());
        return 'ok';
      } catch (e) {
        if (String(e.code).startsWith('SQLITE_CONSTRAINT')) return 'duplicate';
        throw e;
      }
    })();
    audit.log(req, 'wallet.topup', outcome === 'ok' ? 'success' : outcome, { details: { amount: amount.value, key: key.value } });
    if (outcome === 'cap') return res.redirect(303, '/wallet?err=balance_cap');
    res.redirect(303, outcome === 'ok' ? '/wallet?msg=topup' : '/wallet?msg=duplicate');
  });

  r.get('/wallet/history', rbac.requireAuth, (req, res) => {
    res.render('history', { title: 'Transit History', tab: 'tickets', items: q.recent.all(req.user.id, 200) });
  });

  r.get('/wallet/tx/:id', rbac.requireAuth, (req, res) => {
    const id = v.id(req.params.id);
    const tx = id.value ? q.tx.get(id.value, req.user.id) : null;
    if (!tx) {
      const other = id.value ? q.txExists.get(id.value) : null;
      if (other) audit.log(req, 'access.idor_blocked', 'failure', { severity: 'warn', details: { resource: 'ledger', id: id.value } });
      // Same 404 whether the record is someone else's or does not exist.
      return res.status(404).render('error', { title: 'Not found', message: 'We could not find that transaction.', ref: null });
    }
    res.render('receipt', { title: 'Receipt', tab: 'tickets', tx });
  });

  return r;
};
