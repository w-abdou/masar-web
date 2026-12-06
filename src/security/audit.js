'use strict';
/**
 * SR10 – Security logging & monitoring.
 *  - Append-only table (SQLite triggers block UPDATE/DELETE).
 *  - Each row carries an HMAC hash chained to the previous row, so any edit
 *    made outside the app (e.g. with a DB editor after dropping the triggers)
 *    is detected by verifyChain().
 *  - Repeated failures raise an "alert" entry and a console warning.
 */
const GENESIS = '0'.repeat(64);

function maskEmail(email) {
  if (!email) return null;
  const [local, domain] = String(email).split('@');
  if (!domain) return '***';
  return `${local.slice(0, 2)}***@${domain}`;
}

function createAudit(db, crypto, config) {
  const lastStmt = db.prepare('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1');
  const insStmt = db.prepare(`INSERT INTO audit_log (ts, user_id, actor, action, outcome, severity, ip, user_agent, details, prev_hash, hash)
    VALUES (@ts,@user_id,@actor,@action,@outcome,@severity,@ip,@user_agent,@details,@prev_hash,@hash)`);

  const rowMaterial = (r) => JSON.stringify([r.ts, r.user_id, r.actor, r.action, r.outcome, r.severity, r.ip, r.user_agent, r.details, r.prev_hash]);

  const write = db.transaction((entry) => {
    const prev = lastStmt.get();
    const row = { ...entry, prev_hash: prev ? prev.hash : GENESIS };
    row.hash = crypto.mac(rowMaterial(row));
    insStmt.run(row);
    return row;
  });

  function log(req, action, outcome, { user = null, email = null, severity = 'info', details = null } = {}) {
    const u = user || (req && req.user) || null;
    const entry = {
      ts: Date.now(),
      user_id: u ? u.id : null,
      actor: maskEmail(u ? u.email : email),
      action,
      outcome,
      severity,
      ip: req ? req.ip : null,
      user_agent: req ? String(req.get('user-agent') || '').slice(0, 200) : null,
      details: details ? JSON.stringify(details).slice(0, 1000) : null,
    };
    write(entry);
    if (config.logToConsole && severity !== 'info') {
      console.warn(`[security:${severity}] ${action} ${outcome} ip=${entry.ip} actor=${entry.actor || '-'}`);
    }
    return entry;
  }

  /** Raise one alert per window when an IP keeps failing (monitoring). */
  function checkFailureBurst(req, action) {
    const since = Date.now() - config.alerts.windowMinutes * 60000;
    const { c } = db.prepare("SELECT COUNT(*) c FROM audit_log WHERE action = ? AND outcome = 'failure' AND ip = ? AND ts > ?")
      .get(action, req.ip, since);
    if (c >= config.alerts.failedLoginThreshold) {
      const already = db.prepare("SELECT 1 FROM audit_log WHERE action = 'security.alert' AND ip = ? AND ts > ? AND details LIKE ?")
        .get(req.ip, since, `%${action}%`);
      if (!already) {
        log(req, 'security.alert', 'raised', { severity: 'alert', details: { reason: `${c} failed ${action} attempts in ${config.alerts.windowMinutes} min`, source: action } });
      }
    }
  }

  function verifyChain() {
    let prev = GENESIS;
    let count = 0;
    for (const r of db.prepare('SELECT * FROM audit_log ORDER BY id').iterate()) {
      if (r.prev_hash !== prev || crypto.mac(rowMaterial(r)) !== r.hash) {
        return { ok: false, brokenAt: r.id, count };
      }
      prev = r.hash;
      count++;
    }
    return { ok: true, count };
  }

  return { log, checkFailureBurst, verifyChain };
}

module.exports = { createAudit, maskEmail };
