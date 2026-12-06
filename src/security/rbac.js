'use strict';
/**
 * FR4 / SR5 – Authentication gate and Role-Based Access Control.
 * Ownership is enforced in the queries themselves: every wallet/profile query
 * is scoped with "WHERE user_id = req.user.id", never with an id from the client.
 */
function createRbac({ audit }) {
  function requireAuth(req, res, next) {
    if (req.user) return next();
    const reason = req.sessionExpired ? '?expired=1' : '';
    // Only redirect for page navigations; everything else gets a plain 401.
    if (req.method === 'GET') return res.redirect(303, `/signin${reason}`);
    return res.status(401).render('error', { title: 'Please sign in', message: 'Your session has ended. Please sign in again.', ref: null });
  }

  function requireGuest(req, res, next) {
    if (req.user) return res.redirect(303, '/home');
    next();
  }

  const requireRole = (...roles) => (req, res, next) => {
    if (!req.user) return requireAuth(req, res, next);
    if (roles.includes(req.user.role)) return next();
    audit.log(req, 'access.denied', 'failure', { severity: 'warn', details: { path: req.originalUrl.slice(0, 120), need: roles } });
    return res.status(403).render('error', { title: 'Access denied', message: 'You do not have permission to view this page.', ref: null });
  };

  return { requireAuth, requireGuest, requireRole };
}

module.exports = { createRbac };
