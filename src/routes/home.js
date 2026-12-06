'use strict';
/** Home – Route Planner (FR5). Search is validated (SR7) and rate limited (SR13). */
const express = require('express');
const v = require('../security/validate');

const likeEscape = (s) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

module.exports = function homeRoutes(ctx) {
  const { db, rbac, limiters, crypto } = ctx;
  const r = express.Router();

  const q = {
    search: db.prepare(`SELECT id, origin, destination, duration_min, modes FROM routes
      WHERE destination LIKE ? ESCAPE '\\' OR origin LIKE ? ESCAPE '\\' ORDER BY duration_min LIMIT 10`),
    stationsAll: db.prepare('SELECT * FROM stations ORDER BY distance_m LIMIT 3'),
    stationsKind: db.prepare('SELECT * FROM stations WHERE kind = ? ORDER BY distance_m LIMIT 3'),
    stationSearch: db.prepare(`SELECT * FROM stations WHERE name LIKE ? ESCAPE '\\' ORDER BY distance_m LIMIT 5`),
  };

  const searchLimiter = (req, res, next) => (req.query.q ? limiters.search(req, res, next) : next());

  r.get('/home', rbac.requireAuth, searchLimiter, (req, res) => {
    const term = v.search(req.query.q);
    const mode = v.oneOf(req.query.mode, ['all', 'metro', 'bus', 'monorail'], 'all');
    let results = null;
    let stationHits = [];
    if (term.value) {
      const like = `%${likeEscape(term.value)}%`;
      results = q.search.all(like, like).map((x) => ({ ...x, modes: JSON.parse(x.modes) }));
      stationHits = q.stationSearch.all(like);
    }
    const nearby = mode === 'all' ? q.stationsAll.all() : q.stationsKind.all(mode);
    const places = {
      home: crypto.decrypt(req.user.home_place_enc),
      work: crypto.decrypt(req.user.work_place_enc),
    };
    res.render('home', {
      title: 'Masar', tab: 'home', nearby, results, stationHits, places, mode,
      query: term.error ? '' : term.value,
      searchError: term.error || null,
      rawQuery: term.error && typeof req.query.q === 'string' ? req.query.q.slice(0, 60) : null,
    });
  });

  return r;
};
