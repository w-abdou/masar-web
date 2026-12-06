'use strict';
const { openDatabase } = require('./sqlite');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');

const SCHEMA = `
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  email           TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pending_email   TEXT,
  password_hash   TEXT NOT NULL,
  full_name       TEXT NOT NULL,
  phone_enc       TEXT,                       -- AES-256-GCM (SR9)
  home_place_enc  TEXT,                       -- location data is encrypted (A7)
  work_place_enc  TEXT,
  role            TEXT NOT NULL DEFAULT 'citizen' CHECK (role IN ('citizen','admin')),
  email_verified  INTEGER NOT NULL DEFAULT 0,
  failed_logins   INTEGER NOT NULL DEFAULT 0,
  locked_until    INTEGER NOT NULL DEFAULT 0,
  avatar_file     TEXT,
  pref_push       INTEGER NOT NULL DEFAULT 1,
  pref_email      INTEGER NOT NULL DEFAULT 1,
  pref_dark       INTEGER NOT NULL DEFAULT 0,
  pref_lang       TEXT NOT NULL DEFAULT 'en' CHECK (pref_lang IN ('en','ar')),
  password_changed_at INTEGER NOT NULL,
  created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  id_hash     TEXT PRIMARY KEY,               -- sha256 of the cookie value; raw token never stored
  user_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,
  csrf_token  TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  ip          TEXT,
  user_agent  TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS email_tokens (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  TEXT NOT NULL UNIQUE,
  purpose     TEXT NOT NULL CHECK (purpose IN ('verify','reset','change_email')),
  expires_at  INTEGER NOT NULL,
  used_at     INTEGER
);

CREATE TABLE IF NOT EXISTS cards (
  user_id         INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  card_number_enc TEXT NOT NULL,              -- full PAN encrypted, only last4 is ever shown
  last4           TEXT NOT NULL,
  valid_thru      TEXT NOT NULL
);

-- Wallet ledger (SR6): the balance is ALWAYS the server-side sum of this table.
CREATE TABLE IF NOT EXISTS ledger (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  amount_piastres INTEGER NOT NULL,           -- integer money, no float rounding
  kind            TEXT NOT NULL CHECK (kind IN ('topup','fare','charge')),
  title           TEXT NOT NULL,
  subtitle        TEXT,
  icon            TEXT NOT NULL DEFAULT 'bus',
  idempotency_key TEXT,
  created_at      INTEGER NOT NULL,
  UNIQUE (user_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS stations (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  name      TEXT NOT NULL,
  kind      TEXT NOT NULL CHECK (kind IN ('metro','bus','monorail')),
  lines     TEXT NOT NULL,
  status    TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','delayed','closed')),
  crowd     TEXT NOT NULL DEFAULT 'low' CHECK (crowd IN ('low','medium','high')),
  distance_m INTEGER NOT NULL DEFAULT 500,
  next_min  INTEGER NOT NULL DEFAULT 5
);

CREATE TABLE IF NOT EXISTS routes (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  origin        TEXT NOT NULL,
  destination   TEXT NOT NULL,
  duration_min  INTEGER NOT NULL,
  modes         TEXT NOT NULL,                -- JSON array
  legs          TEXT NOT NULL,                -- JSON array
  fare_piastres INTEGER NOT NULL,
  co2_saved_g   INTEGER NOT NULL,
  crowd         TEXT NOT NULL DEFAULT 'low',
  checksum      TEXT NOT NULL,                -- HMAC over the route data (SR12)
  updated_by    INTEGER,
  updated_at    INTEGER NOT NULL
);

-- SR10: append-only, hash-chained audit log
CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         INTEGER NOT NULL,
  user_id    INTEGER,
  actor      TEXT,
  action     TEXT NOT NULL,
  outcome    TEXT NOT NULL,
  severity   TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info','warn','alert')),
  ip         TEXT,
  user_agent TEXT,
  details    TEXT,
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_action_ts ON audit_log(action, ts);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
`;

function openDb(config) {
  fs.mkdirSync(config.dataDir, { recursive: true });
  fs.mkdirSync(path.join(config.dataDir, 'uploads'), { recursive: true });
  const db = openDatabase(path.join(config.dataDir, 'masar.db'));
  db.pragma('journal_mode = WAL');
  db.exec(SCHEMA);
  return db;
}

function routeChecksum(crypto, r) {
  const canonical = JSON.stringify([r.origin, r.destination, r.duration_min, r.modes, r.legs, r.fare_piastres, r.co2_saved_g, r.crowd]);
  return crypto.mac(canonical);
}

function seed(db, crypto, config) {
  const now = Date.now();
  const hasStations = db.prepare('SELECT COUNT(*) c FROM stations').get().c > 0;
  if (!hasStations) {
    const st = db.prepare('INSERT INTO stations (name, kind, lines, status, crowd, distance_m, next_min) VALUES (?,?,?,?,?,?,?)');
    [
      ['Sadat Station', 'metro', 'Line 1, Line 2', 'active', 'medium', 350, 2],
      ['Abdel Moneim Riad', 'bus', 'Hub', 'active', 'low', 500, 5],
      ['Stadium Station', 'metro', 'Line 3, Monorail', 'active', 'low', 1200, 4],
      ['CFC Station', 'monorail', 'Monorail East Nile', 'active', 'low', 2500, 6],
      ['Attaba Station', 'metro', 'Line 2, Line 3', 'delayed', 'high', 1800, 9],
      ['Ramses Station', 'metro', 'Line 1', 'active', 'high', 2100, 3],
      ['Heliopolis Square', 'metro', 'Line 3', 'active', 'medium', 3200, 7],
      ['Maadi Station', 'metro', 'Line 1', 'active', 'low', 6400, 4],
    ].forEach((s) => st.run(...s));
  }

  const hasRoutes = db.prepare('SELECT COUNT(*) c FROM routes').get().c > 0;
  if (!hasRoutes) {
    const routes = [
      {
        origin: 'Cairo Festival City', destination: 'Tahrir Square', duration_min: 48,
        modes: ['MONORAIL', 'LINE 3'], fare_piastres: 1500, co2_saved_g: 1400, crowd: 'low',
        legs: [
          { type: 'walk', title: 'Start at Cairo Festival City', detail: 'Walk 450m (6 min) to Monorail Station' },
          { type: 'ride', mode: 'monorail', line: 'Monorail East Nile', station: 'CFC Station', offset: 6, direction: 'Stadium', stops: 4, minutes: 18 },
          { type: 'transfer', title: 'Transfer at Stadium', detail: 'Walk to Metro Line 3 (5 min)', crowd: 'low', live: true },
          { type: 'ride', mode: 'metro', line: 'Metro Line 3', station: 'Stadium Station', offset: 29, direction: 'Rod El Farag', stops: 6, minutes: 15, onTime: true },
          { type: 'arrive', title: 'Arrive at Sadat (Tahrir Square)', detail: 'Exit via Gate 4 for Midan Tahrir' },
        ],
      },
      {
        origin: 'Heliopolis', destination: 'Ramses', duration_min: 31,
        modes: ['LINE 3'], fare_piastres: 1000, co2_saved_g: 900, crowd: 'medium',
        legs: [
          { type: 'walk', title: 'Start at Heliopolis', detail: 'Walk 300m (4 min) to Heliopolis Square' },
          { type: 'ride', mode: 'metro', line: 'Metro Line 3', station: 'Heliopolis Square', offset: 4, direction: 'Adly Mansour → Attaba', stops: 8, minutes: 20 },
          { type: 'transfer', title: 'Transfer at Attaba', detail: 'Walk to Line 2 (3 min)', crowd: 'high', live: true },
          { type: 'arrive', title: 'Arrive at Ramses', detail: 'Exit via Gate 1 for the railway station' },
        ],
      },
      {
        origin: 'Maadi', destination: 'Sadat', duration_min: 24,
        modes: ['LINE 1'], fare_piastres: 800, co2_saved_g: 700, crowd: 'low',
        legs: [
          { type: 'walk', title: 'Start at Maadi', detail: 'Walk 200m (3 min) to Maadi Station' },
          { type: 'ride', mode: 'metro', line: 'Metro Line 1', station: 'Maadi Station', offset: 3, direction: 'El Marg', stops: 9, minutes: 19, onTime: true },
          { type: 'arrive', title: 'Arrive at Sadat', detail: 'Exit via Gate 2 for Tahrir Square' },
        ],
      },
      {
        origin: 'Nasr City', destination: 'Abdel Moneim Riad', duration_min: 36,
        modes: ['BUS 402', 'LINE 3'], fare_piastres: 1200, co2_saved_g: 1100, crowd: 'medium',
        legs: [
          { type: 'walk', title: 'Start at Nasr City', detail: 'Walk 250m (3 min) to Bus 402 stop' },
          { type: 'ride', mode: 'bus', line: 'Bus 402 Express', station: 'Abbas El Akkad', offset: 3, direction: 'Downtown', stops: 7, minutes: 28 },
          { type: 'arrive', title: 'Arrive at Abdel Moneim Riad', detail: 'Hub exit to Corniche El Nil' },
        ],
      },
    ];
    const ins = db.prepare(`INSERT INTO routes (origin, destination, duration_min, modes, legs, fare_piastres, co2_saved_g, crowd, checksum, updated_at)
      VALUES (@origin,@destination,@duration_min,@modes,@legs,@fare_piastres,@co2_saved_g,@crowd,@checksum,@updated_at)`);
    for (const r of routes) {
      const row = { ...r, modes: JSON.stringify(r.modes), legs: JSON.stringify(r.legs), updated_at: now };
      row.checksum = routeChecksum(crypto, row);
      ins.run(row);
    }
  }

  if (!config.seedDemoData) return;
  const hasUsers = db.prepare('SELECT COUNT(*) c FROM users').get().c > 0;
  if (hasUsers) return;

  const cost = config.bcryptCost;
  const insUser = db.prepare(`INSERT INTO users (email, password_hash, full_name, phone_enc, home_place_enc, work_place_enc, role, email_verified, password_changed_at, created_at)
    VALUES (?,?,?,?,?,?,?,1,?,?)`);
  const insCard = db.prepare('INSERT INTO cards (user_id, card_number_enc, last4, valid_thru) VALUES (?,?,?,?)');
  const insTx = db.prepare('INSERT INTO ledger (user_id, amount_piastres, kind, title, subtitle, icon, created_at) VALUES (?,?,?,?,?,?,?)');

  const joined = new Date('2023-10-12T10:00:00Z').getTime();
  const demo = [
    { email: 'mohamed@example.com', pw: 'Masar#Citizen2026', name: 'Mohamed Abdou', phone: '+201234567899', home: 'Nasr City', work: 'Tahrir Square', role: 'citizen', card: '4532015112838842' },
    { email: 'sara@example.com', pw: 'Masar#Citizen2026', name: 'Sara Hassan', phone: '+201098765432', home: 'Maadi', work: 'Sadat', role: 'citizen', card: '4716108999716531' },
    { email: 'admin@example.com', pw: 'Station#Control2026', name: 'Masar Admin', phone: '+201000000000', home: null, work: null, role: 'admin', card: '4929123412341234' },
  ];
  const DAY = 86400000;
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const t = (dayOffset, h, m) => today.getTime() - dayOffset * DAY + (h * 60 + m) * 60000;

  db.transaction(() => {
    for (const u of demo) {
      const id = insUser.run(u.email, bcrypt.hashSync(u.pw, cost), u.name, crypto.encrypt(u.phone),
        crypto.encrypt(u.home), crypto.encrypt(u.work), u.role, now, joined).lastInsertRowid;
      insCard.run(id, crypto.encrypt(u.card), u.card.slice(-4), '12/28');
      if (u.email === 'mohamed@example.com') {
        // Matches the wireframe: balance EGP 250.00
        insTx.run(id, 22545, 'topup', 'Opening Balance', 'Masar Pass', 'wallet', t(30, 9, 0));
        insTx.run(id, 5000, 'topup', 'Auto-Top Up', 'From Primary Bank', 'wallet', t(1, 9, 0));
        insTx.run(id, -1820, 'charge', 'EV Charging Sta.', 'Station #12 - North', 'bolt', t(1, 18, 12));
        insTx.run(id, -275, 'fare', 'Subway Line B', 'Financial District', 'metro', t(0, 7, 45));
        insTx.run(id, -450, 'fare', 'Bus 402 - Express', 'Urban Hub Terminal', 'bus', t(0, 8, 14));
      } else {
        insTx.run(id, 10000, 'topup', 'Opening Balance', 'Masar Pass', 'wallet', t(5, 10, 0));
        insTx.run(id, -800, 'fare', 'Metro Line 1', 'Maadi → Sadat', 'metro', t(2, 8, 30));
      }
    }
  })();
}

module.exports = { openDb, seed, routeChecksum };
