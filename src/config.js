'use strict';
const path = require('path');

/**
 * Central configuration. Every value can be overridden with an environment
 * variable, and tests pass overrides straight into createApp().
 */
function loadConfig(overrides = {}) {
  const env = process.env;
  const https = (overrides.https ?? env.HTTPS) === true || env.HTTPS === '1';
  const base = {
    env: env.NODE_ENV || 'development',
    port: Number(env.PORT || 3000),
    https,
    // Used to build links in emails. Never taken from the request's Host header
    // (prevents password-reset link poisoning).
    publicUrl: env.PUBLIC_URL || null,
    dataDir: env.MASAR_DATA_DIR || path.join(__dirname, '..', 'data'),
    // 64 hex chars (32 bytes). If missing, a key is generated once and stored in data/.secret.key
    dataKey: env.DATA_KEY || null,

    session: {
      idleMinutes: Number(env.SESSION_IDLE_MIN || 15),      // SR4: short-lived
      absoluteHours: Number(env.SESSION_ABS_HOURS || 8),
      anonMinutes: 30,
    },
    lockout: {
      maxFailures: Number(env.LOCKOUT_MAX || 5),            // SR2
      lockMinutes: Number(env.LOCKOUT_MIN || 15),
    },
    rate: {
      loginPer15Min: Number(env.RL_LOGIN || 20),
      signupPerHour: Number(env.RL_SIGNUP || 10),
      forgotPerHour: Number(env.RL_FORGOT || 10),
      searchPerMin: Number(env.RL_SEARCH || 30),
      globalPer15Min: Number(env.RL_GLOBAL || 1000),
    },
    alerts: {
      windowMinutes: 10,
      failedLoginThreshold: 5,
    },
    upload: {
      maxBytes: 2 * 1024 * 1024,
    },
    wallet: {
      minTopUp: 10,
      maxTopUp: 2000,
      maxBalance: 10000,
    },
    bcryptCost: Number(env.BCRYPT_COST || 12),
    seedDemoData: env.SEED_DEMO !== '0',
    logToConsole: true,
  };
  return deepMerge(base, overrides);
}

function deepMerge(a, b) {
  const out = { ...a };
  for (const [k, v] of Object.entries(b || {})) {
    out[k] = v && typeof v === 'object' && !Array.isArray(v) && typeof a[k] === 'object'
      ? deepMerge(a[k], v) : v;
  }
  return out;
}

module.exports = { loadConfig };
