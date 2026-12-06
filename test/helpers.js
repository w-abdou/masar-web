'use strict';
const os = require('os');
const fs = require('fs');
const path = require('path');
const request = require('supertest');
const { createApp } = require('../src/app');

const CITIZEN = { email: 'mohamed@example.com', password: 'Masar#Citizen2026' };
const CITIZEN2 = { email: 'sara@example.com', password: 'Masar#Citizen2026' };
const ADMIN = { email: 'admin@example.com', password: 'Station#Control2026' };

// Smallest valid 1x1 PNG
const PNG_1PX = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');

/** Fresh app + empty database in a temp folder for every test file. */
function makeApp(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'masar-test-'));
  const instance = createApp({
    dataDir: dir,
    bcryptCost: 4,              // fast hashing in tests only
    minFormMs: 0,
    logToConsole: false,
    port: 3000,
    rate: { loginPer15Min: 1000, signupPerHour: 1000, forgotPerHour: 1000, searchPerMin: 1000, globalPer15Min: 100000 },
    ...overrides,
  });
  instance.dir = dir;
  instance.cleanup = () => { instance.close(); fs.rmSync(dir, { recursive: true, force: true }); };
  return instance;
}

const csrfFrom = (html) => {
  const m = /name="_csrf" value="([^"]+)"/.exec(html);
  return m ? m[1] : null;
};
const fieldFrom = (html, name) => {
  const m = new RegExp(`name="${name}" value="([^"]+)"`).exec(html);
  return m ? m[1] : null;
};

async function tokenFor(agent, page) {
  const res = await agent.get(page);
  return csrfFrom(res.text);
}

async function login(app, creds) {
  const agent = request.agent(app);
  const csrf = await tokenFor(agent, '/signin');
  const res = await agent.post('/signin').type('form').send({ _csrf: csrf, email: creds.email, password: creds.password });
  if (res.status !== 303) throw new Error(`login failed for ${creds.email}: ${res.status}`);
  return agent;
}

function sessionCookie(res) {
  const raw = [].concat(res.headers['set-cookie'] || []).find((c) => c.startsWith('masar_sid='));
  return raw || null;
}

module.exports = { makeApp, csrfFrom, fieldFrom, tokenFor, login, sessionCookie, request, CITIZEN, CITIZEN2, ADMIN, PNG_1PX };
