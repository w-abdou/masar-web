'use strict';
/**
 * Masar automated security test suite.
 * Run: npm test            (spec output)
 *      npm run test:report (also writes reports/security-tests.xml)
 * Each test name starts with its test-case id (TC-xx) used in docs/TEST_CASES.md.
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { makeApp, csrfFrom, fieldFrom, tokenFor, login, sessionCookie, request, CITIZEN, CITIZEN2, ADMIN, PNG_1PX } = require('./helpers');

let inst; let app; let db;
before(() => { inst = makeApp(); app = inst.app; db = inst.ctx.db; });
after(() => inst.cleanup());

/** Sign up + verify a brand-new account (so destructive tests don't touch the demo users). */
async function newVerifiedUser(email, password = 'Blue#Harbor2026x') {
  const agent = request.agent(app);
  const page = await agent.get('/signup');
  await agent.post('/signup').type('form').send({
    _csrf: csrfFrom(page.text), _t: fieldFrom(page.text, '_t'), full_name: 'Test Rider', email, password, terms: 'on',
  });
  const mail = inst.ctx.mailer.sent.filter((m) => m.to === email).pop();
  const link = /\/verify\?token=([A-Za-z0-9_-]+)/.exec(mail.body)[1];
  await request(app).get(`/verify?token=${link}`);
  return { email, password };
}

// ---------------------------------------------------------------------------
describe('1. Secure HTTP headers & cookies', () => {
  it('TC-01 sends CSP, anti-framing, nosniff, referrer and permissions headers', async () => {
    const res = await request(app).get('/signin');
    const csp = res.headers['content-security-policy'];
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /script-src 'self'/);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.equal(res.headers['x-frame-options'], 'DENY');
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['referrer-policy'], 'same-origin');
    assert.match(res.headers['permissions-policy'], /geolocation=\(\)/);
    assert.equal(res.headers['x-powered-by'], undefined);
  });

  it('TC-02 session cookie is HttpOnly + SameSite=Strict and holds 256 bits of randomness', async () => {
    const res = await request(app).get('/signin');
    const c = sessionCookie(res);
    assert.ok(c, 'session cookie set');
    assert.match(c, /HttpOnly/);
    assert.match(c, /SameSite=Strict/);
    assert.match(c, /Path=\//);
    assert.match(c, /^masar_sid=[A-Za-z0-9_-]{43};/);
  });

  it('TC-03 authenticated pages are never cached', async () => {
    const agent = await login(app, CITIZEN);
    const res = await agent.get('/wallet');
    assert.equal(res.headers['cache-control'], 'no-store');
  });
});

// ---------------------------------------------------------------------------
describe('2. Authentication', () => {
  it('TC-04 guests are redirected from every protected page', async () => {
    for (const p of ['/home', '/journey', '/wallet', '/wallet/history', '/profile', '/admin']) {
      const res = await request(app).get(p);
      assert.equal(res.status, 303, p);
      assert.match(res.headers.location, /^\/signin/);
    }
  });

  it('TC-05 valid credentials sign in', async () => {
    const agent = await login(app, CITIZEN);
    const res = await agent.get('/home');
    assert.equal(res.status, 200);
    assert.match(res.text, /Nearby stations/i);
  });

  it('TC-06 wrong password and unknown email give the same generic error (no enumeration)', async () => {
    const a = request.agent(app);
    const t = await tokenFor(a, '/signin');
    const wrong = await a.post('/signin').type('form').send({ _csrf: t, email: CITIZEN2.email, password: 'Nope#12345678' });
    const unknown = await a.post('/signin').type('form').send({ _csrf: t, email: 'ghost@example.com', password: 'Nope#12345678' });
    assert.equal(wrong.status, 401);
    assert.equal(unknown.status, 401);
    assert.match(wrong.text, /Incorrect email or password/);
    assert.match(unknown.text, /Incorrect email or password/);
    db.prepare('UPDATE users SET failed_logins = 0 WHERE email = ?').run(CITIZEN2.email);
  });

  it('TC-07 account locks after 5 failures – even the correct password is refused', async () => {
    const u = await newVerifiedUser('lockme@example.com');
    const a = request.agent(app);
    const t = await tokenFor(a, '/signin');
    for (let i = 0; i < 5; i++) {
      await a.post('/signin').type('form').send({ _csrf: t, email: u.email, password: 'Wrong#Password99' });
    }
    const row = db.prepare('SELECT locked_until FROM users WHERE email = ?').get(u.email);
    assert.ok(row.locked_until > Date.now(), 'locked_until set');
    const res = await a.post('/signin').type('form').send({ _csrf: t, email: u.email, password: u.password });
    assert.equal(res.status, 401);
    const lockEvent = db.prepare("SELECT * FROM audit_log WHERE action = 'auth.lockout' ORDER BY id DESC").get();
    assert.equal(lockEvent.severity, 'alert');
  });

  it('TC-08 unverified accounts cannot sign in', async () => {
    const a = request.agent(app);
    const page = await a.get('/signup');
    await a.post('/signup').type('form').send({ _csrf: csrfFrom(page.text), _t: fieldFrom(page.text, '_t'), full_name: 'New Rider', email: 'unverified@example.com', password: 'Green#Valley2026', terms: 'on' });
    const t = await tokenFor(a, '/signin');
    const res = await a.post('/signin').type('form').send({ _csrf: t, email: 'unverified@example.com', password: 'Green#Valley2026' });
    assert.equal(res.status, 403);
    assert.match(res.text, /verify your email/i);
  });

  it('TC-09 password policy rejects weak and common passwords', async () => {
    const a = request.agent(app);
    for (const pw of ['short1!A', 'alllowercase123!', 'NoNumbers!!xx', 'Password123!', 'Aaaaaaa1!aaaa', 'Masar2026']) {
      const page = await a.get('/signup');
      const res = await a.post('/signup').type('form').send({ _csrf: csrfFrom(page.text), _t: fieldFrom(page.text, '_t'), full_name: 'Weak Pw', email: 'weak@example.com', password: pw, terms: 'on' });
      assert.equal(res.status, 400, `accepted weak password ${pw}`);
    }
    assert.equal(db.prepare('SELECT COUNT(*) c FROM users WHERE email = ?').get('weak@example.com').c, 0);
  });

  it('TC-10 sign-up with an existing email looks identical to a new sign-up', async () => {
    const a = request.agent(app);
    let page = await a.get('/signup');
    const dup = await a.post('/signup').type('form').send({ _csrf: csrfFrom(page.text), _t: fieldFrom(page.text, '_t'), full_name: 'Dup User', email: CITIZEN.email, password: 'Purple#Mountain26', terms: 'on' });
    page = await a.get('/signup');
    const fresh = await a.post('/signup').type('form').send({ _csrf: csrfFrom(page.text), _t: fieldFrom(page.text, '_t'), full_name: 'Fresh User', email: 'fresh@example.com', password: 'Purple#Mountain26', terms: 'on' });
    assert.equal(dup.status, fresh.status);
    assert.equal(dup.headers.location, fresh.headers.location);
  });

  it('TC-11 bots filling the honeypot are silently dropped', async () => {
    const a = request.agent(app);
    const page = await a.get('/signup');
    await a.post('/signup').type('form').send({ _csrf: csrfFrom(page.text), _t: fieldFrom(page.text, '_t'), website: 'http://spam', full_name: 'Bot Bot', email: 'bot@example.com', password: 'Purple#Mountain26', terms: 'on' });
    assert.equal(db.prepare('SELECT COUNT(*) c FROM users WHERE email = ?').get('bot@example.com').c, 0);
  });

  it('TC-12 passwords are stored as bcrypt hashes, never in plain text', () => {
    const row = db.prepare('SELECT password_hash FROM users WHERE email = ?').get(CITIZEN.email);
    assert.match(row.password_hash, /^\$2[aby]\$\d{2}\$/);
    assert.ok(!row.password_hash.includes(CITIZEN.password));
  });

  it('TC-13 forgot-password response is identical for known and unknown emails', async () => {
    const a = request.agent(app);
    const t = await tokenFor(a, '/forgot');
    const known = await a.post('/forgot').type('form').send({ _csrf: t, email: CITIZEN2.email });
    const unknown = await a.post('/forgot').type('form').send({ _csrf: t, email: 'nobody@example.com' });
    assert.equal(known.headers.location, unknown.headers.location);
  });
});

// ---------------------------------------------------------------------------
describe('3. SQL injection', () => {
  it('TC-14 classic login bypass payloads fail', async () => {
    const a = request.agent(app);
    const t = await tokenFor(a, '/signin');
    for (const email of ["' OR '1'='1' --", "admin@example.com'--", "' OR 1=1; DROP TABLE users; --", 'admin@example.com" OR ""="']) {
      const res = await a.post('/signin').type('form').send({ _csrf: t, email, password: "' OR '1'='1" });
      assert.equal(res.status, 401, email);
    }
    assert.ok(db.prepare('SELECT COUNT(*) c FROM users').get().c >= 3, 'users table still exists');
  });

  it('TC-15 search box treats SQL as plain text (parameterised LIKE)', async () => {
    const agent = await login(app, CITIZEN);
    const res = await agent.get('/home').query({ q: "Tahrir' OR 'a'='a" });
    assert.ok([200, 400].includes(res.status));
    assert.doesNotMatch(res.text, /SQLITE|syntax error|\$2[aby]\$/i);
    const union = await agent.get('/home').query({ q: "x' UNION SELECT email, password_hash FROM users --" });
    assert.doesNotMatch(union.text, /\$2[aby]\$|example\.com<\/strong>/);
    const ok = await agent.get('/home').query({ q: "Tahrir' --" });
    assert.equal(ok.status, 200);
    assert.doesNotMatch(ok.text, /Cairo Festival City → Tahrir/, 'injected comment must not change the query');
  });

  it('TC-16 numeric ids are validated, not concatenated', async () => {
    const agent = await login(app, CITIZEN);
    for (const id of ['1 OR 1=1', '1;DROP TABLE ledger', "1' --", '-1', '0x1']) {
      const res = await agent.get(`/wallet/tx/${encodeURIComponent(id)}`);
      assert.equal(res.status, 404, id);
    }
    const res = await agent.get('/journey?route=1%20OR%201=1');
    assert.equal(res.status, 400);
  });
});

// ---------------------------------------------------------------------------
describe('4. Cross-site scripting (XSS)', () => {
  it('TC-17 reflected XSS in search is escaped', async () => {
    const agent = await login(app, CITIZEN);
    const payload = '<img src=x onerror=alert(1)>';
    const res = await agent.get('/home').query({ q: payload });
    assert.ok(!res.text.includes(payload));
    assert.ok(res.text.includes('&lt;img src=x onerror=alert(1)&gt;'));
  });

  it('TC-18 script in sign-up name is rejected and not echoed raw', async () => {
    const a = request.agent(app);
    const page = await a.get('/signup');
    const res = await a.post('/signup').type('form').send({ _csrf: csrfFrom(page.text), _t: fieldFrom(page.text, '_t'), full_name: '<script>alert(1)</script>', email: 'xss@example.com', password: 'Purple#Mountain26', terms: 'on' });
    assert.equal(res.status, 400);
    assert.ok(!res.text.includes('<script>alert(1)</script>'));
    assert.ok(res.text.includes('&lt;script&gt;'));
  });

  it('TC-19 stored XSS via User-Agent is escaped in the admin audit log', async () => {
    const a = request.agent(app);
    const t = await tokenFor(a, '/signin');
    await a.post('/signin').set('User-Agent', '<script>alert("ua")</script>').type('form').send({ _csrf: t, email: 'x@example.com', password: 'bad' });
    const admin = await login(app, ADMIN);
    const res = await admin.get('/admin/audit');
    assert.equal(res.status, 200);
    assert.ok(!res.text.includes('<script>alert("ua")</script>'));
    assert.ok(res.text.includes('&lt;script&gt;alert(&#34;ua&#34;)&lt;/script&gt;'));
  });

  it('TC-20 profile fields reject markup', async () => {
    const agent = await login(app, CITIZEN2);
    const csrf = await tokenFor(agent, '/profile?edit=info');
    const res = await agent.post('/profile/info').type('form').send({ _csrf: csrf, full_name: 'Sara"><svg onload=alert(1)>', phone: '+201098765432', home_place: 'Maadi', work_place: 'Sadat' });
    assert.equal(res.status, 400);
  });
});

// ---------------------------------------------------------------------------
describe('5. Authorization & RBAC', () => {
  it('TC-21 citizens get 403 on every admin page and action', async () => {
    const agent = await login(app, CITIZEN);
    const csrf = await tokenFor(agent, '/profile');
    assert.equal((await agent.get('/admin')).status, 403);
    assert.equal((await agent.get('/admin/audit')).status, 403);
    assert.equal((await agent.get('/admin/network')).status, 403);
    const r1 = await agent.post('/admin/routes/1').type('form').send({ _csrf: csrf, duration_min: 1, fare: '1', crowd: 'low' });
    assert.equal(r1.status, 403);
    const r2 = await agent.post('/admin/users/1/role').type('form').send({ _csrf: csrf, role: 'admin' });
    assert.equal(r2.status, 403);
    assert.equal(db.prepare('SELECT role FROM users WHERE email = ?').get(CITIZEN.email).role, 'citizen');
    assert.ok(db.prepare("SELECT 1 FROM audit_log WHERE action = 'access.denied'").get());
  });

  it('TC-22 admins can reach the admin console', async () => {
    const agent = await login(app, ADMIN);
    assert.equal((await agent.get('/admin')).status, 200);
    assert.equal((await agent.get('/admin/network')).status, 200);
  });

  it("TC-23 IDOR: a user cannot open another user's transaction", async () => {
    const saraId = db.prepare('SELECT id FROM users WHERE email = ?').get(CITIZEN2.email).id;
    const saraTx = db.prepare('SELECT id FROM ledger WHERE user_id = ?').get(saraId).id;
    const agent = await login(app, CITIZEN);
    const res = await agent.get(`/wallet/tx/${saraTx}`);
    assert.equal(res.status, 404);
    assert.ok(!res.text.includes('Maadi → Sadat'));
    assert.ok(db.prepare("SELECT 1 FROM audit_log WHERE action = 'access.idor_blocked'").get());
    const sara = await login(app, CITIZEN2);
    assert.equal((await sara.get(`/wallet/tx/${saraTx}`)).status, 200);
  });

  it('TC-24 a client-supplied user id is ignored (profile is always the session owner)', async () => {
    const agent = await login(app, CITIZEN);
    const csrf = await tokenFor(agent, '/profile?edit=info');
    const saraId = db.prepare('SELECT id FROM users WHERE email = ?').get(CITIZEN2.email).id;
    await agent.post('/profile/info').type('form').send({ _csrf: csrf, user_id: saraId, id: saraId, full_name: 'Mohamed Abdou', phone: '+201234567899', home_place: 'Nasr City', work_place: 'Tahrir Square' });
    assert.equal(db.prepare('SELECT full_name FROM users WHERE id = ?').get(saraId).full_name, 'Sara Hassan');
  });
});

// ---------------------------------------------------------------------------
describe('6. Session management', () => {
  it('TC-25 session id changes at sign-in (no fixation)', async () => {
    const a = request.agent(app);
    const pre = sessionCookie(await a.get('/signin')).split(';')[0];
    const t = await tokenFor(a, '/signin');
    const res = await a.post('/signin').type('form').send({ _csrf: t, ...CITIZEN });
    const post = sessionCookie(res).split(';')[0];
    assert.notEqual(pre, post);
    const replay = await request(app).get('/home').set('Cookie', pre);
    assert.equal(replay.status, 303);
  });

  it('TC-26 sign-out invalidates the session on the server', async () => {
    const a = request.agent(app);
    const t = await tokenFor(a, '/signin');
    const res = await a.post('/signin').type('form').send({ _csrf: t, ...CITIZEN });
    const cookie = sessionCookie(res).split(';')[0];
    const csrf = await tokenFor(a, '/profile');
    const out = await a.post('/signout').type('form').send({ _csrf: csrf });
    assert.equal(out.status, 303);
    const replay = await request(app).get('/wallet').set('Cookie', cookie);
    assert.equal(replay.status, 303, 'old cookie must not work after sign-out');
  });

  it('TC-27 idle sessions expire', async () => {
    const agent = await login(app, CITIZEN);
    db.prepare('UPDATE sessions SET last_seen = ? WHERE user_id IS NOT NULL').run(Date.now() - 16 * 60000);
    const res = await agent.get('/wallet');
    assert.equal(res.status, 303);
    assert.match(res.headers.location, /expired=1/);
  });

  it('TC-28 changing the password signs out every other device', async () => {
    const u = await newVerifiedUser('pwchange@example.com');
    const laptop = await login(app, u);
    const phone = await login(app, u);
    const csrf = await tokenFor(phone, '/profile?edit=password');
    const res = await phone.post('/profile/password').type('form').send({ _csrf: csrf, current_password: u.password, new_password: 'Orange#Sunset2027', confirm_password: 'Orange#Sunset2027' });
    assert.equal(res.status, 303);
    assert.equal((await laptop.get('/wallet')).status, 303, 'other device signed out');
    assert.equal((await phone.get('/wallet')).status, 200, 'current device keeps a fresh session');
  });

  it('TC-29 raw session tokens are never stored in the database', async () => {
    const a = request.agent(app);
    const t = await tokenFor(a, '/signin');
    const res = await a.post('/signin').type('form').send({ _csrf: t, ...CITIZEN });
    const raw = sessionCookie(res).split(';')[0].split('=')[1];
    assert.equal(db.prepare('SELECT COUNT(*) c FROM sessions WHERE id_hash = ?').get(raw).c, 0);
  });

  it('TC-30 forged / malformed session cookies are rejected', async () => {
    for (const c of ['masar_sid=admin', 'masar_sid=' + 'A'.repeat(43), 'masar_sid=../../etc/passwd']) {
      const res = await request(app).get('/home').set('Cookie', c);
      assert.equal(res.status, 303, c);
    }
  });
});

// ---------------------------------------------------------------------------
describe('7. CSRF', () => {
  it('TC-31 POST without a token is blocked', async () => {
    const agent = await login(app, CITIZEN);
    const res = await agent.post('/wallet/topup').type('form').send({ amount: '100', idempotency_key: '11111111-1111-1111-1111-111111111111' });
    assert.equal(res.status, 403);
  });

  it('TC-32 a wrong or another session\'s token is blocked', async () => {
    const victim = await login(app, CITIZEN);
    const attacker = await login(app, CITIZEN2);
    const attackerToken = await tokenFor(attacker, '/wallet');
    const res = await victim.post('/wallet/topup').type('form').send({ _csrf: attackerToken, amount: '100', idempotency_key: '22222222-2222-2222-2222-222222222222' });
    assert.equal(res.status, 403);
    const res2 = await victim.post('/wallet/topup').type('form').send({ _csrf: 'x'.repeat(43), amount: '100', idempotency_key: '22222222-2222-2222-2222-222222222223' });
    assert.equal(res2.status, 403);
  });

  it('TC-33 cross-origin requests are blocked even with a valid token', async () => {
    const agent = await login(app, CITIZEN);
    const csrf = await tokenFor(agent, '/wallet');
    const res = await agent.post('/wallet/topup').set('Origin', 'https://evil.example').type('form').send({ _csrf: csrf, amount: '100', idempotency_key: '33333333-3333-3333-3333-333333333333' });
    assert.equal(res.status, 403);
  });

  it('TC-34 multipart cannot be used to skip the CSRF check', async () => {
    const agent = await login(app, CITIZEN);
    const res = await agent.post('/profile/delete').field('current_password', CITIZEN.password).field('confirm', 'DELETE');
    assert.equal(res.status, 403);
    const res2 = await agent.post('/profile/avatar').attach('avatar', PNG_1PX, { filename: 'a.png', contentType: 'image/png' });
    assert.equal(res2.status, 403, 'upload without token');
  });

  it('TC-35 state cannot be changed with GET', async () => {
    const agent = await login(app, CITIZEN);
    assert.equal((await agent.get('/signout')).status, 404);
    assert.equal((await agent.get('/wallet/topup?amount=100')).status, 404);
  });
});

// ---------------------------------------------------------------------------
describe('8. Input validation & business logic', () => {
  it('TC-36 top-up amount must be a sane number within limits', async () => {
    const agent = await login(app, CITIZEN2);
    for (const amount of ['-50', 'abc', '0', '5', '99999', '1e3', '100.999', '', '100; DROP TABLE ledger']) {
      const page = await agent.get('/wallet');
      const res = await agent.post('/wallet/topup').type('form').send({ _csrf: csrfFrom(page.text), idempotency_key: fieldFrom(page.text, 'idempotency_key'), amount });
      assert.equal(res.status, 400, `accepted amount "${amount}"`);
    }
  });

  it('TC-37 the client cannot set the balance or the price (SR6)', async () => {
    const agent = await login(app, CITIZEN2);
    const uid = db.prepare('SELECT id FROM users WHERE email = ?').get(CITIZEN2.email).id;
    const bal = () => db.prepare('SELECT SUM(amount_piastres) b FROM ledger WHERE user_id = ?').get(uid).b;
    const before = bal();
    let page = await agent.get('/wallet');
    await agent.post('/wallet/topup').type('form').send({ _csrf: csrfFrom(page.text), idempotency_key: fieldFrom(page.text, 'idempotency_key'), amount: '20', balance: '999999', amount_piastres: '99999999' });
    assert.equal(bal(), before + 2000);
    page = await agent.get('/journey?route=1');
    await agent.post('/journey/1/pay').type('form').send({ _csrf: csrfFrom(page.text), idempotency_key: fieldFrom(page.text, 'idempotency_key'), fare: '0.01', price: '0' });
    assert.equal(bal(), before + 2000 - 1500, 'fare taken from the database');
  });

  it('TC-38 replaying the same top-up request credits only once', async () => {
    const agent = await login(app, CITIZEN2);
    const uid = db.prepare('SELECT id FROM users WHERE email = ?').get(CITIZEN2.email).id;
    const page = await agent.get('/wallet');
    const body = { _csrf: csrfFrom(page.text), idempotency_key: fieldFrom(page.text, 'idempotency_key'), amount: '50' };
    const n = () => db.prepare("SELECT COUNT(*) c FROM ledger WHERE user_id = ? AND kind = 'topup'").get(uid).c;
    const before = n();
    await agent.post('/wallet/topup').type('form').send(body);
    const replay = await agent.post('/wallet/topup').type('form').send(body);
    assert.equal(n(), before + 1);
    assert.match(replay.headers.location, /duplicate/);
  });

  it('TC-39 HTTP parameter pollution (duplicate fields) is rejected', async () => {
    const a = request.agent(app);
    const t = await tokenFor(a, '/signin');
    const res = await a.post('/signin').type('form').send(`_csrf=${t}&email=${encodeURIComponent(CITIZEN.email)}&email=x%40y.com&password=${encodeURIComponent(CITIZEN.password)}`);
    assert.equal(res.status, 401);
  });

  it('TC-40 phone numbers must match the Egyptian mobile format', async () => {
    const agent = await login(app, CITIZEN2);
    const csrf = await tokenFor(agent, '/profile?edit=info');
    for (const phone of ['12345', '+1 555 0100', '+2010123456789999', '<b>01012345678</b>']) {
      const res = await agent.post('/profile/info').type('form').send({ _csrf: csrf, full_name: 'Sara Hassan', phone, home_place: '', work_place: '' });
      assert.equal(res.status, 400, phone);
    }
  });
});

// ---------------------------------------------------------------------------
describe('9. Secure file upload', () => {
  async function upload(agent, buf, filename, contentType) {
    const csrf = await tokenFor(agent, '/profile');
    return agent.post('/profile/avatar').field('_csrf', csrf).attach('avatar', buf, { filename, contentType });
  }

  it('TC-41 a real PNG is accepted and served safely', async () => {
    const agent = await login(app, CITIZEN);
    const res = await upload(agent, PNG_1PX, 'me.png', 'image/png');
    assert.match(res.headers.location, /avatar_saved/);
    const img = await agent.get('/profile/avatar');
    assert.equal(img.status, 200);
    assert.equal(img.headers['content-type'], 'image/png');
    assert.equal(img.headers['x-content-type-options'], 'nosniff');
    const stored = db.prepare('SELECT avatar_file FROM users WHERE email = ?').get(CITIZEN.email).avatar_file;
    assert.match(stored, /^[0-9a-f-]{36}\.png$/, 'server-generated file name');
  });

  it('TC-42 HTML/JS renamed to .png is rejected (magic bytes)', async () => {
    const agent = await login(app, CITIZEN);
    const res = await upload(agent, Buffer.from('<html><script>alert(1)</script></html>'), 'evil.png', 'image/png');
    assert.match(res.headers.location, /upload_invalid/);
  });

  it('TC-43 SVG, PHP and executables are rejected', async () => {
    const agent = await login(app, CITIZEN);
    const svg = await upload(agent, Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'), 'x.svg', 'image/svg+xml');
    const php = await upload(agent, Buffer.from('<?php system($_GET["c"]); ?>'), 'shell.php', 'application/x-php');
    const exe = await upload(agent, Buffer.from('MZ\x90\x00'), 'a.exe', 'application/octet-stream');
    for (const r of [svg, php, exe]) assert.match(r.headers.location, /upload_invalid/);
  });

  it('TC-44 polyglot: valid JPEG header with PHP inside is rejected', async () => {
    const agent = await login(app, CITIZEN);
    const buf = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.from('<?php echo 1; ?>'), Buffer.alloc(32)]);
    const res = await upload(agent, buf, 'photo.jpg.php', 'image/jpeg');
    assert.match(res.headers.location, /upload_invalid/);
  });

  it('TC-45 files over 2 MB are rejected', async () => {
    const agent = await login(app, CITIZEN);
    const big = Buffer.concat([PNG_1PX, Buffer.alloc(2 * 1024 * 1024 + 10)]);
    const res = await upload(agent, big, 'big.png', 'image/png');
    assert.match(res.headers.location, /upload_size/);
  });

  it('TC-46 path traversal in the file name has no effect', async () => {
    const agent = await login(app, CITIZEN);
    const res = await upload(agent, PNG_1PX, '../../../server.js', 'image/png');
    assert.match(res.headers.location, /avatar_saved/);
    const stored = db.prepare('SELECT avatar_file FROM users WHERE email = ?').get(CITIZEN.email).avatar_file;
    assert.ok(!stored.includes('..') && !stored.includes('/'));
  });
});

// ---------------------------------------------------------------------------
describe('10. Secure error handling', () => {
  it('TC-47 unknown pages return a generic 404', async () => {
    const res = await request(app).get('/does-not-exist');
    assert.equal(res.status, 404);
    assert.doesNotMatch(res.text, /Error:|at .*\.js:\d+|node_modules/);
  });

  it('TC-48 malformed JSON gives 400 with no stack trace', async () => {
    const res = await request(app).post('/signin').set('Content-Type', 'application/json').send('{"email": bad json');
    assert.equal(res.status, 400);
    assert.doesNotMatch(res.text, /SyntaxError|at .*\.js:\d+|node_modules/);
    assert.match(res.text, /Reference: [0-9A-F]{8}/);
  });

  it('TC-49 oversized bodies are refused with 413', async () => {
    const res = await request(app).post('/signin').type('form').send(`email=${'a'.repeat(30000)}`);
    assert.equal(res.status, 413);
  });
});

// ---------------------------------------------------------------------------
describe('11. Logging, monitoring & integrity', () => {
  it('TC-50 security events are written to the audit log', () => {
    const actions = db.prepare('SELECT DISTINCT action FROM audit_log').all().map((r) => r.action);
    for (const a of ['auth.login', 'auth.signup', 'csrf.reject', 'access.denied', 'wallet.topup']) assert.ok(actions.includes(a), a);
  });

  it('TC-51 the audit log is append-only', () => {
    assert.throws(() => db.prepare("UPDATE audit_log SET outcome = 'x'").run(), /append-only/);
    assert.throws(() => db.prepare('DELETE FROM audit_log').run(), /append-only/);
  });

  it('TC-52 the audit hash chain verifies, and detects tampering', () => {
    assert.equal(inst.ctx.audit.verifyChain().ok, true);
    const tmp = makeApp();
    tmp.ctx.audit.log(null, 'test.event', 'success');
    tmp.ctx.audit.log(null, 'test.event', 'success');
    tmp.ctx.db.exec('DROP TRIGGER audit_no_update');
    tmp.ctx.db.prepare("UPDATE audit_log SET outcome = 'forged' WHERE id = 1").run();
    const v = tmp.ctx.audit.verifyChain();
    assert.equal(v.ok, false);
    assert.equal(v.brokenAt, 1);
    tmp.cleanup();
  });

  it('TC-53 repeated failed sign-ins raise an alert', () => {
    assert.ok(db.prepare("SELECT 1 FROM audit_log WHERE action = 'security.alert'").get());
  });

  it('TC-54 tampered route data is withheld and alerts (SR12)', async () => {
    db.prepare('UPDATE routes SET duration_min = 5 WHERE id = 2').run();     // edit outside the app
    const agent = await login(app, CITIZEN);
    const res = await agent.get('/journey?route=2');
    assert.equal(res.status, 503);
    assert.ok(db.prepare("SELECT 1 FROM audit_log WHERE action = 'integrity.route'").get());
  });

  it('TC-55 phone numbers and card numbers are encrypted at rest', () => {
    const u = db.prepare('SELECT phone_enc FROM users WHERE email = ?').get(CITIZEN2.email);
    const c = db.prepare('SELECT card_number_enc FROM cards c JOIN users u ON u.id = c.user_id WHERE u.email = ?').get(CITIZEN2.email);
    assert.match(u.phone_enc, /^v1\./);
    assert.ok(!u.phone_enc.includes('1098765432'));
    assert.ok(!c.card_number_enc.includes('4716'));
  });
});

// ---------------------------------------------------------------------------
describe('12. Rate limiting', () => {
  it('TC-56 sign-in and search are rate limited per IP', async () => {
    const small = makeApp({ rate: { loginPer15Min: 3, searchPerMin: 3 } });
    const a = request.agent(small.app);
    const t = await tokenFor(a, '/signin');
    const codes = [];
    for (let i = 0; i < 5; i++) codes.push((await a.post('/signin').type('form').send({ _csrf: t, email: 'x@example.com', password: 'y' })).status);
    assert.deepEqual(codes.slice(3), [429, 429]);
    small.cleanup();
  });
});

// ---------------------------------------------------------------------------
describe('13. Account deletion (SR9 / SR14)', () => {
  it('TC-57 deleting requires the password and removes all personal data', async () => {
    const u = await newVerifiedUser('leaving@example.com');
    const agent = await login(app, u);
    let csrf = await tokenFor(agent, '/profile?edit=delete');
    const bad = await agent.post('/profile/delete').type('form').send({ _csrf: csrf, current_password: 'Wrong#Pass2026', confirm: 'DELETE' });
    assert.equal(bad.status, 400);
    csrf = await tokenFor(agent, '/profile?edit=delete');
    const res = await agent.post('/profile/delete').type('form').send({ _csrf: csrf, current_password: u.password, confirm: 'DELETE' });
    assert.equal(res.status, 303);
    assert.match(res.headers['clear-site-data'], /cookies/);
    assert.equal(db.prepare('SELECT COUNT(*) c FROM users WHERE email = ?').get(u.email).c, 0);
    assert.equal((await agent.get('/home')).status, 303);
  });
});
