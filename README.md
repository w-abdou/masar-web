# Masar Mobility – secure web app

This is a web version of the Masar wireframes (Splash, Sign In, Sign Up, Home – Route Planner, Journey Details, Tickets/Wallet, Profile), plus an **Admin console**. It implements the security requirements **SR1–SR14** from the Masar security document and the eight extra controls listed in the project brief.

Stack: **Node.js 22.13+** (LTS 22 or 24), Express 5, SQLite built into Node (`node:sqlite`; no native module to compile), EJS server-side templates. There is no front-end framework, and the CSP blocks all inline scripts and inline styles.

## Run it

```bash
npm install
npm start               # http://localhost:3000
npm run start:https     # https://localhost:3443  (self-signed certificate, TLS 1.2+, HSTS, Secure cookies)
npm test                # automated security test suite (57 tests)
npm run test:report     # same, plus reports/security-tests.xml (JUnit) for your submission
npm run reset-db        # wipe local data; demo data is re-created on next start
```

### Demo accounts

| Role | Email | Password |
|---|---|---|
| Citizen | `mohamed@example.com` | `Masar#Citizen2026` |
| Citizen (second user for IDOR tests) | `sara@example.com` | `Masar#Citizen2026` |
| Admin | `admin@example.com` | `Station#Control2026` |

### Emails

There is no mail server. Verification, password-reset and email-change links are **printed in the server console** and appended to `data/outbox.log`. To verify an account you create, open the link from there.

### Configuration (optional environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | 3000 (3443 with HTTPS) | Port |
| `HTTPS` | off | `1` = serve over TLS with a self-signed cert |
| `DATA_KEY` | auto-generated in `data/.secret.key` | 64 hex chars; master key for field encryption and HMACs |
| `PUBLIC_URL` | `http://localhost:PORT` | Base for links in emails (never taken from the Host header) |
| `SESSION_IDLE_MIN` / `SESSION_ABS_HOURS` | 15 / 8 | Session timeouts |
| `LOCKOUT_MAX` / `LOCKOUT_MIN` | 5 / 15 | Account lockout |
| `RL_LOGIN`, `RL_SIGNUP`, `RL_FORGOT`, `RL_SEARCH`, `RL_GLOBAL` | 20 / 10 / 10 / 30 / 1000 | Rate limits per IP |

## Project layout

```
server.js                 HTTP / HTTPS entry point
src/app.js                middleware order (headers → static → rate limit → session → body → CSRF → routes → errors)
src/db.js                 schema, append-only audit triggers, seed data
src/routes/               auth, home, journey, wallet, profile, admin
src/security/             one file per control (sessions, csrf, headers, password, validate, rbac,
                          rateLimit, upload, audit, crypto, errors)
views/                    EJS templates (auto-escaped output)
public/                   CSS, JS, fonts, map images
test/security.test.js     automated security tests TC-01 … TC-57
docs/                     security implementation, test cases, ZAP/Burp testing guide
```

## Where to read next

- `docs/SECURITY_IMPLEMENTATION.md`: every control, where it lives in the code, and which threat (T1–T13) it addresses
- `docs/TEST_CASES.md`: test case table for the report
- `docs/TESTING_GUIDE.md`: step-by-step OWASP ZAP and Burp Suite testing, a live-demo script, and the evidence checklist

> Only test this app on your own machine or an authorised local environment.

---
Font: Manrope by The Manrope Project Authors, SIL Open Font License 1.1 (bundled in `public/fonts`). Map images are simplified illustrations, not real map data.
