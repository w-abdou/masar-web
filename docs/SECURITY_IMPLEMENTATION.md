# Masar – Security Implementation

This document maps each requirement in the Masar security analysis (SR1–SR14, threats T1–T13) and each extra control from the project brief to the code that implements it and the automated test that proves it.

## 1. Required security features (from the security document)

| Req | What the app does | Code | Tests |
|---|---|---|---|
| **SR1** Password storage | bcrypt, cost 12, unique salt per password. Policy is enforced at sign-up, reset and change. | `security/password.js` | TC-09, TC-12 |
| **SR2** Login limits / lockout | Per-IP limit on `POST /signin` (20 per 15 min). The account locks for 15 min after 5 failures, and the correct password is also refused while locked. The user gets an email, and an `alert` entry is written to the audit log. Failed re-authentication in Profile counts toward the same lock. | `security/rateLimit.js`, `routes/auth.js`, `routes/profile.js` | TC-07, TC-56 |
| **SR3** Generic errors | Wrong password and unknown email both return *"Incorrect email or password."* Unknown emails still run a bcrypt compare against a dummy hash, so response time doesn't reveal which emails exist. Sign-up with an existing email, and forgot-password, give the same response as the normal case. | `routes/auth.js` | TC-06, TC-10, TC-13 |
| **SR4** Session tokens | 256-bit random token in the cookie; only its SHA-256 is stored. It is checked on every request, with a 15-min idle and 8-h absolute timeout. A new ID is issued at sign-in. It is revoked on sign-out, password change, email change, role change and account deletion. | `security/sessions.js` | TC-25 – TC-30 |
| **SR5** Ownership & roles | Roles are `citizen` and `admin`, checked by `requireRole`. Wallet and profile queries always use `WHERE user_id = <session user>`, and ids sent by the client are ignored. Someone else's record returns 404, and the attempt is logged as `access.idor_blocked`. | `security/rbac.js`, `routes/wallet.js`, `routes/admin.js` | TC-21 – TC-24 |
| **SR6** Server-side money | The balance is always `SUM(ledger)`, and amounts are integer piastres. Fares come from the database. Each top-up and payment form carries a one-time UUID, and `UNIQUE(user_id, idempotency_key)` makes replays a no-op. Balance check and insert run in a single transaction. | `routes/wallet.js`, `routes/journey.js` | TC-36 – TC-38 |
| **SR7** Validation + parameterised SQL | Allow-list validators for name, email, phone, search, place, ids and amounts. All SQL uses prepared statements, and LIKE wildcards are escaped. Duplicate parameters (HPP) are rejected. | `security/validate.js`, all routes | TC-14 – TC-16, TC-39, TC-40 |
| **SR8** TLS | `npm run start:https` serves over TLS 1.2+ with HSTS, `upgrade-insecure-requests`, and `Secure` cookies with the `__Host-` prefix. *Certificate pinning belongs to a native mobile client; a browser can't pin. HSTS is the web equivalent.* | `server.js`, `security/headers.js` | manual (see testing guide) |
| **SR9** Encryption & erasure | Phone, saved Home/Work places and the full card number use AES-256-GCM, with a key derived by HKDF from `DATA_KEY`. Only the last 4 card digits ever reach the browser. Private pages are sent with `Cache-Control: no-store`. "Clear cache" and account deletion send `Clear-Site-Data`. Deleting an account removes the user row (which cascades to sessions, tokens, card and ledger) and the photo file. | `security/crypto.js`, `routes/profile.js` | TC-03, TC-55, TC-57 |
| **SR10** Audit log | Logs sign-ins, failures, lockouts, sign-ups, top-ups, fares, profile/password/email changes, denied access, CSRF rejects, rate limits, uploads, admin actions and deletions. Emails are masked. Database triggers block UPDATE and DELETE, and each row is HMAC-chained to the one before. An `alert` is raised after 5 failures from one IP in 10 min. Admins can view the log, and the dashboard checks the chain. | `security/audit.js`, `db.js`, `views/admin/*` | TC-50 – TC-53 |
| **SR11** Sign-up protection | Email verification is required before sign-in. Bot protection uses a honeypot field plus a signed form-timing stamp (forms submitted in under 2 s, or with a forged stamp, are dropped silently). Sign-up is limited to 10 per hour per IP. | `routes/auth.js` | TC-08, TC-11 |
| **SR12** Route data integrity | Only admins can edit stations and routes. Every route row is HMAC-signed, and an admin edit re-signs it. A row changed outside the app is withheld from passengers (503) and raises an `integrity.route` alert. | `routes/admin.js`, `routes/journey.js`, `db.js` | TC-21, TC-54 |
| **SR13** Public endpoint limits | Search is limited to 30 per minute per IP, with a global cap of 1000 per 15 min. Request bodies are capped at 20 KB with at most 30 parameters. Server timeouts are set. | `security/rateLimit.js`, `app.js`, `server.js` | TC-49, TC-56 |
| **SR14** Re-authentication | Changing the password or email, and deleting the account, require the current password. An email change only takes effect after the new address is confirmed, and the old address is notified. | `routes/profile.js` | TC-28, TC-57 |

## 2. Additional security controls (Part 1 – all eight implemented)

| # | Control | Implementation |
|---|---|---|
| 1 | **CSRF protection** | Synchronizer token per session (hidden `_csrf` field or `X-CSRF-Token` header), compared in constant time. An `Origin`/`Referer` check rejects cross-site posts even when the token is valid. `SameSite=Strict` cookies add a third layer. Multipart bodies are refused everywhere except the photo upload, which checks the token after parsing, so multipart can't be used to bypass the check. No state change is possible over GET. |
| 2 | **Login rate limiting / account lockout** | See SR2. |
| 3 | **Secure file upload** | Profile photo only, at most 2 MB, one file, held in memory. The client's MIME type must be PNG, JPEG or WebP, **and** the magic bytes must match. Files containing `<script`, `<?php`, `<svg` or `<html` (polyglots) are rejected. The file name is a random UUID, stored outside `public/` with mode 0600. It is served only to its owner with a fixed `Content-Type`, `nosniff` and a sandbox CSP. |
| 4 | **Security logging & monitoring** | See SR10. The admin dashboard shows failed sign-ins, alerts and chain status, and warnings are also printed to the server console. |
| 5 | **Secure HTTP headers** | helmet with a strict CSP (`script-src 'self'`, no inline code anywhere, `frame-ancestors 'none'`, `object-src 'none'`, `form-action 'self'`), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin`, `Permissions-Policy` that disables geolocation, camera, mic and payment, COOP/CORP, and HSTS on HTTPS. `X-Powered-By` is removed. |
| 6 | **Secure cookie configuration** | One cookie only, `masar_sid` (`__Host-masar_sid` on HTTPS): `HttpOnly; SameSite=Strict; Path=/; Secure` (on HTTPS), with Max-Age equal to the absolute timeout. |
| 7 | **Password policy enforcement** | At least 10 characters with upper case, lower case, a digit and a symbol. At most 72 bytes (bcrypt's limit). No runs of 4 identical characters. Not on the common-password deny-list. Must not contain the email or the user's name. |
| 8 | **Secure error handling** | Users see a generic page with an 8-character reference ID. The stack trace goes only to the server console, and an `app.error` audit entry is written. Malformed JSON returns 400, oversized bodies return 413, and unknown routes return 404, all without internal details. |

**Other hardening:** `trust proxy` is off, so `X-Forwarded-For` spoofing can't dodge the rate limits. Email links are built from `PUBLIC_URL`, never from the `Host` header, which prevents password-reset poisoning. Status messages are chosen by key from a fixed list and never reflect user input. EJS escapes all output with `<%= %>`.

## 3. Threat → mitigation map

| Threat (doc) | Mitigated by |
|---|---|
| T1 Brute force / credential stuffing | SR1, SR2, password policy, alerts |
| T2 Stolen / forged session | SR4, SR14, HttpOnly + SameSite + Secure cookie, CSP (stops XSS-based theft) |
| T3 Wallet / price tampering | SR6 |
| T4 Accessing other users' data (IDOR) | SR5 |
| T5 SQL injection | SR7 |
| T6 Interception | SR8 (TLS 1.2+, HSTS, Secure cookies) |
| T7 Database breach | SR1, SR9 (field encryption), random session hashes, key held outside the DB |
| T8 Fake accounts | SR11 |
| T9 Repudiation | SR10 (append-only, hash-chained log; idempotency keys on every money movement) |
| T10 Denial of service | SR2, SR13 |
| T11 Route data poisoning | SR12 |
| T12 Account enumeration | SR3 |
| T13 Data left on the device | SR9 (`no-store`, `Clear-Site-Data`, deletion) |

## 4. Known limitations (state these honestly in the report)

- Payments are simulated; there is no real payment gateway.
- Emails are written to a log file instead of being sent.
- Rate-limit counters are kept in memory and reset when the server restarts. Production would use Redis.
- The self-signed certificate triggers a browser warning; production would use a CA-issued certificate.
- Multi-factor authentication (optional in SR2) is not implemented.
