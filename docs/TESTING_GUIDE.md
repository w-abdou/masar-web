# Masar – Security Testing Guide (ZAP, Burp, live demo)

> Test only your own local copy (`localhost`). Never point these tools at a site you don't own.

## 0. Prepare a scan-friendly run

The rate limits will (correctly) block an automated scanner after a few requests. For scanning, start the app with high limits and leave the defaults in place for the demo:

```bash
npm run reset-db
# macOS / Linux
RL_GLOBAL=1000000 RL_LOGIN=100000 RL_SEARCH=100000 RL_SIGNUP=100000 SESSION_IDLE_MIN=120 npm start
# Windows PowerShell
$env:RL_GLOBAL=1000000; $env:RL_LOGIN=100000; $env:RL_SEARCH=100000; $env:RL_SIGNUP=100000; $env:SESSION_IDLE_MIN=120; npm start
```

Take a screenshot of the rate limiter working (`429 Too many requests`) **separately**, with the defaults.

---

## 1. OWASP ZAP (recommended for the automated scan)

1. **Proxy the browser.** Open ZAP, then *Quick Start → Manual Explore → `http://localhost:3000`*, which launches a browser that goes through ZAP.
2. **Anti-CSRF token.** *Tools → Options → Anti-CSRF Tokens*: add `_csrf`. ZAP will then refresh the token before each attack request; without it, every POST gets a 403 and the scan tells you nothing.
3. **Explore as a citizen.** Sign in as `mohamed@example.com`, then click through Home (search "Tahrir"), Journey, Tickets (open Add Funds and do one top-up), Profile (open each edit form, upload a PNG). This puts the authenticated pages into the Sites tree.
4. **Create a context.** Right-click `http://localhost:3000` → *Include in Context → New Context*. In the context:
   - *Authentication*: **Manual Authentication**. ZAP reuses the signed-in browser session from step 3, which is the simplest option with a CSRF-protected login form.
   - *Session Management*: Cookie-based Session Management (`masar_sid`).
   - *Users*: add a user (for example `mohamed`), then in the *HTTP Sessions* tab mark the current `masar_sid` session as active.
   - **Exclude from context** (so the scan doesn't sign itself out or delete the account): `http://localhost:3000/signout`, `http://localhost:3000/profile/delete`, `http://localhost:3000/profile/password`, `http://localhost:3000/profile/email`.
   - Sessions expire after 15 idle minutes. If the scan starts getting redirects to `/signin`, sign in again in the ZAP browser, or start the app with `SESSION_IDLE_MIN=120` for scanning.
5. **Spider**, then **AJAX Spider**, both as that user.
6. **Active Scan** the context as that user (*Policy: Default*). It takes about 10–20 minutes.
7. **Report.** *Report → Generate Report → Traditional HTML report*. Save it for the submission, and take screenshots of the *Alerts* tab.

### What you should expect and how to read it

| Typical ZAP alert | Expected here | Explanation for your report |
|---|---|---|
| SQL Injection / XSS (High) | **Should not appear** | Parameterised queries + output escaping + CSP. If one appears, open the request in ZAP and check whether the response really differs. |
| Absence of Anti-CSRF Tokens | Possibly on the **GET** search form | False positive: GET forms don't change state; every POST form carries `_csrf`. |
| Strict-Transport-Security Header Not Set | On the HTTP run | Expected on plain HTTP; run `npm run start:https` and show the header is present. |
| Information Disclosure – Suspicious Comments | Possibly on `/js/app.js` | Comments are harmless documentation; can be stripped by minifying for production. |
| Timestamp Disclosure / Modern Web App | Informational | No action needed. |
| Cookie No HttpOnly / No SameSite | **Should not appear** | Shows the cookie hardening works. |
| CSP header not set / X-Frame-Options missing | **Should not appear** | helmet sets them on every response. |

Any real finding is good material for Part 4: describe it, fix it, re-scan, and include the before/after screenshots.

---

## 2. Burp Suite Community (manual tests, best for screenshots)

Set the browser proxy to `127.0.0.1:8080` (or use Burp's built-in browser). Burp's browser accepts `localhost` without extra setup.

| Test | Steps in Burp | What to capture |
|---|---|---|
| **CSRF** | Send `POST /wallet/topup` to **Repeater**. (a) Delete the `_csrf` parameter → Send. (b) Restore it, add the header `Origin: https://evil.example` → Send. | 403 "Request blocked" in both cases; the `csrf.reject` row in Admin → Audit log |
| **Price / balance tampering (T3)** | Intercept the top-up, change `amount=50` to `amount=-50`, `999999`, `1e3`; add `&balance=100000`. Intercept *Pay with Masar Pass* and add `&fare=0.01`. | 400 errors; balance only changes by valid amounts; fare unchanged |
| **Replay / idempotency** | Send a successful top-up to Repeater and send it again. | Second response redirects to `?msg=duplicate`; balance credited once |
| **IDOR (T4)** | As Mohamed, open a transaction (`/wallet/tx/5`). In Repeater, change the id to one of Sara's. On a fresh database Mohamed's transactions are ids 1–5 and Sara's are 6–7. | 404 for Sara's id; `access.idor_blocked` in the audit log |
| **RBAC** | As Mohamed, request `GET /admin` and `POST /admin/routes/1` (copy an admin request and swap in Mohamed's cookie). | 403 and an `access.denied` log entry |
| **Brute force + lockout (T1)** | Send the sign-in request to **Intruder**, position the password, load 10 wrong passwords, start the attack. | Responses stay generic; after 5 the account is locked (the correct password also fails); with default limits, 429s after 20 requests; alert in the audit log |
| **Session token randomness** | Send `GET /signin` (no cookie) to **Sequencer**, select the `masar_sid` cookie, capture 200+ tokens, analyse. | "Excellent" effective entropy (≈ 256 bits) |
| **Session fixation / sign-out** | Copy the cookie before sign-in, sign in, compare. Sign out, then replay an old request with the old cookie in Repeater. | Cookie changed at sign-in; the old cookie is redirected to `/signin` |
| **SQL injection (T5)** | In Repeater, try `email=' OR '1'='1' --` on `/signin`, and `q=Tahrir' UNION SELECT email,password_hash FROM users --` on `/home`. | 401 / validation message; no DB error, no data leak |
| **XSS** | `q=<script>alert(1)</script>` on `/home`; send a request with `User-Agent: <script>alert(1)</script>`, then open Admin → Audit log. | Payload shown as text (escaped); no alert box; CSP header present |
| **File upload** | Upload a PNG and intercept it. Change the content to `<?php system($_GET['c']); ?>` keeping `filename="x.png"` and `Content-Type: image/png`. Also try `filename="../../server.js"` and an `.svg`. | Rejected (`?err=upload_invalid`); valid image saved under a UUID name |
| **Error handling** | `POST /signin` with `Content-Type: application/json` and body `{"email": bad`. | Generic 400 page with a reference ID; the stack trace appears only in the server console |
| **Headers** | Look at any response in Proxy → HTTP history. | CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, Cache-Control: no-store |

---

## 3. Live demonstration script (Part 5, ~10 minutes)

1. `npm test`: 57 passing security tests on screen (30 s).
2. **Login security**: wrong password ×5 → account locked → Admin dashboard shows the lockout alert and failed sign-ins.
3. **Generic errors**: unknown email gives the same message.
4. **Sign-up**: weak password rejected by the policy; verification link from the console; email verification required.
5. **CSRF**: Burp Repeater, remove `_csrf` → 403; foreign Origin → 403.
6. **IDOR + RBAC**: Mohamed requests Sara's transaction → 404; Mohamed requests `/admin` → 403.
7. **Wallet tampering**: negative or huge amount → 400; replayed top-up credits once.
8. **XSS**: search with a script payload → shown as text.
9. **File upload**: PHP disguised as PNG → rejected.
10. **Audit log**: Admin → Audit log shows every event above; the "hash chain verified" badge. Optionally show tamper detection: stop the app, edit a route row with *DB Browser for SQLite*, restart, open that route → "integrity check" error plus an alert.
11. **HTTPS**: `npm run start:https` → HSTS header and `__Host-` Secure cookie.

---

## 4. Evidence checklist for the submission

- [ ] `reports/security-tests.xml` + a screenshot of `npm test` output
- [ ] ZAP HTML report + Alerts tab screenshot
- [ ] Burp screenshots for each row in section 2 (request + response)
- [ ] Admin → Audit log screenshot showing the events
- [ ] Response headers screenshot (HTTP and HTTPS)
- [ ] Rate limit 429 screenshot (default limits)
- [ ] For each finding: severity (use your document's Likelihood × Impact matrix), fix, and re-test result
