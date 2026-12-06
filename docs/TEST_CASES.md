# Masar – Security Test Cases

Every row below is an automated test in `test/security.test.js`. Run `npm run test:report` to get console output and `reports/security-tests.xml` for your evidence. The *Result* column is for your Vulnerability Assessment Report; fill it in from your own run.

| ID | Category (brief Part 2) | Test | Input / payload | Expected result | Req. |
|---|---|---|---|---|---|
| TC-01 | Headers | Security headers present | `GET /signin` | CSP without `unsafe-inline`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, no `X-Powered-By` | Extra #5 |
| TC-02 | Session | Cookie flags | `GET /signin` | `HttpOnly; SameSite=Strict; Path=/`, 43-char random value | Extra #6, SR4 |
| TC-03 | Session | Private pages not cached | `GET /wallet` signed in | `Cache-Control: no-store` | SR9 |
| TC-04 | Authentication | Guest access to protected pages | `/home /journey /wallet /profile /admin` with no cookie | 303 → `/signin` | FR4 |
| TC-05 | Authentication | Valid login | demo citizen | 303 → `/home`, page loads | FR3 |
| TC-06 | Authentication | No user enumeration at sign-in | wrong password vs unknown email | Both 401 with the identical message | SR3 |
| TC-07 | Authentication | Account lockout | 5 wrong passwords, then the correct one | Locked; correct password refused; `auth.lockout` alert | SR2 |
| TC-08 | Authentication | Email verification required | sign in before verifying | 403, "verify your email" | SR11 |
| TC-09 | Authentication | Password policy | `short1!A`, `Password123!`, `Masar2026`… | 400, no account created | SR1, Extra #7 |
| TC-10 | Authentication | No enumeration at sign-up | existing vs new email | Identical redirect | SR3 |
| TC-11 | Authentication | Bot protection | honeypot field filled | No account created | SR11 |
| TC-12 | Authentication | Password storage | read `users.password_hash` | bcrypt `$2b$12$…`, never plain text | SR1 |
| TC-13 | Authentication | No enumeration in reset | known vs unknown email | Identical response | SR3 |
| TC-14 | SQL injection | Login bypass | `' OR '1'='1' --`, `admin@example.com'--`, `; DROP TABLE users` | 401; tables intact | SR7 |
| TC-15 | SQL injection | Search box | `Tahrir' OR 'a'='a`, `UNION SELECT email,password_hash…`, `Tahrir' --` | Rejected or treated as text; no DB errors or hashes in the response | SR7 |
| TC-16 | SQL injection | Path / query ids | `/wallet/tx/1 OR 1=1`, `/journey?route=1 OR 1=1` | 404 / 400 | SR7 |
| TC-17 | XSS | Reflected | `q=<img src=x onerror=alert(1)>` | Output HTML-escaped (`&lt;img…`) | SR7 |
| TC-18 | XSS | Stored via name | `full_name=<script>alert(1)</script>` | 400, escaped in the page | SR7 |
| TC-19 | XSS | Stored via header | `User-Agent: <script>alert("ua")</script>` → admin audit page | Escaped | SR7, SR10 |
| TC-20 | XSS | Profile fields | `Sara"><svg onload=alert(1)>` | 400 | SR7 |
| TC-21 | Authorization / RBAC | Citizen → admin | `GET /admin*`, `POST /admin/routes/1`, `POST /admin/users/1/role` | 403; role unchanged; `access.denied` logged | SR5, SR12 |
| TC-22 | Authorization / RBAC | Admin → admin | admin account | 200 | SR5 |
| TC-23 | Authorization / RBAC | IDOR | Mohamed opens Sara's `/wallet/tx/:id` | 404; `access.idor_blocked` logged | SR5 |
| TC-24 | Authorization / RBAC | Mass assignment | extra `user_id` / `id` fields in profile update | Only the session owner changes | SR5 |
| TC-25 | Session | Fixation | session before vs after sign-in | Cookie value changes; old value rejected | SR4 |
| TC-26 | Session | Sign-out | reuse cookie after sign-out | Redirected to sign-in | SR4 |
| TC-27 | Session | Idle timeout | 16 minutes of inactivity | Redirect `?expired=1` | SR4 |
| TC-28 | Session | Revoke on password change | two devices, change password on one | The other is signed out | SR4, SR14 |
| TC-29 | Session | Token storage | look up raw cookie in `sessions` | Not found (only the hash is stored) | SR4 |
| TC-30 | Session | Forged cookies | `masar_sid=admin`, 43×`A`, `../../etc/passwd` | Rejected | SR4 |
| TC-31 | CSRF | Missing token | top-up without `_csrf` | 403 | Extra #1 |
| TC-32 | CSRF | Wrong / foreign token | random token, another user's token | 403 | Extra #1 |
| TC-33 | CSRF | Cross-origin | valid token + `Origin: https://evil.example` | 403 | Extra #1 |
| TC-34 | CSRF | Multipart bypass | multipart POST to `/profile/delete`; upload without token | 403 | Extra #1 |
| TC-35 | CSRF | GET side effects | `GET /signout`, `GET /wallet/topup` | 404 | Extra #1 |
| TC-36 | Input validation | Top-up amount | `-50`, `abc`, `0`, `99999`, `1e3`, `100.999`, SQL | 400 | SR6, SR7 |
| TC-37 | Input validation | Client-side tampering | extra `balance`, `price`, `fare` fields | Ignored; DB values used | SR6 |
| TC-38 | Input validation | Replay | the same top-up sent twice | One credit only; "already processed" | SR6, SR9 |
| TC-39 | Input validation | Parameter pollution | `email=a&email=b` | Rejected (401) | SR7 |
| TC-40 | Input validation | Phone format | `12345`, `+1 555…`, `<b>…</b>` | 400 | SR7 |
| TC-41 | File upload | Valid image | 1×1 PNG | Saved under a UUID name; served as `image/png` + `nosniff` | Extra #3 |
| TC-42 | File upload | Fake extension | HTML saved as `evil.png` | Rejected | Extra #3 |
| TC-43 | File upload | Dangerous types | `.svg`, `.php`, `.exe` | Rejected | Extra #3 |
| TC-44 | File upload | Polyglot | JPEG header + `<?php` | Rejected | Extra #3 |
| TC-45 | File upload | Size | over 2 MB | Rejected | Extra #3 |
| TC-46 | File upload | Path traversal | file name `../../../server.js` | Ignored; random name used | Extra #3 |
| TC-47 | Error handling | 404 | `/does-not-exist` | Generic page, no stack | Extra #8 |
| TC-48 | Error handling | Malformed JSON | `{"email": bad json` | 400, reference ID, no `SyntaxError` | Extra #8 |
| TC-49 | Error handling | Huge body | 30 KB form | 413 | Extra #8, SR13 |
| TC-50 | Logging | Events recorded | after the tests above | login, sign-up, csrf, access-denied and top-up events exist | SR10 |
| TC-51 | Logging | Append-only | `UPDATE` / `DELETE audit_log` | Blocked by trigger | SR10 |
| TC-52 | Logging | Tamper detection | drop trigger, edit a row | `verifyChain()` reports the broken entry | SR10 |
| TC-53 | Monitoring | Alerting | 5+ failed logins from one IP | `security.alert` entry | SR10 |
| TC-54 | Integrity | Route poisoning | edit `routes` directly in the DB | 503 to users + `integrity.route` alert | SR12 |
| TC-55 | Data protection | Encryption at rest | read `phone_enc`, `card_number_enc` | AES-GCM ciphertext, no plain digits | SR9 |
| TC-56 | Rate limiting | Login & search | 5 sign-ins with limit 3 | 4th and 5th get 429 | SR2, SR13 |
| TC-57 | Account deletion | Re-auth + erase | wrong password, then the correct one | 400, then deleted; `Clear-Site-Data`; old session dead | SR9, SR14 |
