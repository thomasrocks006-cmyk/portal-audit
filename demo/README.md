# Demo portal: planted issues

`demo_server.py` is deliberately weak. Each row below should appear in a run
against it; a miss is a regression in the engine, not in the portal.

| # | Planted weakness | Expected check |
|---|---|---|
| 1 | No CSP, XCTO, Referrer-Policy, frame-ancestors, Permissions-Policy, COOP | `HDR-*` |
| 2 | Session cookie without Secure, HttpOnly, SameSite or `__Host-` | `CK-*` |
| 3 | CORS reflects any origin with credentials | `CORS-WILDCARD-CREDS` |
| 4 | TRACE enabled, PUT/DELETE/PATCH advertised | `METHOD-TRACE`, `METHOD-OPTIONS` |
| 5 | `/orders/{id}` has no ownership check | `AUTHZ-IDOR` |
| 6 | `/admin` reachable by any signed-in account | `AUTHZ-VERTICAL` |
| 7 | Session identifier reused across login | `LOGIC-SESSION-FIXATION` |
| 8 | Login has no throttle | `RATE-LIMIT` |
| 9 | Login reveals whether an account exists | `ENUM-LOGIN` |
| 10 | `/.env` served, with live-looking Stripe key | `PATH-SENSITIVE` |
| 11 | AWS access key and Stripe secret in `app.js` | `SEC-JS-SECRET` |
| 12 | jQuery 1.12.4 served | `LIB-RETIRE` |
| 13 | `app.js.map` published | `SRCMAP` |
| 14 | Login form posts without a CSRF token | `FORM-CSRF` |
| 15 | 404 page contains a traceback | `ERROR-DISCLOSURE` |
| 16 | Cart accepts a negative quantity | `LOGIC-NEGATIVE-QUANTITY` |
| 17 | Authenticated page cacheable | `CACHE-SENSITIVE` |
| 18 | `eval()` in `app.js`, developer comment in HTML | `JS-EVAL`, `HTML-COMMENT` |

Chains that should fire: credential path (critical), privilege ladder
(critical), data bleed, origin trust, supply chain (high).

Accounts: `alice@example.com` / `alice-pass-1`, `bob@example.com` / `bob-pass-1`.
Orders 1001–1002 belong to Alice, 2001–2002 to Bob, and neither is enforced.

Everything is in memory: restarting the server resets carts and sessions.
