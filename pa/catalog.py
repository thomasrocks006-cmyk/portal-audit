"""Catalogue of checks: one source of truth for titles, severity, ASVS links,
CVSS vectors and remediation text.

ASVS references are to OWASP ASVS 5.0.0 requirement IDs and are the reason
the report can show a chapter-by-chapter verdict instead of a list of hits.
"""
from __future__ import annotations

from .model import Finding, cvss31


def _c(title, severity, asvs, vector, description, impact, remediation, tags, phase="web"):
    return {
        "title": title, "severity": severity, "asvs": asvs,
        "cvss": cvss31(vector), "description": description, "impact": impact,
        "remediation": remediation, "tags": tags, "phase": phase,
    }


CHECKS = {
    # ---------------------------------------------------------------- headers
    "HDR-CSP": _c(
        "Content-Security-Policy is missing",
        "medium", ["V3.4.3"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "No Content-Security-Policy header is returned, so the browser has no instruction "
        "restricting which scripts, styles and frames may load.",
        "Any injected script, a compromised third-party bundle or a malicious tag-manager rule "
        "executes with full page privileges. CSP is the main control that limits XSS blast radius.",
        "Publish a policy that defaults to 'self' for script-src and object-src, avoids "
        "'unsafe-inline' (use nonces or hashes) and sets frame-ancestors. Start in "
        "Content-Security-Policy-Report-Only, fix the violations, then enforce.",
        ["headers", "xss"]),
    "HDR-CSP-WEAK": _c(
        "Content-Security-Policy allows unsafe sources",
        "low", ["V3.4.3"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "A CSP is present but includes 'unsafe-inline', 'unsafe-eval' or a wildcard source in "
        "script-src, which removes most of its protection.",
        "Injected inline script still executes, so the policy gives false assurance.",
        "Replace 'unsafe-inline' with nonces or hashes and remove wildcard sources from script-src.",
        ["headers", "xss"]),
    "HDR-HSTS": _c(
        "Strict-Transport-Security is missing",
        "low", ["V3.4.1"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "The response does not include a Strict-Transport-Security header.",
        "A user on an untrusted network can be downgraded to HTTP before the redirect, "
        "exposing the session cookie and any credentials typed on that first request.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS "
        "response. Add preload only once every subdomain is HTTPS.",
        ["headers", "transport"]),
    "HDR-HSTS-SHORT": _c(
        "HSTS max-age is shorter than six months",
        "info", ["V3.4.1"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "The HSTS max-age is below the 15,552,000 seconds recommended for preload eligibility.",
        "Protection lapses quickly for returning users.",
        "Raise max-age to at least 31536000 (one year).",
        ["headers", "transport"]),
    "HDR-XCTO": _c(
        "X-Content-Type-Options: nosniff is missing",
        "low", ["V3.4.4"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "Responses omit X-Content-Type-Options: nosniff, so browsers may sniff a file's type.",
        "An uploaded file or user-controlled response can be interpreted as HTML or script.",
        "Add X-Content-Type-Options: nosniff to all responses.",
        ["headers"]),
    "HDR-REFERRER": _c(
        "Referrer-Policy is missing",
        "low", ["V3.4.5"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No Referrer-Policy header is returned; browsers default to sending the full URL to "
        "other origins.",
        "URLs containing tokens, reset links or customer identifiers leak to third-party "
        "analytics and advertising hosts.",
        "Send Referrer-Policy: strict-origin-when-cross-origin, or no-referrer for sensitive pages.",
        ["headers", "privacy"]),
    "HDR-FRAME": _c(
        "Clickjacking protection is missing",
        "low", ["V3.4.6"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "Neither X-Frame-Options nor a CSP frame-ancestors directive restricts framing.",
        "The portal can be embedded in an attacker page and used to trick an authenticated "
        "user into clicking consequential controls.",
        "Set Content-Security-Policy: frame-ancestors 'self' (preferred) or X-Frame-Options: SAMEORIGIN.",
        ["headers"]),
    "HDR-PERMISSIONS": _c(
        "Permissions-Policy is missing or permissive",
        "info", ["V3.4.3"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No Permissions-Policy restricts browser features such as camera, microphone, "
        "geolocation or payment.",
        "Embedded third-party frames inherit feature access they do not need.",
        "Send a Permissions-Policy that disables unused features, e.g. camera=(), microphone=(), geolocation=().",
        ["headers", "privacy"]),
    "HDR-COOP": _c(
        "Cross-Origin-Opener-Policy is missing",
        "info", ["V3.4.3"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No Cross-Origin-Opener-Policy header is set.",
        "A cross-origin window opened by the portal keeps a reference to it and can influence "
        "navigation in some flows.",
        "Add Cross-Origin-Opener-Policy: same-origin once pop-up based login flows are checked.",
        ["headers"]),
    "HDR-BANNER": _c(
        "Server software and version disclosed in headers",
        "info", ["V13.4.2"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Server, X-Powered-By or similar headers reveal the web server, framework or runtime.",
        "Removes guesswork for an attacker choosing which known issues to try first.",
        "Suppress version detail: ServerTokens Prod, expose_php Off, remove X-Powered-By.",
        ["headers", "fingerprint"]),
    # ---------------------------------------------------------------- cookies
    "CK-SECURE": _c(
        "Cookie without the Secure attribute",
        "medium", ["V3.3.1"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "One or more cookies are set without Secure, so they can be sent over plain HTTP.",
        "Any HTTP request to the host, including an attacker-forced one, discloses the cookie.",
        "Mark every cookie Secure. Session cookies in particular must never travel over HTTP.",
        ["cookies", "session"]),
    "CK-HTTPONLY": _c(
        "Session cookie readable by JavaScript",
        "medium", ["V3.3.4"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "A cookie that appears to be a session identifier lacks HttpOnly, so document.cookie "
        "can read it.",
        "Any XSS, including one in a third-party script, can exfiltrate the session directly.",
        "Set HttpOnly on session and authentication cookies.",
        ["cookies", "session", "xss"]),
    "CK-SAMESITE": _c(
        "Cookie without SameSite",
        "low", ["V3.3.2"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "A cookie is set without an explicit SameSite attribute, leaving the browser default "
        "(Lax in current browsers) to decide.",
        "Cross-site POST requests can carry the cookie where the default does not protect it.",
        "Set SameSite=Lax or Strict on session cookies; SameSite=None only where a genuine "
        "cross-site flow needs it, together with Secure.",
        ["cookies", "csrf"]),
    "CK-PREFIX": _c(
        "Session cookie does not use the __Host- prefix",
        "info", ["V3.3.3"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "The session cookie name has no __Host- or __Secure- prefix.",
        "The prefix stops a subdomain or a related host from writing a cookie with the same name.",
        "Rename to __Host-<name> with Secure, Path=/ and no Domain attribute.",
        ["cookies", "session"]),
    # ---------------------------------------------------------------- cors
    "CORS-REFLECT": _c(
        "CORS reflects arbitrary origins",
        "medium", ["V3.4.2"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "The API echoes the request's Origin header in Access-Control-Allow-Origin instead of "
        "using a fixed allowlist.",
        "Any site can read authenticated responses if credentials are allowed, or read public "
        "responses it has no business reading.",
        "Return a fixed, allowlisted Access-Control-Allow-Origin and validate Origin against that "
        "list before reflecting anything.",
        ["cors", "api"]),
    "CORS-WILDCARD-CREDS": _c(
        "CORS allows any origin with credentials",
        "high", ["V3.4.2"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
        "Access-Control-Allow-Origin: * is combined with Access-Control-Allow-Credentials: true, "
        "or the origin is reflected while credentials are allowed.",
        "An attacker-controlled page can read authenticated API responses on behalf of a logged-in user.",
        "Use a fixed allowlist of origins with credentials, never a wildcard.",
        ["cors", "api"]),
    # ---------------------------------------------------------------- methods
    "METHOD-TRACE": _c(
        "HTTP TRACE is enabled",
        "low", ["V13.4.4"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "The server answers TRACE requests, echoing the request back.",
        "Combined with legacy browser bugs this leaks cookie and authentication headers.",
        "Disable TRACE (TraceEnable Off in Apache, allow methods list in nginx).",
        ["methods", "config"]),
    "METHOD-OPTIONS": _c(
        "Risky HTTP methods advertised",
        "info", ["V3.5.3"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "The Allow header advertises PUT, DELETE, PATCH or WebDAV methods on a page that only "
        "needs GET.",
        "Widens the surface if any handler is not strictly authorised.",
        "Restrict allowed methods per route and return 405 for the rest.",
        ["methods", "config"]),
    # ---------------------------------------------------------------- transport
    "REDIR-HTTP": _c(
        "HTTP does not redirect to HTTPS",
        "medium", ["V12.2.1"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "The http:// version of the host serves content, or fails, instead of redirecting to https://.",
        "Traffic can be intercepted before the user reaches the secure site.",
        "Redirect all HTTP requests to HTTPS with a 301, and keep HSTS enabled.",
        ["transport"]),
    "MIXED-CONTENT": _c(
        "Mixed content on an HTTPS page",
        "low", ["V12.2.1"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "An HTTPS page loads scripts, styles or frames over http://.",
        "The insecure resource can be modified in transit; active mixed content is blocked, "
        "passive content leaks referrer and content.",
        "Serve every resource over HTTPS or protocol-relative to the page scheme.",
        ["transport"]),
    # ---------------------------------------------------------------- forms
    "FORM-PASSWORD-GET": _c(
        "Password field submitted with GET",
        "medium", ["V14.2.1"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "A form containing a password input uses method=get, so the value appears in the URL.",
        "Passwords land in browser history, server access logs and Referer headers.",
        "Submit credential forms with POST.",
        ["forms", "privacy"]),
    "FORM-CSRF": _c(
        "POST form without an anti-CSRF token",
        "medium", ["V3.5.3"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "A state-changing POST form has no hidden token field and no visible framework token.",
        "A third-party page can submit the form on behalf of a logged-in user.",
        "Add a synchroniser token or double-submit cookie, and set SameSite on the session cookie.",
        ["forms", "csrf"]),
    "FORM-AUTOCOMPLETE": _c(
        "Sensitive input allows autocomplete",
        "info", ["V14.3.1"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "A password or payment field does not set autocomplete=off or a specific autocomplete type.",
        "Minor: shared devices may retain values. Modern practice favours password managers, so "
        "treat this as advisory.",
        "Use autocomplete=current-password / new-password rather than blanket off.",
        ["forms", "privacy"]),
    # ---------------------------------------------------------------- assets
    "TPS-SRI": _c(
        "Third-party script without Subresource Integrity",
        "low", ["V15.2.1"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "A script is loaded from a third-party host without an integrity attribute.",
        "If the CDN or the vendor is compromised, the altered script runs with full page privileges.",
        "Add integrity and crossorigin attributes, or self-host the library.",
        ["assets", "supply-chain"]),
    "TPS-INVENTORY": _c(
        "Third-party origins loaded by the page",
        "info", ["V14.2.3"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "The page loads resources from third-party origins; each one is a trust decision and a "
        "data-sharing path.",
        "Inventory only: tag managers, analytics, chat and payment widgets all see page context.",
        "Review the list each quarter, remove what is unused, constrain the rest with CSP.",
        ["assets", "privacy"]),
    "LIB-RETIRE": _c(
        "Outdated JavaScript library with known vulnerabilities",
        "medium", ["V15.2.1"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "A client-side library version is below the last release that fixed known XSS or "
        "prototype-pollution issues.",
        "Known payloads work against the page without any new research.",
        "Upgrade the library and pin the version; add it to the dependency review.",
        ["assets", "supply-chain"]),
    "JS-EVAL": _c(
        "eval or Function constructor used in client code",
        "info", ["V1.3.2"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Client-side code uses eval, new Function or setTimeout with a string argument.",
        "Turns any data reaching that call into executable code.",
        "Replace with parsed JSON and function references.",
        ["assets", "xss"]),
    "SEC-JS-SECRET": _c(
        "Credential-shaped string in client-side code",
        "high", ["V13.3.1"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "A string matching a known API key, token or private key format appears in a JavaScript "
        "bundle served to the browser.",
        "Anyone can read it. Publishable keys are expected in the browser; secret keys, service "
        "tokens and signing keys are not.",
        "Move secret keys server-side and proxy the call; rotate anything that has been exposed.",
        ["assets", "secrets"]),
    "SEC-ENTROPY": _c(
        "High-entropy string in client-side code",
        "info", ["V13.3.1"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A long random-looking string sits next to a key-like identifier in client code.",
        "May be a public identifier, may be a key. Needs a human look.",
        "Confirm what it is; if it grants access, move it server-side.",
        ["assets", "secrets"]),
    "SRCMAP": _c(
        "Source map published for application bundles",
        "low", ["V13.4.1"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A .map file is served next to the bundle, exposing original source, file paths and comments.",
        "Shortens the path to finding logic flaws and internal endpoints; occasionally exposes "
        "comments left in source.",
        "Generate maps only for internal builds, or restrict them by path.",
        ["assets", "fingerprint"]),
    "HTML-COMMENT": _c(
        "Developer comment in page source",
        "info", ["V13.4.5"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "An HTML comment mentions internal hosts, ticket numbers, credentials or future features.",
        "Context for an attacker; occasionally a leaked value.",
        "Strip comments from production templates.",
        ["assets", "fingerprint"]),
    # ---------------------------------------------------------------- paths
    "PATH-SENSITIVE": _c(
        "Sensitive file or endpoint reachable",
        "high", ["V13.4.1"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "A well-known path returns content: source control metadata, .env, backups, phpinfo, "
        "an API specification or an admin console.",
        "Depends on the file, but .env and .git alone commonly disclose credentials and full source.",
        "Block these paths at the web server and deploy without VCS metadata.",
        ["config", "exposure"]),
    "DIR-LISTING": _c(
        "Directory listing enabled",
        "low", ["V13.4.3"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A request to a directory returns an index of its files.",
        "Reveals file names, backups and uploads that were not linked anywhere.",
        "Disable autoindex / Options -Indexes.",
        ["config", "exposure"]),
    "ERROR-DISCLOSURE": _c(
        "Error page discloses stack trace or framework detail",
        "low", ["V16.5.1"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A request for a missing path returns a framework error page with paths, versions or "
        "a stack trace.",
        "Confirms the stack and gives internal structure for further probing.",
        "Serve a generic error page in production and log the detail server-side.",
        ["config", "fingerprint"]),
    "API-SPEC-EXPOSED": _c(
        "API specification published",
        "info", ["V13.4.5"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "An OpenAPI, Swagger or GraphQL schema is reachable without authentication.",
        "Not a flaw by itself: it documents every endpoint, parameter and model for the tester "
        "and for an attacker. Verify each documented endpoint is authorised.",
        "Keep it public only if intended; otherwise gate it.",
        ["api", "exposure"]),
    "CACHE-SENSITIVE": _c(
        "Authenticated page cacheable by shared caches",
        "low", ["V14.3.2"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "A page behind login returns no Cache-Control: no-store and no Vary: Cookie.",
        "An intermediary cache or a shared browser can serve one user's page to another.",
        "Send Cache-Control: no-store on authenticated responses.",
        ["session", "privacy"]),
    # ---------------------------------------------------------------- tls
    "TLS-PROTO": _c(
        "Deprecated TLS versions accepted",
        "low", ["V12.1.1"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "The server completes a handshake with TLS 1.0 or TLS 1.1.",
        "Those versions have known weaknesses and are no longer recommended by ASVS or the ISM.",
        "Require TLS 1.2 as the minimum; enable 1.3 where possible.",
        ["tls"], phase="tls"),
    "TLS-CIPHER": _c(
        "Weak cipher suite negotiated",
        "low", ["V12.1.2"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "The negotiated cipher is CBC-mode, export-grade, RC4, 3DES or under 128 bits.",
        "Marginal on its own; matters for long-lived sessions and legacy clients.",
        "Prefer AEAD suites (AES-GCM, ChaCha20-Poly1305) and order them first.",
        ["tls"], phase="tls"),
    "TLS-CERT-EXPIRY": _c(
        "TLS certificate expiring soon or expired",
        "medium", ["V12.2.2"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
        "The certificate expires within 30 days, or the chain does not validate.",
        "An expired certificate blocks users behind strict clients and trains them to click through warnings.",
        "Automate renewal and monitoring with at least 30 days of warning.",
        ["tls"], phase="tls"),
    "TLS-KEY": _c(
        "TLS certificate key below current guidance",
        "low", ["V11.2.3"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "The certificate uses an RSA key below 2048 bits, a weak signature algorithm, or an "
        "unexpected key type.",
        "Weak keys shorten the practical life of the certificate.",
        "Use RSA 2048+ or ECDSA P-256 with SHA-256.",
        ["tls"], phase="tls"),
    # ---------------------------------------------------------------- dns
    "DNS-SPF": _c(
        "SPF record missing or too permissive",
        "medium", ["V13.2.3"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "No SPF record, a neutral (~all) or soft-fail (?all) policy, or more than ten DNS lookups.",
        "Anyone can send mail as the domain; staff and customers are phishable with a credible "
        "From address, and password reset mail is easier to spoof.",
        "Publish v=spf1 with -all and stay inside ten lookups; flatten or split where needed.",
        ["email"], phase="dns"),
    "DNS-DMARC": _c(
        "DMARC missing or in monitor-only mode",
        "medium", ["V13.2.3"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "No DMARC record, p=none, or no rua reporting address.",
        "Without enforcement, a spoofed sender still lands in inboxes.",
        "Move p=none to p=quarantine then p=reject once the reports are clean.",
        ["email"], phase="dns"),
    "DNS-DKIM": _c(
        "No DKIM key found on common selectors",
        "low", ["V13.2.3"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No DKIM public key was found on the selectors tried (default, google, selector1, "
        "selector2, k1, s1, mail, dkim).",
        "Weakens the DMARC alignment story and message integrity.",
        "Publish DKIM for every sending source and rotate keys annually.",
        ["email"], phase="dns"),
    "DNS-CAA": _c(
        "No CAA record",
        "info", ["V12.2.2"],
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "The domain does not restrict which certificate authorities may issue for it.",
        "A mis-issued certificate from any CA would be trusted.",
        "Publish CAA records naming your CA and its account URI.",
        ["dns"], phase="dns"),
    # ---------------------------------------------------------------- logic
    "RATE-LIMIT": _c(
        "No rate limiting or lockout on authentication",
        "medium", ["V6.3.1", "V2.4.1"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A burst of failed logins is answered without 429, lockout or increasing delay.",
        "Password spraying and credential stuffing proceed at full speed; combined with weak "
        "passwords this is the most common route in.",
        "Add per-account and per-IP throttling with backoff, and a lockout or CAPTCHA after "
        "repeated failures.",
        ["logic", "auth"], phase="logic"),
    "ENUM-LOGIN": _c(
        "Account enumeration through the login or reset response",
        "low", ["V2.4.1", "V6.3.1"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A valid username and an invalid username produce a measurably different response "
        "(status, body length or timing).",
        "Confirms which staff or customer emails are registered, feeding targeted phishing and "
        "password spraying.",
        "Return one generic message and equalise response time for both cases.",
        ["logic", "auth"], phase="logic"),
    "AUTHZ-IDOR": _c(
        "Broken object-level authorisation",
        "high", ["V8.2.2"],
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        "A second account can read an object it does not own by changing the identifier in the URL.",
        "Order history, invoices, addresses and uploaded documents leak between customers, and "
        "the same identifiers usually allow writes.",
        "Authorise every object access against the authenticated subject on the server, not in "
        "the client and not by identifier alone.",
        ["logic", "authz"], phase="authz"),
    "AUTHZ-VERTICAL": _c(
        "Missing function-level authorisation",
        "high", ["V8.2.1"],
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "A lower-privileged account can reach an administrative path.",
        "A standard user reaches staff functions: user management, exports, pricing.",
        "Enforce role checks server-side on every route, with deny by default.",
        ["logic", "authz"], phase="authz"),
    "LOGIC-SESSION-FIXATION": _c(
        "Session identifier not rotated on authentication",
        "medium", ["V7.2.4"],
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "The session cookie value present before login is still in use after login, so "
        "a pre-set identifier survives authentication.",
        "An attacker who can plant a cookie value (a link, a subdomain, a shared device) "
        "fixates the session and later reads it.",
        "Issue a new session identifier on authentication and invalidate the previous one.",
        ["logic", "session"], phase="authz"),
    "LOGIC-NEGATIVE-QUANTITY": _c(
        "Cart accepts a negative quantity",
        "medium", ["V2.2.1"],
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
        "A cart line was accepted with a negative quantity and the line total moved in "
        "the customer's favour.",
        "Negative lines can be stacked to discount an order below cost.",
        "Validate quantity server-side as a positive integer with an upper bound.",
        ["logic"], phase="logic"),
}


def make(check_id: str, url: str, **evidence) -> Finding:
    meta = CHECKS[check_id]
    return Finding(
        check=check_id,
        title=meta["title"],
        severity=meta["severity"],
        url=url,
        description=meta["description"],
        impact=meta["impact"],
        remediation=meta["remediation"],
        evidence=evidence,
        asvs=list(meta["asvs"]),
        tags=list(meta["tags"]),
        cvss=dict(meta["cvss"]),
        phase=meta["phase"],
    )
