"""Unauthenticated web checks: headers, cookies, CORS, methods, transport,
forms, sensitive paths, error handling.

Every check is deterministic: it records the request that produced the verdict
so the finding can be re-run by hand.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from . import catalog, util

GOOD_REFERRER = ("no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
                 "origin-when-cross-origin", "no-referrer-when-downgrade")
SENSITIVE_PATHS = [
    ("/.git/config", 0, "VCS metadata"),
    ("/.svn/entries", 0, "VCS metadata"),
    ("/.env", 0, "environment file"),
    ("/.env.local", 0, "environment file"),
    ("/config.json", 200, "configuration file"),
    ("/backup.zip", 0, "archive"),
    ("/db.sql", 0, "database dump"),
    ("/phpinfo.php", 200, "phpinfo"),
    ("/server-status", 200, "server status"),
    ("/.DS_Store", 0, "macOS metadata"),
    ("/web.config", 0, "server configuration"),
    ("/composer.json", 0, "dependency manifest"),
    ("/package.json", 0, "dependency manifest"),
    ("/swagger.json", 0, "API specification"),
    ("/openapi.json", 0, "API specification"),
    ("/api/docs", 200, "API documentation"),
    ("/graphql", 400, "GraphQL endpoint"),
    ("/actuator/health", 0, "Spring actuator"),
    ("/console", 200, "admin console"),
]
STACK_HINTS = ("traceback (most recent call last)", "at java.", "at system.", "stack trace",
               "whoops", "symfony", "laravel", "django", "rails", "werkzeug", "x-powered-by",
               "notice: undefined", "warning: mysql", "fatal error", "odoo", "shopify", "nuxt")


def run(ctx) -> list:
    findings = []
    pages = ctx.crawl.html_pages()
    if not pages:
        return findings
    base = ctx.cfg.base_url
    base_resp = ctx.client.get(base)
    findings += check_headers(ctx, pages, base_resp)
    findings += check_cookies(ctx, pages)
    findings += check_cors(ctx, base)
    findings += check_methods(ctx, base)
    findings += check_http_redirect(ctx)
    findings += check_mixed_content(pages)
    findings += check_forms(ctx, pages)
    findings += check_paths(ctx)
    findings += check_errors(ctx)
    findings += check_cache(pages)
    return findings


# ---------------------------------------------------------------------- headers
def check_headers(ctx, pages, base_resp):
    out = []
    base = ctx.cfg.base_url
    h = base_resp.headers

    csp = h.get("content-security-policy", "")
    if not csp:
        out.append(catalog.make("HDR-CSP", base, headers=dict(list(h.items())[:25]),
                                body=util.truncate(base_resp.text, 400)))
    else:
        weak = [t for t in ("unsafe-inline", "unsafe-eval", "*") if t in csp]
        if weak and ("script-src" in csp or "default-src" in csp):
            out.append(catalog.make("HDR-CSP-WEAK", base, policy=csp, weak_tokens=weak))

    hsts = h.get("strict-transport-security", "")
    if urlparse(base).scheme == "https":
        if not hsts:
            out.append(catalog.make("HDR-HSTS", base, headers=dict(list(h.items())[:25])))
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts)
            if m and int(m.group(1)) < 15552000:
                out.append(catalog.make("HDR-HSTS-SHORT", base, value=hsts, max_age=int(m.group(1))))

    if "nosniff" not in h.get("x-content-type-options", "").lower():
        out.append(catalog.make("HDR-XCTO", base, value=h.get("x-content-type-options", "")))

    ref = h.get("referrer-policy", "").lower()
    if not ref or not any(ref.startswith(r) for r in GOOD_REFERRER):
        out.append(catalog.make("HDR-REFERRER", base, value=ref))

    frame_ok = "frame-ancestors" in csp.lower() or h.get("x-frame-options", "").lower() in ("sameorigin", "deny")
    if not frame_ok:
        out.append(catalog.make("HDR-FRAME", base, csp=csp[:200], xfo=h.get("x-frame-options", "")))

    if not h.get("permissions-policy"):
        out.append(catalog.make("HDR-PERMISSIONS", base, value=""))

    if not h.get("cross-origin-opener-policy") and not h.get("cross-origin-embedder-policy"):
        out.append(catalog.make("HDR-COOP", base))

    banner = {k: v for k, v in h.items()
              if k in ("server", "x-powered-by", "x-aspnet-version", "x-generator", "via")}
    if any(re.search(r"\d+\.\d+", v or "") for v in banner.values()):
        out.append(catalog.make("HDR-BANNER", base, headers=banner))
    return out


# ---------------------------------------------------------------------- cookies
def _parse_set_cookie(value: str) -> dict:
    parts = [p.strip() for p in value.split(";")]
    if not parts:
        return {}
    name, _, val = parts[0].partition("=")
    attrs = {"name": name.strip(), "value": val.strip(), "secure": False, "httponly": False,
             "samesite": "", "domain": "", "path": "", "expires": ""}
    for attr in parts[1:]:
        low = attr.lower()
        if low == "secure":
            attrs["secure"] = True
        elif low == "httponly":
            attrs["httponly"] = True
        elif low.startswith("samesite="):
            attrs["samesite"] = attr.split("=", 1)[1].strip()
        elif low.startswith("domain="):
            attrs["domain"] = attr.split("=", 1)[1].strip()
        elif low.startswith("path="):
            attrs["path"] = attr.split("=", 1)[1].strip()
        elif low.startswith("expires=") or low.startswith("max-age="):
            attrs["expires"] = attr
    return attrs


def _is_sessionish(cookie: dict) -> bool:
    name = cookie["name"].lower()
    return any(t in name for t in ("sess", "sid", "token", "auth", "jwt", "login", "user", "phpsess",
                                   "csrftoken", "remember"))


def check_cookies(ctx, pages):
    out = []
    seen = set()
    for page in pages:
        raw = page.headers.get("Set-Cookie") or page.headers.get("set-cookie")
        if not raw:
            continue
        values = raw if isinstance(raw, list) else [raw]
        for value in values:
            cookie = _parse_set_cookie(value)
            key = (cookie.get("name"), cookie.get("secure"), cookie.get("httponly"), cookie.get("samesite"))
            if not cookie.get("name") or key in seen:
                continue
            seen.add(key)
            shown = {k: cookie[k] for k in ("name", "secure", "httponly", "samesite")}
            if urlparse(page.url).scheme == "https" and not cookie["secure"]:
                out.append(catalog.make("CK-SECURE", page.url, cookie=shown))
            if _is_sessionish(cookie) and not cookie["httponly"]:
                out.append(catalog.make("CK-HTTPONLY", page.url, cookie=shown))
            if not cookie["samesite"] and _is_sessionish(cookie):
                out.append(catalog.make("CK-SAMESITE", page.url, cookie=shown))
            if _is_sessionish(cookie) and not cookie["name"].startswith(("__Host-", "__Secure-")):
                out.append(catalog.make("CK-PREFIX", page.url, cookie=shown))
    return out


# ---------------------------------------------------------------------- CORS
def check_cors(ctx, base):
    out = []
    evil = "https://audit-probe.example"
    for origin in (evil, "null"):
        resp = ctx.client.request("GET", base, headers={"Origin": origin, "Accept": "application/json,text/html"})
        acao = resp.header("access-control-allow-origin")
        acac = resp.header("access-control-allow-credentials").lower()
        if not acao:
            continue
        if acao.strip() == origin:
            if acac == "true":
                out.append(catalog.make("CORS-WILDCARD-CREDS", base, origin=origin, acao=acao, credentials=acac,
                                        response=resp.excerpt(300)))
            else:
                out.append(catalog.make("CORS-REFLECT", base, origin=origin, acao=acao,
                                        response=resp.excerpt(300)))
        elif acao.strip() == "*" and acac == "true":
            out.append(catalog.make("CORS-WILDCARD-CREDS", base, origin=origin, acao=acao, credentials=acac))
    return out


# ---------------------------------------------------------------------- methods
def check_methods(ctx, base):
    out = []
    resp = ctx.client.request("OPTIONS", base, follow=False)
    allow = resp.header("allow") or resp.header("access-control-allow-methods")
    if allow:
        risky = [m for m in re.split(r"[,\s]+", allow.upper()) if m in ("PUT", "DELETE", "PATCH", "PROPFIND", "TRACE")]
        if risky:
            out.append(catalog.make("METHOD-OPTIONS", base, allow=allow, risky=risky))
    trace = ctx.client.request("TRACE", base, follow=False)
    if trace.status == 200 and "message/http" in trace.header("content-type", "").lower():
        out.append(catalog.make("METHOD-TRACE", base, status=trace.status, body=util.truncate(trace.text, 300)))
    return out


# ---------------------------------------------------------------------- transport
def check_http_redirect(ctx):
    out = []
    base = ctx.cfg.base_url
    if not base.startswith("https://"):
        return out
    http_url = "http://" + base.split("://", 1)[1]
    try:
        resp = ctx.client.request("GET", http_url, follow=False)
    except Exception:
        return out
    location = resp.header("location", "")
    if resp.status in (301, 302, 307, 308) and location.lower().startswith("https://"):
        return out
    out.append(catalog.make("REDIR-HTTP", http_url, status=resp.status, location=location,
                            body=util.truncate(resp.text, 300)))
    return out


def check_mixed_content(pages):
    out = []
    for page in pages:
        if not page.url.startswith("https://"):
            continue
        hits = re.findall(r"(?:src|href)=[\"'](http://[^\"']+)[\"']", page.text[:300000])
        if hits:
            out.append(catalog.make("MIXED-CONTENT", page.url, resources=sorted(set(hits))[:10]))
    return out


# ---------------------------------------------------------------------- forms
CSRF_NAMES = ("csrf", "xsrf", "_token", "authenticity_token", "__requestverificationtoken", "antiforgery")


def check_forms(ctx, pages):
    out = []
    for page in pages:
        for form in page.forms:
            fields = form["fields"]
            names = {f["name"].lower() for f in fields}
            has_password = any(f["type"] == "password" for f in fields)
            if has_password and form["method"] == "get":
                out.append(catalog.make("FORM-PASSWORD-GET", page.url, action=form["action"], method=form["method"]))
            if form["method"] == "post" and not any(c in n for n in names for c in CSRF_NAMES):
                interesting = [f["name"] for f in fields if f["name"]]
                if interesting:
                    out.append(catalog.make("FORM-CSRF", page.url, action=form["action"], fields=interesting[:12]))
            if has_password:
                pw = [f for f in fields if f["type"] == "password"]
                if any(not f.get("autocomplete") for f in pw):
                    out.append(catalog.make("FORM-AUTOCOMPLETE", page.url, action=form["action"]))
    return out


# ---------------------------------------------------------------------- paths
def check_paths(ctx):
    out = []
    base = ctx.cfg.base_url
    for path, expect, label in SENSITIVE_PATHS:
        url = urljoin(base + "/", path.lstrip("/"))
        if url.rstrip("/") == base.rstrip("/"):
            continue
        try:
            resp = ctx.client.get(url, follow=False)
        except Exception:
            continue
        if resp.status not in (200, 401, 403, 400):
            continue
        if resp.status in (401, 403) and path not in ("/actuator/health",):
            continue
        body = resp.text[:200000]
        ctype = resp.header("content-type", "")
        looks_real = True
        if path == "/.git/config":
            looks_real = "[core]" in body
        elif path == "/.env":
            looks_real = bool(re.search(r"^[A-Z0-9_]{3,}=", body, re.M))
        elif path.endswith(".json") or path == "/graphql":
            looks_real = body.strip().startswith(("{", "[")) or "graphql" in body.lower()
        elif path in ("/server-status", "/phpinfo.php", "/console", "/api/docs"):
            looks_real = len(body) > 400 and not page_is_404(body)
        elif path in ("/backup.zip", "/db.sql", "/.DS_Store"):
            looks_real = len(resp.content) > 200 and not page_is_404(body)
        if not looks_real or page_is_404(body):
            continue
        severity_ok = resp.status == 200
        if not severity_ok:
            continue
        out.append(catalog.make("PATH-SENSITIVE", url, label=label, status=resp.status,
                                content_type=ctype, snippet=util.truncate(body, 400)))
        if path == "/openapi.json" or path == "/swagger.json":
            out.append(catalog.make("API-SPEC-EXPOSED", url, status=resp.status,
                                    snippet=util.truncate(body, 300)))
    # directory listing
    for probe in ("/assets/", "/images/", "/uploads/", "/static/"):
        url = urljoin(base + "/", probe.lstrip("/"))
        try:
            resp = ctx.client.get(url, follow=False)
        except Exception:
            continue
        if resp.status == 200 and re.search(r"<title>\s*Index of", resp.text, re.I):
            out.append(catalog.make("DIR-LISTING", url, status=resp.status,
                                    snippet=util.truncate(resp.text, 300)))
    return out


def page_is_404(body: str) -> bool:
    low = (body or "").lower()
    return any(t in low for t in ("404 not found", "page not found", "does not exist",
                                  "cannot be found", "not found</h1>")) and len(body) < 6000


# ---------------------------------------------------------------------- errors
def check_errors(ctx):
    out = []
    url = ctx.cfg.base_url + "/pa-probe-" + util.stable_id(util.utc_now()) + "-missing"
    try:
        resp = ctx.client.get(url, follow=False)
    except Exception:
        return out
    body = resp.text[:200000]
    hits = [h for h in STACK_HINTS if h in body.lower()]
    if resp.status >= 400 and hits:
        out.append(catalog.make("ERROR-DISCLOSURE", url, status=resp.status, hints=hits[:6],
                                snippet=util.truncate(body, 600)))
    return out


# ---------------------------------------------------------------------- cache
def check_cache(pages):
    out = []
    for page in pages:
        if not page.headers.get("Set-Cookie"):
            continue
        cache = page.headers.get("Cache-Control") or page.headers.get("cache-control") or ""
        if "no-store" not in cache.lower() and "private" not in cache.lower():
            out.append(catalog.make("CACHE-SENSITIVE", page.url, cache_control=cache))
            break
    return out
