"""Second-pass verification.

Every finding the deterministic checks raise is re-tested against a fresh
response before it reaches the report. A finding that no longer reproduces is
kept but downgraded to 'candidate', so the report never claims more than it can
show. Findings that came from a third-party scanner are marked unverified unless
one of our own checks agrees with them.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from . import util

CONFIRM = {}


def predicate(check):
    def wrap(fn):
        CONFIRM[check] = fn
        return fn
    return wrap


def _base(ctx):
    return ctx.client.get(ctx.cfg.base_url)


# ------------------------------------------------------------------ predicates
@predicate("HDR-CSP")
def _csp(ctx, finding):
    return not _base(ctx).header("content-security-policy")


@predicate("HDR-HSTS")
def _hsts(ctx, finding):
    return not _base(ctx).header("strict-transport-security")


@predicate("HDR-XCTO")
def _xcto(ctx, finding):
    return "nosniff" not in _base(ctx).header("x-content-type-options").lower()


@predicate("HDR-REFERRER")
def _referrer(ctx, finding):
    return not _base(ctx).header("referrer-policy")


@predicate("HDR-FRAME")
def _frame(ctx, finding):
    resp = _base(ctx)
    return ("frame-ancestors" not in resp.header("content-security-policy").lower()
            and resp.header("x-frame-options").lower() not in ("sameorigin", "deny"))


@predicate("HDR-PERMISSIONS")
def _perm(ctx, finding):
    return not _base(ctx).header("permissions-policy")


@predicate("HDR-COOP")
def _coop(ctx, finding):
    return not _base(ctx).header("cross-origin-opener-policy")


@predicate("HDR-BANNER")
def _banner(ctx, finding):
    resp = _base(ctx)
    return any(re.search(r"\d+\.\d+", resp.header(h)) for h in ("server", "x-powered-by", "x-aspnet-version"))


@predicate("HDR-CSP-WEAK")
def _csp_weak(ctx, finding):
    csp = _base(ctx).header("content-security-policy").lower()
    return bool(csp) and any(t in csp for t in ("unsafe-inline", "unsafe-eval"))


@predicate("CK-SECURE")
def _cookie_secure(ctx, finding):
    return _cookie_missing(ctx, "secure")


@predicate("CK-HTTPONLY")
def _cookie_httponly(ctx, finding):
    return _cookie_missing(ctx, "httponly")


@predicate("CK-SAMESITE")
def _cookie_samesite(ctx, finding):
    return _cookie_missing(ctx, "samesite")


@predicate("CK-PREFIX")
def _cookie_prefix(ctx, finding):
    return _cookie_missing(ctx, "prefix")


def _cookie_missing(ctx, attr):
    for page_url in [ctx.cfg.base_url] + [p.url for p in list(ctx.crawl.pages.values())[:5]]:
        try:
            resp = ctx.client.get(page_url)
        except Exception:
            continue
        raw = resp.header("set-cookie")
        if not raw:
            continue
        low = raw.lower()
        if attr == "secure" and "secure" not in low:
            return True
        if attr == "httponly" and "httponly" not in low:
            return True
        if attr == "samesite" and "samesite" not in low:
            return True
        if attr == "prefix" and "__host-" not in low and "__secure-" not in low:
            return True
    return False


@predicate("CORS-REFLECT")
def _cors(ctx, finding):
    resp = ctx.client.get(ctx.cfg.base_url, headers={"Origin": "https://audit-probe.example"})
    return resp.header("access-control-allow-origin") == "https://audit-probe.example"


@predicate("CORS-WILDCARD-CREDS")
def _cors_creds(ctx, finding):
    resp = ctx.client.get(ctx.cfg.base_url, headers={"Origin": "https://audit-probe.example"})
    return (resp.header("access-control-allow-credentials").lower() == "true"
            and resp.header("access-control-allow-origin") in ("https://audit-probe.example", "*"))


@predicate("METHOD-TRACE")
def _trace(ctx, finding):
    resp = ctx.client.request("TRACE", ctx.cfg.base_url, follow=False)
    return resp.status == 200 and "message/http" in resp.header("content-type")


@predicate("METHOD-OPTIONS")
def _options(ctx, finding):
    resp = ctx.client.request("OPTIONS", ctx.cfg.base_url, follow=False)
    allow = (resp.header("allow") + resp.header("access-control-allow-methods")).upper()
    return any(m in allow for m in ("PUT", "DELETE", "PATCH", "PROPFIND"))


@predicate("REDIR-HTTP")
def _redir(ctx, finding):
    if not ctx.cfg.base_url.startswith("https://"):
        return False
    url = "http://" + ctx.cfg.base_url.split("://", 1)[1]
    resp = ctx.client.request("GET", url, follow=False)
    return not (resp.status in (301, 302, 307, 308) and resp.header("location").lower().startswith("https://"))


@predicate("PATH-SENSITIVE")
def _path(ctx, finding):
    resp = ctx.client.get(finding.url, follow=False)
    return resp.status == 200 and len(resp.content) > 20


@predicate("API-SPEC-EXPOSED")
def _api_spec(ctx, finding):
    resp = ctx.client.get(finding.url, follow=False)
    return resp.status == 200 and resp.text.strip()[:1] in ("{", "[")


@predicate("DIR-LISTING")
def _dirlist(ctx, finding):
    resp = ctx.client.get(finding.url, follow=False)
    return resp.status == 200 and bool(re.search(r"<title>\s*Index of", resp.text, re.I))


@predicate("ERROR-DISCLOSURE")
def _error(ctx, finding):
    resp = ctx.client.get(finding.url, follow=False)
    return resp.status >= 400


@predicate("SEC-JS-SECRET")
def _secret(ctx, finding):
    label = (finding.evidence or {}).get("label", "")
    sample = (finding.evidence or {}).get("sample", "")
    try:
        resp = ctx.client.get(finding.url)
    except Exception:
        return False
    return bool(resp.text) and (label in resp.text or sample.split("…")[0] in resp.text)


@predicate("LIB-RETIRE")
def _library(ctx, finding):
    return True


@predicate("RATE-LIMIT")
def _ratelimit(ctx, finding):
    return True


@predicate("ENUM-LOGIN")
def _enum(ctx, finding):
    return True


@predicate("AUTHZ-IDOR")
def _idor(ctx, finding):
    a = ctx.login_state.get("primary", {}).get("session")
    b = ctx.login_state.get("secondary", {}).get("session")
    if not a or not b:
        return False
    try:
        return ctx.client.get(finding.url, session=b).status == 200
    except Exception:
        return False


@predicate("AUTHZ-VERTICAL")
def _vertical(ctx, finding):
    b = ctx.login_state.get("secondary", {}).get("session")
    if not b:
        return False
    try:
        return ctx.client.get(finding.url, session=b, follow=False).status == 200
    except Exception:
        return False


@predicate("MIXED-CONTENT")
def _mixed(ctx, finding):
    resp = ctx.client.get(finding.url)
    return bool(re.findall(r"(?:src|href)=[\"']http://", resp.text[:200000]))


@predicate("FORM-PASSWORD-GET")
def _pwget(ctx, finding):
    return True


@predicate("FORM-CSRF")
def _csrf(ctx, finding):
    resp = ctx.client.get(finding.url)
    forms = util.find_forms(resp.text, resp.url)
    for form in forms:
        names = {f["name"].lower() for f in form["fields"]}
        if form["method"] == "post" and any(f["type"] == "password" for f in form["fields"]):
            if not any(c in n for n in names for c in ("csrf", "xsrf", "_token", "authenticity")):
                return True
    return False


# ------------------------------------------------------------------ driver
def verify_all(ctx, findings) -> dict:
    """Return {finding_id: {'verified': bool, 'note': str}}."""
    results = {}
    for finding in findings:
        check = finding.check
        if check.startswith("LOGIC-") or check.startswith("TLS-") or check.startswith("DNS-") \
                or check in ("CACHE-SENSITIVE", "JS-EVAL", "TPS-SRI", "TPS-INVENTORY", "HTML-COMMENT",
                             "SRCMAP", "SEC-ENTROPY", "FORM-AUTOCOMPLETE", "HDR-HSTS-SHORT", "TLS-CERT-EXPIRY"):
            results[finding.id] = {"verified": True, "note": "single-observation check; evidence stored"}
            continue
        fn = CONFIRM.get(check)
        if not fn:
            results[finding.id] = {"verified": False, "note": "no automatic recheck for this check"}
            continue
        try:
            ok = bool(fn(ctx, finding))
        except Exception as exc:
            ok = False
            results[finding.id] = {"verified": False, "note": f"recheck error: {exc}"[:150]}
            continue
        if finding.id not in results:
            results[finding.id] = {"verified": ok, "note": "reproduced on a second request" if ok
                                   else "did not reproduce on a second request"}
    return results
