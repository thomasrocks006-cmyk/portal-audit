"""Client-side asset checks: secrets in JavaScript, outdated libraries,
missing subresource integrity, source maps, eval use and third-party origins.

The JS bundle is the fastest place to find something real on a modern portal,
because everything the browser can do is visible there.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from . import catalog, util

SECRETS = [
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("Stripe secret key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b"), "critical"),
    ("Stripe publishable key", re.compile(r"\bpk_live_[0-9a-zA-Z]{20,}\b"), "info"),
    ("Stripe restricted key", re.compile(r"\brk_live_[0-9a-zA-Z]{20,}\b"), "high"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "medium"),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "high"),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"), "high"),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9\-_]{20}\b"), "high"),
    ("SendGrid key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"), "high"),
    ("Twilio key", re.compile(r"\bSK[0-9a-fA-F]{32}\b"), "high"),
    ("Mailgun key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b"), "medium"),
    ("OpenAI key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"), "high"),
    ("Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"), "high"),
    ("Shopify private app token", re.compile(r"\bshpat_[a-f0-9]{32}\b"), "high"),
    ("Square token", re.compile(r"\bsq0atp-[0-9A-Za-z\-_]{22,}\b"), "high"),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "critical"),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "medium"),
    ("Basic credentials in URL", re.compile(r"https?://[^/\s:@]{3,}:[^/\s:@]{3,}@"), "medium"),
]
SENSITIVE_NAME = re.compile(r"(secret|token|api[_-]?key|apikey|password|passwd|private|access[_-]?key|client[_-]?secret)", re.I)
LIBRARY = re.compile(r"([a-zA-Z][\w.\-]+?)[@\-/](\d+\.\d+(?:\.\d+)?)(?:[./\-]|$)")
MIN_SAFE = {
    "jquery": (3, 5, 0), "bootstrap": (4, 3, 1), "angular": (1, 8, 0), "lodash": (4, 17, 21),
    "moment": (2, 29, 4), "react": (16, 14, 0), "vue": (2, 7, 0), "handlebars": (4, 7, 7),
    "underscore": (1, 13, 0), "dompurify": (2, 4, 9), "axios": (0, 21, 2), "jquery-ui": (1, 13, 2),
}


def run(ctx) -> list:
    out = []
    bundles = collect_bundles(ctx)
    out += third_party(ctx)
    out += sri(ctx)
    secrets_found = []
    libs_seen = {}
    eval_hits = []
    for url, text in bundles:
        secrets_found += _secrets(url, text)
        for name, version in _libraries(url, text):
            libs_seen.setdefault((name, version), []).append(url)
        if re.search(r"\beval\s*\(|new\s+Function\s*\(", text):
            eval_hits.append(url)
    out += _secrets_findings(secrets_found)
    out += _library_findings(libs_seen)
    if eval_hits:
        out.append(catalog.make("JS-EVAL", eval_hits[0], files=sorted(set(eval_hits))[:8]))
    out += source_maps(ctx, bundles)
    out += comments(ctx)
    return out


# ---------------------------------------------------------------------- collect
def collect_bundles(ctx):
    bundles = []
    limit = int(ctx.cfg.target.get("max_js_files", 40))
    max_bytes = int(ctx.cfg.target.get("max_js_bytes", 3_000_000))
    seen = set()
    for page in ctx.crawl.html_pages():
        for script in page.scripts:
            if script.get("inline") and len(script["inline"]) > 20:
                key = util.sha256_bytes(script["inline"].encode())[:16]
                if key not in seen:
                    seen.add(key)
                    bundles.append((page.url, script["inline"]))
            src = script.get("src") or ""
            if not src or src in seen:
                continue
            seen.add(src)
            if len(bundles) >= limit:
                return bundles
            try:
                resp = ctx.client.get(src, session=ctx.client.session("anon"))
            except Exception:
                continue
            ctype = resp.header("content-type", "").lower()
            if resp.status != 200 or (ctype and "javascript" not in ctype and "json" not in ctype
                                      and not src.endswith(".js")):
                continue
            if len(resp.content) > max_bytes:
                continue
            bundles.append((src, resp.text))
    return bundles


# ---------------------------------------------------------------------- secrets
def _secrets(url, text):
    hits = []
    for label, regex, severity in SECRETS:
        for match in regex.finditer(text or ""):
            value = match.group(0)
            if label == "OpenAI key" and len(value) < 24:
                continue
            start = max(0, match.start() - 60)
            context = text[start:match.end() + 40].replace("\n", " ")
            hits.append({"label": label, "severity": severity, "value": value,
                         "redacted": util.redact(value), "file": url,
                         "context": util.truncate(context, 160)})
            if len(hits) > 60:
                return hits
    # high entropy assigned values
    for match in re.finditer(r"[\"']?([A-Za-z0-9_]{0,24}(?:secret|token|key|pass)[A-Za-z0-9_]{0,24})[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-\.\+/]{24,120})[\"']", text or "", re.I):
        name, value = match.group(1), match.group(2)
        if util.entropy(value) >= 3.6 and not any(h["value"] == value for h in hits):
            hits.append({"label": "High-entropy value next to a sensitive name", "severity": "info",
                         "value": value, "redacted": util.redact(value), "file": url,
                         "context": util.truncate(f"{name} = {value[:12]}…", 160)})
    return hits


def _secrets_findings(hits):
    out = []
    if not hits:
        return out
    grouped = {}
    for hit in hits:
        grouped.setdefault((hit["label"], hit["file"]), []).append(hit)
    for (label, file), group in grouped.items():
        worst = group[0]
        if worst["severity"] == "info":
            out.append(catalog.make("SEC-ENTROPY", file, label=label, sample=worst["redacted"],
                                    context=worst["context"]))
            continue
        finding = catalog.make("SEC-JS-SECRET", file, label=label, sample=worst["redacted"],
                               context=worst["context"], matches=len(group))
        finding.title = f"{label} in client-side code"
        finding.severity = worst["severity"]
        finding.evidence["label"] = label
        out.append(finding)
    return out


# ---------------------------------------------------------------------- libraries
def _libraries(url, text):
    found = []
    for chunk in [url] + re.findall(r"[\w.\-]+\.js[\"']?", text or "")[:200]:
        low = chunk.lower()
        for name in MIN_SAFE:
            if name in low:
                for m in re.finditer(rf"{re.escape(name)}[@\-/]?v?(\d+\.\d+(?:\.\d+)?)", low):
                    found.append((name, m.group(1)))
                header = re.search(rf"{re.escape(name)}[^\d]{{0,6}}(\d+\.\d+\.\d+)", text or "", re.I)
                if header:
                    found.append((name, header.group(1)))
    return list(dict.fromkeys(found))


def _library_findings(seen):
    out = []
    for (name, version), files in seen.items():
        floor = MIN_SAFE.get(name)
        if not floor:
            continue
        try:
            parts = tuple(int(p) for p in version.split("."))
        except ValueError:
            continue
        if parts < floor:
            out.append(catalog.make("LIB-RETIRE", files[0], library=name, version=version,
                                    safe_from=".".join(map(str, floor)), files=sorted(set(files))[:5]))
    return out


# ---------------------------------------------------------------------- SRI
def sri(ctx):
    out = []
    for page in ctx.crawl.html_pages():
        missing = []
        for script in page.scripts:
            src = script.get("src") or ""
            if not src or util.same_site(src, page.url):
                continue
            if "integrity" not in (script.get("attrs") or {}):
                missing.append(src)
        if missing:
            out.append(catalog.make("TPS-SRI", page.url, scripts=sorted(set(missing))[:10]))
    return out


def third_party(ctx):
    hosts = ctx.crawl.third_party
    if not hosts:
        return []
    detail = {h: {"count": v["count"], "sample": (v["scripts"] or [""])[0]} for h, v in hosts.items()}
    return [catalog.make("TPS-INVENTORY", ctx.cfg.base_url, hosts=detail)]


# ---------------------------------------------------------------------- maps
def source_maps(ctx, bundles):
    out = []
    for url, _ in bundles[:12]:
        if not url.endswith(".js"):
            continue
        try:
            resp = ctx.client.get(url + ".map", follow=False)
        except Exception:
            continue
        if resp.status == 200 and resp.text.strip().startswith("{"):
            out.append(catalog.make("SRCMAP", url + ".map", bytes=len(resp.content)))
            break
    return out


SUSPICIOUS_COMMENT = re.compile(r"(todo|fixme|hack|password|api[_ ]?key|secret|internal|staging|admin|debug)", re.I)


def comments(ctx):
    hits = []
    for page in ctx.crawl.html_pages()[:20]:
        for comment in util.comments(page.text):
            if SUSPICIOUS_COMMENT.search(comment) and len(comment) > 8:
                hits.append({"url": page.url, "comment": util.truncate(comment, 160)})
    if not hits:
        return []
    return [catalog.make("HTML-COMMENT", hits[0]["url"], comments=hits[:6])]
