"""Small helpers shared across the package. No third-party dependencies."""
from __future__ import annotations

import hashlib
import math
import re
from difflib import SequenceMatcher
from html import unescape
from urllib.parse import urljoin, urlparse

TAG_RE = re.compile(r"<[^>]+>")
SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.I | re.S)
LINK_RE = re.compile(r"<(?:a|area|link)\b[^>]*?href\s*=\s*[\"']([^\"'#]+)[\"']", re.I)
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
INPUT_RE = re.compile(r"<(input|select|textarea)\b([^>]*)>", re.I)
ATTR_RE = re.compile(r"([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*[\"']([^\"']*)[\"']")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)


def utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slug(value: str, limit: int = 60) -> str:
    out = re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")
    return out[:limit] or "x"


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def origin(url: str) -> str:
    p = urlparse(url)
    port = f":{p.port}" if p.port and p.port not in (80, 443) else ""
    return f"{p.scheme}://{p.netloc.split('@')[-1].split(':')[0]}{port}"


def registrable(host: str) -> str:
    """Rough registrable domain: last two labels (co.nz style handled with three)."""
    host = (host or "").lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two = ".".join(parts[-2:])
    if parts[-2] in ("co", "com", "net", "org", "gov", "edu", "ac") and len(parts) >= 3:
        return ".".join(parts[-3:])
    return two


def same_site(a: str, b: str) -> bool:
    return registrable(host_of(a)) == registrable(host_of(b))


def norm_url(url: str, drop_query: bool = True) -> str:
    p = urlparse(url)
    path = re.sub(r"/+", "/", p.path) or "/"
    path = re.sub(r"/\d+(?=/|$)", "/{id}", path)
    path = re.sub(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)", "/{uuid}", path, flags=re.I)
    q = "" if drop_query else (("?" + p.query) if p.query else "")
    return f"{p.scheme}://{p.netloc.lower()}{path}{q}"


def similarity(a: str, b: str) -> float:
    a = re.sub(r"\s+", " ", a or "")[:6000]
    b = re.sub(r"\s+", " ", b or "")[:6000]
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b, autojunk=False).ratio()


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def redact(value: str, keep: int = 4) -> str:
    value = value or ""
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}…{value[-keep:]} ({len(value)} chars)"


def strip_tags(text: str) -> str:
    return re.sub(r"\s+", " ", unescape(TAG_RE.sub(" ", text or ""))).strip()


def page_title(html: str) -> str:
    m = TITLE_RE.search(html or "")
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""


def attrs(chunk: str) -> dict:
    return {k.lower(): v for k, v in ATTR_RE.findall(chunk or "")}


def find_forms(html: str, base: str) -> list:
    forms = []
    for raw_attrs, body in FORM_RE.findall(html or ""):
        a = attrs(raw_attrs)
        fields = []
        for tag, chunk in INPUT_RE.findall(body):
            fa = attrs(chunk)
            fields.append({
                "tag": tag.lower(),
                "type": (fa.get("type") or ("text" if tag.lower() != "input" else "text")).lower(),
                "name": fa.get("name", ""),
                "autocomplete": fa.get("autocomplete", ""),
            })
        forms.append({
            "action": urljoin(base, a.get("action") or base),
            "method": (a.get("method") or "get").lower(),
            "fields": fields,
        })
    return forms


def find_links(html: str, base: str) -> list:
    out = []
    for href in LINK_RE.findall(html or ""):
        if href.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
            continue
        out.append(urljoin(base, href))
    return out


def find_scripts(html: str, base: str) -> list:
    out = []
    for raw_attrs, body in SCRIPT_RE.findall(html or ""):
        a = attrs(raw_attrs)
        if a.get("src"):
            out.append({"src": urljoin(base, a["src"]), "inline": "", "attrs": a})
        elif body.strip():
            out.append({"src": "", "inline": body.strip()[:4000], "attrs": a})
    return out


def find_meta(html: str) -> dict:
    meta = {}
    for chunk in re.findall(r"<meta\b([^>]*)>", html or "", re.I):
        a = attrs(chunk)
        name = (a.get("name") or a.get("property") or "").lower()
        if name:
            meta[name] = a.get("content", "")
    return meta


def comments(html: str) -> list:
    return [c.strip() for c in COMMENT_RE.findall(html or "") if c.strip()]


def truncate(value: str, limit: int = 240) -> str:
    value = re.sub(r"\s+", " ", value or "").strip()
    return value if len(value) <= limit else value[: limit - 1] + "…"


def dig(obj, path: str, default=None):
    """Minimal dotted/bracketed JSON path: a.b[0].c"""
    cur = obj
    for part in re.findall(r"[^.\[\]]+", path or ""):
        try:
            if isinstance(cur, list):
                cur = cur[int(part)]
            elif isinstance(cur, dict):
                cur = cur[part]
            else:
                return default
        except (KeyError, IndexError, TypeError, ValueError):
            return default
    return cur


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stable_id(*parts) -> str:
    return hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:12]


def to_bool(value, default=False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def within_glob(url: str, pattern: str) -> bool:
    if not pattern:
        return False
    regex = re.escape(norm_url(pattern)).replace(r"\*", ".*")
    return re.search(regex + r"$", norm_url(url)) is not None
