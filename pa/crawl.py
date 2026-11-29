"""Breadth-first same-scope crawler.

The crawler is deliberately conservative: it follows GET links and form targets
only, never submits anything, skips sign-out links and binary assets, and stops
at the configured page budget. Everything it sees is kept in memory for the
checks and on disk as evidence.
"""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urlparse, urlunparse

from . import util

SKIP_EXT = (".pdf", ".zip", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico",
            ".mp4", ".mp3", ".woff", ".woff2", ".ttf", ".eot", ".css", ".map")
SKIP_WORDS = ("logout", "log-out", "signout", "sign-out", "delete", "/cart/remove")
API_HINT = re.compile(r"[\"'](/(?:api|v\d|rest|graphql|ajax)[A-Za-z0-9_\-/{}.]*)['\"]")
ABS_URL = re.compile(r"https?://[^\s\"'<>()]+")


@dataclass
class Page:
    url: str
    status: int
    content_type: str
    headers: dict
    text: str
    title: str = ""
    forms: list = field(default_factory=list)
    scripts: list = field(default_factory=list)
    links: list = field(default_factory=list)
    body_ref: str = ""
    depth: int = 0

    @property
    def path(self) -> str:
        return urlparse(self.url).path or "/"


class Crawler:
    def __init__(self, cfg, client, logger=None):
        self.cfg = cfg
        self.client = client
        self.log = logger or (lambda *a, **k: None)
        self.pages = {}
        self.api_hints = set()
        self.third_party = {}

    def normalise(self, url: str) -> str:
        p = urlparse(url)
        path = re.sub(r"/{2,}", "/", p.path) or "/"
        return urlunparse((p.scheme, p.netloc.lower(), path, "", p.query, ""))

    def crawl(self, start: str = None, limit: int = None, session=None) -> dict:
        base = self.cfg.base_url
        start = start or base
        limit = limit or int(self.cfg.target.get("max_pages", 120))
        queue = deque([(start, 0)])
        seen = {self.normalise(start)}
        while queue and len(self.pages) < limit:
            url, depth = queue.popleft()
            if not self.cfg.in_scope(url) or any(w in url.lower() for w in SKIP_WORDS):
                continue
            try:
                resp = self.client.get(url, session=session)
            except Exception as exc:
                self.log(f"crawl: {url} failed: {exc}")
                continue
            ctype = resp.header("content-type", "").lower()
            if any(ctype.startswith(t) for t in ("image", "font", "audio", "video")) or \
                    any(urlparse(url).path.lower().endswith(e) for e in SKIP_EXT):
                continue
            page = Page(url=self.normalise(resp.url if resp.url else url), status=resp.status,
                        content_type=ctype, headers=resp.raw_headers, text=resp.text if resp.is_text else "",
                        body_ref=getattr(resp, "body_ref", ""), depth=depth)
            page.title = util.page_title(page.text)
            page.forms = util.find_forms(page.text, page.url)
            page.scripts = util.find_scripts(page.text, page.url)
            page.links = util.find_links(page.text, page.url)
            self.pages[page.url] = page
            self._harvest_assets(page)
            if page.status >= 400 or not page.text:
                continue
            for link in page.links + [f["action"] for f in page.forms]:
                norm = self.normalise(link)
                if norm in seen or not self.cfg.in_scope(norm):
                    continue
                if any(urlparse(norm).path.lower().endswith(e) for e in SKIP_EXT):
                    continue
                seen.add(norm)
                queue.append((norm, depth + 1))
        return self.pages

    def _harvest_assets(self, page: Page):
        for script in page.scripts:
            src = script.get("src") or ""
            if src and not util.same_site(src, page.url):
                host = util.host_of(src)
                self.third_party.setdefault(host, {"count": 0, "scripts": []})
                self.third_party[host]["count"] += 1
                self.third_party[host]["scripts"].append(src)
            for hint in API_HINT.findall(script.get("inline") or ""):
                self.api_hints.add(hint)
        for hint in API_HINT.findall(page.text[:400000]):
            self.api_hints.add(hint)
        for raw in ABS_URL.findall(page.text[:400000]):
            if not util.same_site(raw, page.url):
                host = util.host_of(raw)
                if host and host not in self.third_party:
                    self.third_party[host] = {"count": 0, "scripts": []}

    # ------------------------------------------------------------------ views
    def html_pages(self) -> list:
        return [p for p in self.pages.values() if p.text and p.status < 400]

    def forms(self) -> list:
        out = []
        for page in self.pages.values():
            for form in page.forms:
                out.append((page, form))
        return out

    def login_form(self) -> tuple:
        """Best guess at the login form: the first form with a password field."""
        for page, form in self.forms():
            if any(f["type"] == "password" for f in form["fields"]):
                return page, form
        return None, None

    def summary(self) -> dict:
        return {
            "pages": len(self.pages),
            "html_pages": len(self.html_pages()),
            "forms": len(self.forms()),
            "third_party_hosts": sorted(self.third_party),
            "api_hints": sorted(self.api_hints)[:60],
        }
