"""HTTP client with an evidence trail.

Every request and response is appended to artefacts/http.jsonl, and bodies of
HTML/JS/JSON are saved once under artefacts/bodies/. The report points at these
files, so a finding can always be traced back to the bytes that produced it.
"""
from __future__ import annotations

import gzip
import http.cookiejar
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import util

RECORD_LIMIT = 2000
TEXTUAL = ("text/", "application/json", "application/javascript", "application/xml",
           "application/xhtml", "application/x-yaml", "image/svg")


class ScopeError(RuntimeError):
    pass


class Response:
    def __init__(self, method, url, status, headers, content, elapsed, session, request_headers=None, request_body=None):
        self.method = method
        self.url = url
        self.status = int(status or 0)
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.raw_headers = dict(headers or {})
        self.content = content or b""
        self.elapsed = elapsed
        self.session = session
        self.request_headers = request_headers or {}
        self.request_body = request_body or b""

    @property
    def text(self) -> str:
        ctype = self.headers.get("content-type", "")
        charset = "utf-8"
        if "charset=" in ctype:
            charset = ctype.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            return self.content.decode(charset, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")

    def header(self, name, default=""):
        return self.headers.get(name.lower(), default)

    def json(self, default=None):
        try:
            return json.loads(self.text)
        except Exception:
            return default

    @property
    def is_html(self) -> bool:
        return "html" in self.header("content-type", "").lower() or self.text.lstrip()[:15].lower().startswith("<!doctype html")

    @property
    def is_text(self) -> bool:
        ctype = self.header("content-type", "").lower()
        return any(ctype.startswith(t) or t in ctype for t in TEXTUAL) or not ctype

    def excerpt(self, limit=700) -> dict:
        return {
            "status": self.status,
            "url": self.url,
            "headers": {k: v for k, v in list(self.raw_headers.items())[:20]},
            "body": util.truncate(self.text, limit) if self.is_text else f"<{len(self.content)} bytes>",
        }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Session:
    """A cookie-carrying browser identity (anonymous, alice, bob)."""

    def __init__(self, client, name="anon"):
        self.client = client
        self.name = name
        self.jar = http.cookiejar.CookieJar()

    @property
    def cookies(self) -> dict:
        return {c.name: c.value for c in self.jar}

    def clear(self):
        self.jar.clear()


class Client:
    def __init__(self, cfg, artefacts_dir, logger=None):
        self.cfg = cfg
        self.dir = artefacts_dir
        self.log = logger or (lambda *a, **k: None)
        self.requests = 0
        self.errors = 0
        self.history = []
        self._last = {}
        os.makedirs(os.path.join(self.dir, "bodies"), exist_ok=True)
        self.trail = open(os.path.join(self.dir, "http.jsonl"), "a", buffering=1)
        self.delay = float(cfg.target.get("request_delay", 0.25) or 0)
        self.timeout = float(cfg.target.get("timeout", 20) or 20)
        self.ua = cfg.target.get("user_agent", "portal-audit/1.0")
        self.sessions = {}
        self.tls_ok = True

    # ------------------------------------------------------------------ helpers
    def session(self, name="anon") -> Session:
        if name not in self.sessions:
            self.sessions[name] = Session(self, name)
        return self.sessions[name]

    def _pace(self, host):
        last = self._last.get(host, 0)
        wait = self.delay - (time.time() - last)
        if wait > 0:
            time.sleep(wait)
        self._last[host] = time.time()

    def _opener(self, session, follow=True, verify=True):
        handlers = [urllib.request.HTTPCookieProcessor(session.jar)]
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        if not follow:
            handlers.append(_NoRedirect())
        return urllib.request.build_opener(*handlers)

    def _record(self, method, url, req_headers, req_body, resp, err=None):
        entry = {
            "t": util.utc_now(), "method": method, "url": url,
            "req_headers": {k: v for k, v in req_headers.items() if k.lower() not in ("cookie",)},
            "req_body": util.truncate(req_body.decode("utf-8", "replace"), 600) if req_body else "",
        }
        if err:
            entry["error"] = str(err)[:300]
        else:
            entry["status"] = resp.status
            entry["resp_headers"] = resp.raw_headers
            entry["len"] = len(resp.content)
            entry["ms"] = round(resp.elapsed * 1000)
            entry["sha256"] = util.sha256_bytes(resp.content)[:16]
        try:
            self.trail.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass
        self.history.append(entry)

    def _save_body(self, url, content) -> str:
        if not content or len(content) > 4_000_000:
            return ""
        name = util.slug(urlparse_path(url).replace("/", "_"))[:80] + "-" + util.sha256_bytes(content)[:10] + ".txt"
        path = os.path.join(self.dir, "bodies", name)
        if not os.path.exists(path):
            with open(path, "wb") as handle:
                handle.write(content)
        return os.path.relpath(path, self.dir)

    # ------------------------------------------------------------------ request
    def request(self, method, url, data=None, json_body=None, headers=None,
                session=None, follow=True, verify=True, allow_out_of_scope=False,
                timeout=None):
        method = method.upper()
        if not allow_out_of_scope:
            self.cfg.guard(url)
        session = session or self.session("anon")
        headers = dict(headers or {})
        headers.setdefault("User-Agent", self.ua)
        headers.setdefault("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
        headers.setdefault("Accept-Language", "en-AU,en;q=0.9")
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode()
            headers.setdefault("Content-Type", "application/json")
        elif data:
            body = urllib.parse.urlencode(data, doseq=True).encode()
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        self._pace(util.host_of(url))
        started = time.time()
        self.requests += 1
        try:
            with self._opener(session, follow=follow, verify=verify).open(req, timeout=timeout or self.timeout) as raw:
                content = raw.read()
                if raw.headers.get("Content-Encoding", "").lower() == "gzip":
                    try:
                        content = gzip.decompress(content)
                    except Exception:
                        pass
                resp = Response(method, raw.geturl(), raw.status, dict(raw.headers), content,
                                time.time() - started, session.name, headers, body or b"")
        except urllib.error.HTTPError as exc:
            content = exc.read() if hasattr(exc, "read") else b""
            resp = Response(method, url, exc.code, dict(exc.headers or {}), content,
                            time.time() - started, session.name, headers, body or b"")
        except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError, ValueError) as exc:
            self.errors += 1
            self._record(method, url, headers, body, None, err=exc)
            if verify and isinstance(exc, ssl.SSLError):
                self.tls_ok = False
                return self.request(method, url, data, json_body, headers, session, follow,
                                    verify=False, allow_out_of_scope=True, timeout=timeout)
            raise
        resp.body_ref = self._save_body(url, resp.content) if resp.is_text and len(resp.content) < 2_000_000 else ""
        self._record(method, url, headers, body, resp)
        return resp

    # ------------------------------------------------------------------ sugar
    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, data=None, **kw):
        return self.request("POST", url, data=data, **kw)

    def post_json(self, url, payload, **kw):
        return self.request("POST", url, json_body=payload, **kw)

    def head(self, url, **kw):
        kw.setdefault("follow", False)
        return self.request("HEAD", url, **kw)

    def close(self):
        try:
            self.trail.close()
        except Exception:
            pass


def urlparse_path(url: str) -> str:
    return urllib.parse.urlparse(url).path or "/"
