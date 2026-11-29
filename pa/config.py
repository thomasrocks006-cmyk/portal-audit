"""Engagement configuration and the scope guard."""
from __future__ import annotations

import os
import re
from urllib.parse import urlparse

import yaml

from . import util

TEMPLATE = """\
# portal-audit engagement file. Edit the marked values, keep the rest.
engagement:
  client: "@@CLIENT@@"
  reference: "@@REFERENCE@@"
  auditor: "Ironbark"
  asvs_level: 2
  # Written scope and test window, quoted into the report.
  scope_note: "Production portal, unauthenticated and authenticated testing with two test accounts."

target:
  base_url: "@@BASE@@"
  # Only these hosts are ever requested. Add staging hosts here if in scope.
  allowed_hosts: ["@@HOST@@"]
  max_pages: 120
  request_delay: 0.25        # seconds between requests, per host
  timeout: 20
  user_agent: "portal-audit/1.0 (security review; contact @@CONTACT@@)"
  max_js_files: 40
  max_js_bytes: 3000000

# Test accounts. Delete or leave blank to skip the authenticated phases.
accounts:
  primary:
    name: "alice"
    username: "alice@example.com"
    password: "REPLACE_ME"
    login_url: "/login"
    username_field: "email"
    password_field: "password"
    success_marker: "Log out"
  secondary:
    name: "bob"
    username: "bob@example.com"
    password: "REPLACE_ME"
    login_url: "/login"
    username_field: "email"
    password_field: "password"
    success_marker: "Log out"
  # Pages each account can see, used to harvest object identifiers.
  discovery_pages: ["/account", "/orders", "/invoices"]
  # Paths only a privileged account should reach (vertical escalation).
  privileged_paths: ["/admin", "/admin/users"]

# Object patterns drive the IDOR matrix: how to spot ids in a page and how to
# request one. {id} is replaced with the harvested identifier.
object_patterns:
  - name: "order"
    pattern: "/orders/{id}"
    discover_regex: "/orders/(\\\\d+)"
  - name: "invoice"
    pattern: "/invoices/{id}"
    discover_regex: "/invoices/(\\\\d+)"

phases:
  web: true          # headers, cookies, CORS, forms, sensitive paths, error pages
  tls: true
  dns: true
  assets: true       # JS bundles, secrets, library versions, third-party origins
  logic: true        # scenario DSL, rate limit, enumeration
  authz: true        # two-account object matrix and vertical checks
  external: true     # nuclei, wapiti, testssl, ffuf

external:
  nuclei:
    enabled: true
    severity: "info,low,medium,high,critical"
    templates: ""            # empty = bundled template set
    rate_limit: 60
    timeout: 900
  wapiti:
    enabled: true
    level: 1
    modules: "xss,sql,exec,file,ssrf,crlf,htaccess,backup,http_headers,cookieflags,csrf"
    timeout: 1200
  testssl:
    enabled: true
    timeout: 420
  ffuf:
    enabled: false
    wordlist: ""
    timeout: 300

logic:
  scenarios: "patterns/scenarios-default.yml"
  rate_limit:
    samples: 12
    path: ""                 # empty = discovered login form
  enumeration:
    samples: 5
    valid_username: ""       # empty = accounts.primary.username
    invalid_username: "no-such-user-{{nonce}}@example.invalid"

suppressions: "patterns/suppressions.yml"
report:
  title: "Security review"
  contact: "@@CONTACT@@"
  include_info: true
"""


class ScopeError(RuntimeError):
    pass


class Config:
    def __init__(self, data: dict, path: str = ""):
        self.data = data or {}
        self.path = os.path.abspath(path) if path else ""
        self.root = os.path.dirname(self.path) if self.path else os.getcwd()
        target = self.data.setdefault("target", {})
        base = (target.get("base_url") or "").rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise ValueError("target.base_url must start with http:// or https://")
        target["base_url"] = base
        hosts = target.get("allowed_hosts") or [urlparse(base).hostname]
        target["allowed_hosts"] = [h.lower().strip() for h in hosts if h]
        if urlparse(base).hostname not in target["allowed_hosts"]:
            target["allowed_hosts"].append(urlparse(base).hostname)
        target.setdefault("max_pages", 120)
        target.setdefault("request_delay", 0.25)
        target.setdefault("timeout", 20)
        target.setdefault("user_agent", "portal-audit/1.0")
        target.setdefault("max_js_files", 40)
        target.setdefault("max_js_bytes", 3000000)
        self.data.setdefault("engagement", {})
        self.data.setdefault("accounts", {})
        self.data.setdefault("phases", {})
        self.data.setdefault("external", {})
        self.data.setdefault("logic", {})
        self.data.setdefault("report", {})

    # ------------------------------------------------------------------ basics
    @classmethod
    def load(cls, path: str) -> "Config":
        with open(path) as handle:
            return cls(yaml.safe_load(handle) or {}, path)

    @classmethod
    def render_template(cls, base_url: str, client: str = "", reference: str = "", contact: str = "") -> str:
        host = urlparse(base_url).hostname or "example.com"
        text = TEMPLATE
        for token, value in (
            ("@@BASE@@", base_url.rstrip("/")),
            ("@@HOST@@", host),
            ("@@CLIENT@@", client or host),
            ("@@REFERENCE@@", reference or "PA-" + util.utc_now()[:10].replace("-", "")),
            ("@@CONTACT@@", contact or "security@example.com"),
        ):
            text = text.replace(token, value)
        return text

    @classmethod
    def template(cls, base_url: str, client: str = "", reference: str = "", contact: str = "") -> "Config":
        return cls(yaml.safe_load(cls.render_template(base_url, client, reference, contact)), "")

    def save(self, path: str):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(REFERENCE_TO_YAML)  # replaced below for template saves
            handle.write(yaml.safe_dump(self.data, sort_keys=False, width=100))

    # ------------------------------------------------------------------ lookups
    @property
    def base_url(self) -> str:
        return self.data["target"]["base_url"]

    @property
    def host(self) -> str:
        return urlparse(self.base_url).hostname or ""

    @property
    def host_header(self) -> str:
        p = urlparse(self.base_url)
        return p.netloc

    @property
    def target(self) -> dict:
        return self.data["target"]

    @property
    def engagement(self) -> dict:
        return self.data["engagement"]

    @property
    def accounts(self) -> dict:
        return self.data.get("accounts") or {}

    @property
    def object_patterns(self) -> list:
        return self.data.get("object_patterns") or []

    def account(self, which: str) -> dict:
        return (self.accounts.get(which) or {})

    def has_accounts(self) -> bool:
        first = self.account("primary")
        return bool(first.get("username") and first.get("password")
                    and "REPLACE" not in str(first.get("password")))

    def phase(self, name: str) -> bool:
        return bool(self.data.get("phases", {}).get(name, True))

    def ext(self, name: str) -> dict:
        return self.data.get("external", {}).get(name) or {}

    def resolved(self, relative: str) -> str:
        """Resolve a relative path against the engagement file, then the package root, then cwd."""
        if not relative:
            return ""
        if os.path.isabs(relative):
            return relative
        package_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for base in (self.root, package_root, os.getcwd()):
            candidate = os.path.join(base, relative)
            if os.path.exists(candidate):
                return candidate
        return os.path.join(self.root, relative)

    # ------------------------------------------------------------------ scope
    def in_scope(self, url: str) -> bool:
        host = (urlparse(url).hostname or "").lower()
        return host in self.target["allowed_hosts"]

    def guard(self, url: str) -> str:
        if not self.in_scope(url):
            raise ScopeError(f"{url} is outside the configured scope {self.target['allowed_hosts']}")
        return url

    def describe(self) -> dict:
        return {
            "client": self.engagement.get("client", ""),
            "reference": self.engagement.get("reference", ""),
            "auditor": self.engagement.get("auditor", "Ironbark"),
            "asvs_level": self.engagement.get("asvs_level", 2),
            "scope_note": self.engagement.get("scope_note", ""),
            "base_url": self.base_url,
            "allowed_hosts": self.target["allowed_hosts"],
            "accounts": [k for k, v in self.accounts.items() if isinstance(v, dict)
                         and v.get("username") and "REPLACE" not in str(v.get("password"))],
        }


REFERENCE_TO_YAML = "# portal-audit engagement file\n"
