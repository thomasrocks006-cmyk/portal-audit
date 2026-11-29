"""DNS and email-authentication checks over DNS-over-HTTPS.

DoH keeps the check dependency-free (no dnspython) and works behind most
egress filters. Every answer is stored in the evidence so the report can show
the raw TXT record.
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request

from . import catalog, util

DOH = "https://cloudflare-dns.com/dns-query"
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "mail", "dkim",
                  "smtp", "s2", "mandrill", "k2", "everlytics")


def query(name: str, rtype: str) -> dict:
    url = f"{DOH}?{urllib.parse.urlencode({'name': name, 'type': rtype, 'do': '1'})}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json",
                                               "User-Agent": "portal-audit/1.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())


def answers(name: str, rtype: str) -> list:
    try:
        data = query(name, rtype)
    except Exception:
        return []
    return [a.get("data", "") for a in data.get("Answer", []) if a.get("type") in _type_codes(rtype)]


def _type_codes(rtype: str) -> tuple:
    return {"TXT": (16,), "MX": (15,), "CAA": (257,), "NS": (2,), "A": (1,), "AAAA": (28,)}.get(rtype, ())


def run(ctx) -> list:
    host = ctx.cfg.host
    if not host:
        return []
    domain = util.registrable(host)
    out = []
    out += spf(domain)
    out += dmarc(domain)
    out += dkim(domain)
    out += caa(ctx, domain)
    return out


def spf(domain):
    out = []
    records = [r.strip('"') for r in answers(domain, "TXT") if "v=spf1" in r]
    if not records:
        out.append(catalog.make("DNS-SPF", f"dns:{domain}", domain=domain, records=[]))
        return out
    record = records[0]
    lookups = len([t for t in record.split() if t.startswith(("include:", "a", "mx", "ptr", "exists:", "redirect"))])
    problems = []
    if "?all" in record or "-all" not in record and "~all" not in record:
        problems.append("no hard or soft fail")
    if "?all" in record:
        problems.append("neutral all")
    if "~all" in record:
        problems.append("soft fail only")
    if lookups > 10:
        problems.append(f"{lookups} DNS lookups (limit 10)")
    if problems:
        out.append(catalog.make("DNS-SPF", f"dns:{domain}", domain=domain, record=record,
                                problems=problems, lookups=lookups))
    return out


def dmarc(domain):
    out = []
    records = [r.strip('"') for r in answers(f"_dmarc.{domain}", "TXT") if "v=DMARC1" in r]
    if not records:
        out.append(catalog.make("DNS-DMARC", f"dns:{domain}", domain=domain, record=""))
        return out
    record = records[0]
    policy = ""
    for part in record.split(";"):
        part = part.strip()
        if part.startswith("p="):
            policy = part[2:].strip()
    problems = []
    weak_policy = policy in ("", "none", "quarantine")
    if policy in ("", "none"):
        problems.append("policy is none")
    if weak_policy and "rua=" not in record:
        problems.append("no aggregate reports")
    if weak_policy:
        out.append(catalog.make("DNS-DMARC", f"dns:{domain}", domain=domain, record=record,
                                policy=policy, problems=problems))
    else:
        finding = catalog.make("DNS-DMARC", f"dns:{domain}", domain=domain, record=record,
                               policy=policy, problems=["no aggregate reports"])
        finding.severity = "info"
        finding.title = "DMARC enforced but unreported"
        out.append(finding)
    return out


def dkim(domain):
    found = []
    for selector in DKIM_SELECTORS:
        records = answers(f"{selector}._domainkey.{domain}", "TXT")
        if any("p=" in r for r in records):
            found.append(selector)
            if len(found) >= 2:
                break
    if not found:
        return [catalog.make("DNS-DKIM", f"dns:{domain}", domain=domain, selectors_tried=list(DKIM_SELECTORS))]
    return []


def caa(ctx, domain):
    records = answers(domain, "CAA")
    if not records:
        return [catalog.make("DNS-CAA", f"dns:{domain}", domain=domain)]
    return []
