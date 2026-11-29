"""Triage: dedupe, confidence, suppression and grouping into issues.

This is the layer that turns a pile of tool output into something a client can
read: one row per problem, a count of where it was seen, and an honest
confidence. Suppressions are explicit and carry a reason, so 'accepted risk' is
auditable rather than silent.
"""
from __future__ import annotations

import json
import os
import re

import yaml

from . import util
from .model import Issue

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# External tools that independently confirm one of our own checks. Agreement is
# recorded rather than silently deduped: two independent observations are worth
# more than one, and the report shows when a tool and a built-in check agree.
CORROBORATES = {
    "NUCLEI-COOKIES-WITHOUT-HTTPONLY": "CK-HTTPONLY",
    "NUCLEI-COOKIES-WITHOUT-SECURE": "CK-SECURE",
    "NUCLEI-MISSING-COOKIE-SAMESITE-STRICT": "CK-SAMESITE",
    "WAPITI-SECURE-FLAG-COOKIE": "CK-SECURE",
    "WAPITI-HTTPONLY-FLAG-COOKIE": "CK-HTTPONLY",
    "WAPITI-CSRF": "FORM-CSRF",
    "WAPITI-CONTENT-SECURITY-POLICY-CONFIGURATION": "HDR-CSP",
    "WAPITI-CLICKJACKING-PROTECTION": "HDR-FRAME",
    "TESTSSL-HSTS": "HDR-HSTS",
    "TESTSSL-TLS1": "TLS-PROTO",
    "TESTSSL-TLS1-1": "TLS-PROTO",
}


def corroborate(findings) -> None:
    present = {f.check for f in findings}
    for finding in findings:
        target = CORROBORATES.get(finding.check)
        if not target or target not in present:
            continue
        finding.confidence = "confirmed"
        finding.tags = sorted(set(finding.tags) | {f"corroborates:{target}"})
        finding.evidence.setdefault("corroboration", f"independent agreement with {target}")
    for finding in findings:
        for other in findings:
            if other.check and f"corroborates:{finding.check}" in other.tags:
                finding.tags = sorted(set(finding.tags) | {f"corroborated-by:{other.source}"})
                break


def load_suppressions(path) -> list:
    if not path or not os.path.exists(path):
        return []
    try:
        with open(path) as handle:
            data = yaml.safe_load(handle) or {}
    except Exception:
        return []
    return data.get("suppressions") or []


def _suppress(check, url, rules) -> object:
    for rule in rules:
        if rule.get("check") and rule["check"] != check:
            continue
        pattern = rule.get("url") or "*"
        if pattern != "*" and not util.within_glob(url, pattern):
            continue
        return rule
    return None


def dedupe(findings) -> list:
    merged = {}
    order = []
    for finding in findings:
        key = finding.dedupe_key()
        if key not in merged:
            merged[key] = finding
            order.append(key)
            continue
        current = merged[key]
        current.instances += finding.instances
        for url in finding.instance_urls:
            if url not in current.instance_urls:
                current.instance_urls.append(url)
        if SEV_ORDER.get(finding.severity, 9) < SEV_ORDER.get(current.severity, 9):
            current.severity = finding.severity
        # keep the richer evidence
        if len(json.dumps(finding.evidence)) > len(json.dumps(current.evidence)):
            current.evidence = finding.evidence
        current.tags = sorted(set(current.tags) | set(finding.tags))
    return [merged[k] for k in order]


def apply_confidence(findings, verification) -> None:
    for finding in findings:
        result = verification.get(finding.id)
        if not result:
            continue
        if result.get("verified"):
            finding.confidence = "confirmed"
            finding.evidence.setdefault("verification", "reproduced on a second request")
        else:
            if finding.confidence == "confirmed":
                finding.confidence = "candidate"
            finding.evidence.setdefault("verification", result.get("note", "not reproduced"))


def group(findings) -> list:
    issues = {}
    for finding in findings:
        key = finding.check
        if key not in issues:
            issues[key] = Issue(check=finding.check, title=finding.title,
                                severity=finding.severity, findings=[])
        issue = issues[key]
        issue.findings.append(finding)
        if SEV_ORDER.get(finding.severity, 9) < SEV_ORDER.get(issue.severity, 9):
            issue.severity = finding.severity
    out = list(issues.values())
    out.sort(key=lambda i: (SEV_ORDER.get(i.severity, 9), -i.instances))
    return out


def run(ctx, findings, verification=None) -> dict:
    rules = load_suppressions(ctx.cfg.resolved(ctx.cfg.data.get("suppressions", "")))
    kept, suppressed = [], []
    for finding in findings:
        rule = _suppress(finding.check, finding.url, rules)
        if rule:
            finding.evidence["suppression"] = {k: rule.get(k) for k in ("status", "reason", "until", "owner")}
            suppressed.append(finding)
        else:
            kept.append(finding)
    kept = dedupe(kept)
    if verification:
        apply_confidence(kept, verification)
    corroborate(kept)
    issues = group(kept)
    for issue in issues:
        issue.findings.sort(key=lambda f: (SEV_ORDER.get(f.severity, 9), -f.instances))
    return {
        "findings": kept,
        "issues": issues,
        "suppressed": suppressed,
        "summary": {
            "raw_findings": len(findings),
            "after_dedupe": len(kept),
            "issues": len(issues),
            "suppressed": len(suppressed),
            "by_severity": {sev: sum(1 for i in issues if i.severity == sev) for sev in SEV_ORDER},
            "confirmed": sum(1 for f in kept if f.confidence == "confirmed"),
            "probable": sum(1 for f in kept if f.confidence == "probable"),
            "candidate": sum(1 for f in kept if f.confidence == "candidate"),
        },
    }


def write(ctx, result) -> str:
    path = os.path.join(ctx.out, "findings", "triaged.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    payload = {
        "generated": util.utc_now(),
        "summary": result["summary"],
        "issues": [i.to_dict() for i in result["issues"]],
        "suppressed": [f.to_dict() for f in result["suppressed"]],
    }
    with open(path, "w") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    return path


def load(ctx) -> dict:
    path = os.path.join(ctx.out, "findings", "triaged.json")
    if not os.path.exists(path):
        raise SystemExit("no triaged findings yet; run the audit first")
    with open(path) as handle:
        return json.load(handle)
