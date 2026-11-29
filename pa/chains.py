"""Chained-consequence engine.

Single findings are inventory. The value is in the joins: a key in the bundle
plus an unthrottled login plus an enumerable account is an account-takeover
path, not three medium issues. Each rule names the findings it needs, the
escalated severity and the story an attacker would actually walk.

Rules are data (patterns/chains.yml) so the chain library grows without code.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

import yaml


@dataclass
class Chain:
    id: str
    title: str
    severity: str
    narrative: str
    steps: list
    findings: list = field(default_factory=list)
    requires: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "title": self.title, "severity": self.severity,
            "narrative": self.narrative, "steps": self.steps,
            "requires": self.requires,
            "findings": [{"check": f.check, "title": f.title, "severity": f.severity, "url": f.url}
                         for f in self.findings],
        }


def load_rules(path: str) -> list:
    if not path:
        return []
    try:
        with open(path) as handle:
            data = yaml.safe_load(handle) or {}
    except Exception:
        return []
    return [r for r in data.get("chains", []) if r.get("enabled", True)]


def _matches(selector: str, issue) -> bool:
    selector = str(selector)
    tags = {t for f in issue.findings for t in (f.tags or [])}
    phases = {f.phase for f in issue.findings}
    if selector.startswith("tag:"):
        return selector[4:] in tags
    if selector.startswith("severity:"):
        return issue.severity == selector.split(":", 1)[1]
    if selector.startswith("phase:"):
        return selector.split(":", 1)[1] in phases
    if selector.startswith("re:"):
        return bool(re.search(selector[3:], issue.check))
    return issue.check == selector


def _pick(selector, issues):
    return [i for i in issues if _matches(selector, i)]


def build(issues, rules) -> list:
    chains = []
    seen = set()
    for rule in rules:
        requires = rule.get("requires") or []
        if not requires:
            continue
        chosen = []
        ok = True
        for selector in requires:
            pool = _pick(selector, [i for i in issues if i not in chosen])
            if not pool:
                ok = False
                break
            pool.sort(key=lambda i: ("critical", "high", "medium", "low", "info").index(i.severity))
            chosen.append(pool[0])
        if not ok:
            continue
        key = (rule["id"], tuple(sorted(i.check for i in chosen)))
        if key in seen:
            continue
        seen.add(key)
        chains.append(Chain(
            id=rule["id"],
            title=rule.get("title", rule["id"]),
            severity=rule.get("escalate", "high"),
            narrative=(rule.get("narrative") or "").strip(),
            steps=[s for s in (rule.get("steps") or [])],
            findings=[i.findings[0] for i in chosen],
            requires=requires,
        ))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    chains.sort(key=lambda c: (order.get(c.severity, 9), -len(c.findings)))
    return chains


def render_steps(chain: Chain, findings) -> list:
    """Substitute {CHECK-ID} placeholders with the matching finding's title and URL."""
    index = {}
    for finding in findings:
        index.setdefault(finding.check, finding)
    out = []
    for step in chain.steps:
        text = step
        for check, finding in index.items():
            text = text.replace("{" + check + "}", f"{finding.title} ({finding.url})")
        out.append(text)
    return out


def summary(chains) -> dict:
    return {
        "count": len(chains),
        "critical": sum(1 for c in chains if c.severity == "critical"),
        "high": sum(1 for c in chains if c.severity == "high"),
        "titles": [c.title for c in chains],
    }
