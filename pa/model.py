"""Finding model and CVSS v3.1 base scoring.

The score is computed from a real vector rather than asserted, so every
severity in the report can be checked by hand against the CVSS calculator.
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass, field, asdict

from . import util

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CONFIDENCE = ["confirmed", "probable", "candidate"]

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def cvss31(vector: str) -> dict:
    """Return {'score': float, 'vector': str} for a CVSS:3.1 base vector."""
    try:
        body = vector.split("CVSS:3.1/", 1)[1]
        m = dict(part.split(":", 1) for part in body.split("/") if ":" in part)
        scope = m.get("S", "U")
        pr = (_PR_C if scope == "C" else _PR_U)[m.get("PR", "N")]
        iss = 1 - ((1 - _CIA[m.get("C", "N")]) * (1 - _CIA[m.get("I", "N")]) * (1 - _CIA[m.get("A", "N")]))
        if scope == "C":
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        exploitability = 8.22 * _AV[m.get("AV", "N")] * _AC[m.get("AC", "L")] * pr * _UI[m.get("UI", "N")]
        if impact <= 0:
            score = 0.0
        elif scope == "U":
            score = min(impact + exploitability, 10)
        else:
            score = min(1.08 * (impact + exploitability), 10)
        # CVSS rounds up to one decimal place
        score = math.ceil(score * 10) / 10
        return {"score": round(score, 1), "vector": vector}
    except Exception:
        return {"score": 0.0, "vector": vector}


def score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    url: str
    confidence: str = "confirmed"
    description: str = ""
    impact: str = ""
    remediation: str = ""
    evidence: dict = field(default_factory=dict)
    asvs: list = field(default_factory=list)
    ism: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    source: str = "portal-audit"
    method: str = "GET"
    status: int = 0
    cvss: dict = field(default_factory=dict)
    instances: int = 1
    instance_urls: list = field(default_factory=list)
    phase: str = "web"
    id: str = ""

    def __post_init__(self):
        if isinstance(self.url, bytes):
            self.url = self.url.decode("utf-8", "replace")
        self.severity = self.severity.lower() if self.severity else "info"
        if self.severity not in SEV_RANK:
            self.severity = "info"
        if not self.cvss:
            self.cvss = {"score": 0.0, "vector": ""}
        if not self.id:
            self.id = "F-" + util.stable_id(self.check, util.norm_url(self.url))
        if not self.instance_urls:
            self.instance_urls = [self.url]

    def add_instance(self, url: str):
        self.instances += 1
        if url not in self.instance_urls:
            self.instance_urls.append(url)

    def dedupe_key(self) -> tuple:
        return (self.check, util.norm_url(self.url))

    def to_dict(self) -> dict:
        return asdict(self)

    def to_jsonl(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Issue:
    """One reported problem, possibly seen at many URLs."""
    check: str
    title: str
    severity: str
    findings: list
    status: str = "open"
    note: str = ""

    @property
    def instances(self) -> int:
        return sum(f.instances for f in self.findings)

    @property
    def urls(self) -> list:
        out = []
        for f in self.findings:
            for u in f.instance_urls:
                if u not in out:
                    out.append(u)
        return out

    @property
    def cvss(self) -> dict:
        return self.findings[0].cvss if self.findings else {"score": 0.0, "vector": ""}

    @property
    def asvs(self) -> list:
        return sorted({a for f in self.findings for a in f.asvs})

    def to_dict(self) -> dict:
        return {
            "check": self.check,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "note": self.note,
            "instances": self.instances,
            "urls": self.urls,
            "cvss": self.cvss,
            "asvs": self.asvs,
            "findings": [f.to_dict() for f in self.findings],
        }
