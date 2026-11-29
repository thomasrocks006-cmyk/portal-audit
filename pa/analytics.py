"""Analytics: the numbers the dashboard and the executive summary are built from."""
from __future__ import annotations

from collections import Counter

SEV_WEIGHT = {"critical": 40, "high": 15, "medium": 5, "low": 1, "info": 0}


def risk_index(issues) -> dict:
    score = sum(SEV_WEIGHT.get(i.severity, 0) * max(1, min(i.instances, 5)) for i in issues)
    if score >= 160:
        band, label = 5, "Severe"
    elif score >= 100:
        band, label = 4, "High"
    elif score >= 55:
        band, label = 3, "Elevated"
    elif score >= 20:
        band, label = 2, "Moderate"
    else:
        band, label = 1, "Low"
    return {"score": score, "band": band, "label": label}


def compute(ctx, issues, chains, asvs, timings) -> dict:
    sev = Counter(i.severity for i in issues)
    phase = Counter(f.phase for i in issues for f in i.findings)
    conf = Counter(f.confidence for i in issues for f in i.findings)
    tags = Counter(t for i in issues for f in i.findings for t in f.tags)
    checks = Counter(i.check for i in issues)
    return {
        "generated": __import__("pa.util", fromlist=["utc_now"]).utc_now(),
        "risk": risk_index(issues),
        "issues_total": len(issues),
        "severity": {k: sev.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
        "phase": dict(phase),
        "confidence": {k: conf.get(k, 0) for k in ("confirmed", "probable", "candidate")},
        "top_tags": tags.most_common(10),
        "top_checks": checks.most_common(10),
        "chains": {
            "count": len(chains),
            "critical": sum(1 for c in chains if c.severity == "critical"),
            "high": sum(1 for c in chains if c.severity == "high"),
            "titles": [c.title for c in chains],
        },
        "surface": {
            "pages": len(ctx.crawl.pages),
            "html_pages": len(ctx.crawl.html_pages()),
            "forms": len(ctx.crawl.forms()),
            "third_party_hosts": len(ctx.crawl.third_party),
            "api_hints": len(ctx.crawl.api_hints),
            "requests": ctx.client.requests,
            "request_errors": ctx.client.errors,
        },
        "asvs": {
            "level": asvs.get("level"),
            "total": asvs.get("total"),
            "automated_percent": asvs.get("automated_percent"),
            "evidence_percent": asvs.get("evidence_percent"),
            "manual_percent": asvs.get("manual_percent"),
            "counts": asvs.get("counts"),
        },
        "timings": timings,
        "skipped": ctx.skipped,
    }
