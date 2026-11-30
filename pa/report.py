"""Report assembly: markdown, JSON and the standalone HTML dashboard."""
from __future__ import annotations

import json
import os

from . import access as access_mod
from . import util
from .report_html import render_html

SEV_EMOJI = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}


def write_all(ctx, triaged, built_chains, coverage, stats, verification, access_data=None) -> dict:
    payload = build_payload(ctx, triaged, built_chains, coverage, stats, verification, access_data)
    out_dir = os.path.join(ctx.out, "report")
    os.makedirs(out_dir, exist_ok=True)
    paths = {}
    paths["json"] = os.path.join(out_dir, "report.json")
    with open(paths["json"], "w") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    paths["md"] = os.path.join(out_dir, "report.md")
    with open(paths["md"], "w") as handle:
        handle.write(markdown(payload))
    paths["html"] = os.path.join(out_dir, "report.html")
    with open(paths["html"], "w") as handle:
        handle.write(render_html(payload))
    return paths


def build_payload(ctx, triaged, built_chains, coverage, stats, verification, access_data=None) -> dict:
    issues = triaged["issues"]
    engagement = ctx.cfg.describe()
    findings = []
    for issue in issues:
        first = issue.findings[0]
        findings.append({
            "check": issue.check,
            "title": issue.title,
            "severity": issue.severity,
            "confidence": first.confidence,
            "instances": issue.instances,
            "urls": issue.urls[:20],
            "asvs": issue.asvs,
            "cvss": issue.cvss,
            "description": first.description,
            "impact": first.impact,
            "remediation": first.remediation,
            "evidence": first.evidence,
            "phase": first.phase,
            "source": first.source,
            "tags": first.tags,
            "verification": verification.get(first.id, {}),
        })
    return {
        "generated": util.utc_now(),
        "engagement": engagement,
        "risk": stats["risk"],
        "stats": stats,
        "findings": findings,
        "chains": [c.to_dict() | {"steps": c.steps} for c in built_chains],
        "asvs": {k: v for k, v in coverage.items() if k != "rows"},
        "asvs_rows": [r for r in coverage.get("rows", []) if r["state"] in ("finding", "not_tested")],
        "suppressed": [f.to_dict() for f in triaged["suppressed"]],
        "skipped": ctx.skipped,
        "access": access_data,
        "summary_line": summary_line(ctx, findings, built_chains, coverage),
    }


def summary_line(ctx, findings, built_chains, coverage):
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low", "info")}
    top = built_chains[0].title if built_chains else "no chain above medium"
    return (f"{counts['critical']} critical, {counts['high']} high, {counts['medium']} medium, "
            f"{counts['low']} low across {len(findings)} issues. Leading chain: {top}. "
            f"Automated ASVS evidence covers {coverage.get('automated_percent')}% of level "
            f"{coverage.get('level')} requirements.")


def _evidence_block(evidence) -> str:
    if not evidence:
        return ""
    lines = ["```"]
    for key, value in list(evidence.items())[:12]:
        text = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
        lines.append(f"{key}: {util.truncate(text, 700)}")
    lines.append("```")
    return "\n".join(lines)


def markdown(payload) -> str:
    e = payload["engagement"]
    risk = payload["risk"]
    s = payload["stats"]
    lines = []
    lines.append(f"# {e.get('client') or 'Portal'} — security review")
    lines.append("")
    lines.append(f"**Reference** {e.get('reference')}  ")
    lines.append(f"**Target** {e.get('base_url')}  ")
    lines.append(f"**Date** {payload['generated'][:10]}  ")
    lines.append(f"**Standard** OWASP ASVS 5.0 level {e.get('asvs_level')}  ")
    lines.append(f"**Risk** {risk['label']} (index {risk['score']})")
    lines.append("")
    lines.append("## Executive summary")
    lines.append("")
    lines.append(payload["summary_line"])
    lines.append("")
    if payload.get("access"):
        lines.append(access_mod.markdown(payload["access"]))
        lines.append("")
    if payload["chains"]:
        lines.append("### The paths that matter")
        for chain in payload["chains"][:5]:
            lines.append(f"**{chain['severity'].upper()} — {chain['title']}**")
            lines.append("")
            if chain.get("narrative"):
                lines.append(chain["narrative"])
                lines.append("")
            for i, step in enumerate(chain.get("steps", []), 1):
                lines.append(f"{i}. {_fill(step, payload)}")
            lines.append("")
    lines.append("## Findings")
    lines.append("")
    lines.append("| # | Severity | Issue | Confidence | Seen at | ASVS |")
    lines.append("|---|---|---|---|---|---|")
    for i, f in enumerate(payload["findings"], 1):
        lines.append(f"| {i} | {SEV_EMOJI.get(f['severity'], f['severity'])} | {f['title']} | "
                     f"{f['confidence']} | {f['instances']} | {', '.join(f['asvs']) or '—'} |")
    lines.append("")
    for i, f in enumerate(payload["findings"], 1):
        lines.append(f"### {i}. {f['title']} — {f['severity'].upper()}")
        lines.append("")
        lines.append(f"*Check* `{f['check']}` · *confidence* {f['confidence']} · "
                     f"*instances* {f['instances']} · *CVSS* {f['cvss'].get('score', 0)} "
                     f"`{f['cvss'].get('vector', '')}`")
        lines.append("")
        if f["urls"]:
            lines.append("Affected: " + ", ".join(f"`{u}`" for u in f["urls"][:6]))
            lines.append("")
        lines.append(f["description"])
        lines.append("")
        lines.append(f"**Impact.** {f['impact']}")
        lines.append("")
        lines.append(f"**Remediation.** {f['remediation']}")
        lines.append("")
        if f["evidence"]:
            lines.append(_evidence_block(f["evidence"]))
            lines.append("")
    lines.append("## ASVS 5.0 coverage")
    lines.append("")
    counts = payload["asvs"].get("counts", {})
    lines.append(f"Level {payload['asvs'].get('level')} — {payload['asvs'].get('total')} applicable requirements. "
                 f"Automated evidence {payload['asvs'].get('automated_percent')}%, "
                 f"manual review {payload['asvs'].get('manual_percent')}%, "
                 f"findings raised {counts.get('finding', 0)}.")
    lines.append("")
    lines.append("| Chapter | Requirements | Findings | Verified | Manual | Verdict |")
    lines.append("|---|---|---|---|---|---|")
    for ch in payload["asvs"].get("chapters", []):
        lines.append(f"| {ch['chapter']} {ch['name']} | {ch['total']} | {ch['finding']} | "
                     f"{ch['verified']} | {ch['manual']} | {ch['verdict']} |")
    lines.append("")
    lines.append("## Method and surface")
    lines.append("")
    surface = s["surface"]
    lines.append(f"{surface['pages']} pages crawled, {surface['forms']} forms, "
                 f"{surface['third_party_hosts']} third-party hosts, {surface['requests']} requests.")
    lines.append("")
    lines.append("| Tool | Version |")
    lines.append("|---|---|")
    for tool, version in sorted(s.get("tools", {}).items()) if s.get("tools") else []:
        lines.append(f"| {tool} | {version} |")
    lines.append("")
    if payload["skipped"]:
        lines.append("Not tested: " + "; ".join(payload["skipped"]))
        lines.append("")
    lines.append("## Remediation plan")
    lines.append("")
    for horizon, sevs in (("Now (0–14 days)", ("critical", "high")),
                          ("30 days", ("medium",)),
                          ("90 days", ("low", "info"))):
        group = [f for f in payload["findings"] if f["severity"] in sevs]
        if not group:
            continue
        lines.append(f"**{horizon}**")
        for f in group:
            lines.append(f"- {f['title']} ({f['check']})")
        lines.append("")
    lines.append("---")
    lines.append(f"Generated by portal-audit {payload['generated']}. Raw evidence in `artefacts/`, "
                 f"machine-readable findings in `findings/triaged.json`.")
    return "\n".join(lines) + "\n"


def _fill(step, payload):
    for finding in payload["findings"]:
        step = step.replace("{" + finding["check"] + "}", f"{finding['title']} ({finding['urls'][0] if finding['urls'] else ''})")
    return step
