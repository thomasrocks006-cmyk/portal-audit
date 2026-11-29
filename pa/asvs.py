"""ASVS 5.0 coverage.

Loads the official OWASP ASVS 5.0.0 machine-readable catalogue, restricts it to
the engagement level, and works out for each requirement whether this run
produced evidence. The output is the honest part of the report: how much of the
standard is actually covered by automation, how much needs a human, and which
requirements have a live finding against them.
"""
from __future__ import annotations

import json
import os
import shutil

from .catalog import CHECKS

DEFAULT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "patterns", "asvs-5.0.0.flat.json")


def load(path: str = "") -> list:
    path = path or DEFAULT
    if not os.path.exists(path):
        return []
    with open(path) as handle:
        data = json.load(handle)
    return data.get("requirements", []) if isinstance(data, dict) else data


def ensure_local(patterns_dir: str) -> str:
    """Copy the bundled catalogue next to the engagement so the run is reproducible."""
    dest = os.path.join(patterns_dir, "asvs-5.0.0.flat.json")
    if not os.path.exists(dest) and os.path.exists(DEFAULT):
        shutil.copyfile(DEFAULT, dest)
    return dest


def check_index() -> dict:
    """{req_id: [check ids]} built from the catalogue metadata."""
    index = {}
    for check_id, meta in CHECKS.items():
        for req in meta.get("asvs", []):
            index.setdefault(req, []).append(check_id)
    return index


def coverage(ctx, issues, checks_run, level=None) -> dict:
    level = int(level or (ctx.cfg.engagement.get("asvs_level") or 2))
    requirements = load(ctx.cfg.resolved("patterns/asvs-5.0.0.flat.json") if ctx.cfg.root else "")
    if not requirements:
        requirements = load()
    index = check_index()
    fired = {}
    for issue in issues:
        for finding in issue.findings:
            for req in finding.asvs:
                fired.setdefault(req, []).append(issue.check)

    applicable = [r for r in requirements if int(r.get("L", "3")) <= level]
    rows = []
    for req in applicable:
        req_id = req.get("req_id", "")
        mapped = index.get(req_id, [])
        ran = [c for c in mapped if c in checks_run]
        hit = fired.get(req_id, [])
        if hit:
            state = "finding"
        elif ran:
            state = "verified"
        elif mapped:
            state = "not_tested"
        else:
            state = "manual"
        rows.append({
            "req_id": req_id,
            "chapter": req.get("chapter_id", ""),
            "chapter_name": req.get("chapter_name", ""),
            "section": req.get("section_id", ""),
            "section_name": req.get("section_name", ""),
            "level": req.get("L", ""),
            "text": req.get("req_description", ""),
            "checks": mapped,
            "state": state,
            "fired": sorted(set(hit)),
        })

    total = len(rows) or 1
    counts = {s: sum(1 for r in rows if r["state"] == s) for s in ("finding", "verified", "not_tested", "manual")}
    chapters = {}
    for row in rows:
        ch = chapters.setdefault(row["chapter"], {
            "chapter": row["chapter"], "name": row["chapter_name"],
            "total": 0, "finding": 0, "verified": 0, "manual": 0, "not_tested": 0,
        })
        ch["total"] += 1
        ch[row["state"]] += 1
    chapter_list = []
    for key in sorted(chapters, key=lambda k: int(k[1:]) if k[1:].isdigit() else 99):
        ch = chapters[key]
        if ch["finding"]:
            verdict = "fail"
        elif ch["verified"] and ch["finding"] == 0:
            verdict = "pass (automated evidence)"
        elif ch["not_tested"]:
            verdict = "partial"
        else:
            verdict = "manual only"
        ch["verdict"] = verdict
        chapter_list.append(ch)
    return {
        "level": level,
        "total": len(rows),
        "counts": counts,
        "automated_percent": round(100 * (counts["verified"] + counts["finding"]) / total, 1),
        "evidence_percent": round(100 * counts["verified"] / total, 1),
        "manual_percent": round(100 * counts["manual"] / total, 1),
        "chapters": chapter_list,
        "rows": rows,
    }
