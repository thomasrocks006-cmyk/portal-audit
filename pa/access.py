"""Access model: pressure points, routes in, and what a breach would cost.

The audit answers "what is broken".
The chain engine answers "which findings join".
This module answers the question a decision-maker actually asks:

    If someone wanted in, where would they go, what would it cost them,
    what would they get, how likely is it to work, and would we notice?

Method
------
Each finding is mapped to a *pressure point* (patterns/access.yml). A pressure
point gets a per-attempt success probability from the severity, confidence and
reproduction of the finding behind it, then widened by how many instances were
seen. Points are joined into *routes*: single weak points, and the sequences the
chain engine already knows. A route carries the probability it succeeds, the
expected number of attempts, the expected skilled minutes and dollars, the
chance it is noticed before it succeeds, and the reward at the end.

The maths is deliberately plain so a client can check it:

    P(route)        = product of step probabilities (every step must work)
    expected tries  = 1 / P(route)
    expected cost   = sum over steps of step_cost / P(reached)
    noticed / try   = 1 - product(1 - step_detection)
    gets in clean   = P(route) / (P(route) + noticed_per_try)
    P(entry, any)   = 1 - product over independent families of (1 - best route)

Probabilities are priors, not measurements. They are labelled as such in the
report, and the engagement file can override any point's numbers.
"""
from __future__ import annotations

import math
import os
import re
from collections import defaultdict

import yaml

from . import util

SEV_BASE = {"critical": 0.80, "high": 0.65, "medium": 0.45, "low": 0.30, "info": 0.08}
CONF_FACTOR = {"confirmed": 1.0, "probable": 0.75, "candidate": 0.45}
VERIFIED_FACTOR = 1.0
UNVERIFIED_FACTOR = 0.82
P_FLOOR, P_CAP = 0.02, 0.95

BANDS = ((0.85, "near-certain"), (0.65, "likely"), (0.45, "even"),
         (0.25, "unlikely"), (0.0, "remote"))


def band(p: float) -> str:
    for floor, label in BANDS:
        if p >= floor:
            return label
    return "remote"


def _num(value, default):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------- inputs

def _finding(issue):
    """Normalise an Issue dataclass or a report-payload dict to one shape."""
    if isinstance(issue, dict):
        data = dict(issue)
        data.setdefault("instances", len(data.get("urls") or []) or 1)
        data.setdefault("tags", [])
        data.setdefault("confidence", "confirmed")
        return data
    findings = getattr(issue, "findings", []) or []
    first = findings[0] if findings else None
    return {
        "check": getattr(issue, "check", ""),
        "title": getattr(issue, "title", ""),
        "severity": getattr(issue, "severity", "info"),
        "confidence": getattr(first, "confidence", "confirmed") if first else "confirmed",
        "instances": getattr(issue, "instances", 1),
        "urls": getattr(issue, "urls", []) or [],
        "tags": sorted({t for f in findings for t in (getattr(f, "tags", []) or [])}),
        "phase": getattr(first, "phase", "") if first else "",
        "verification": None,
    }


def _matches(selector, finding) -> bool:
    selector = str(selector)
    check = finding.get("check", "")
    tags = set(finding.get("tags") or [])
    if selector.startswith("tag:"):
        return selector[4:] in tags
    if selector.startswith("severity:"):
        return finding.get("severity") == selector.split(":", 1)[1]
    if selector.startswith("phase:"):
        return finding.get("phase") == selector.split(":", 1)[1]
    if selector.startswith("re:"):
        return bool(re.search(selector[3:], check))
    return check == selector


def load_catalog(path: str | None) -> dict:
    if not path or not os.path.exists(path):
        return {"actor": {}, "points": [], "chains": {}}
    with open(path) as handle:
        data = yaml.safe_load(handle) or {}
    data.setdefault("actor", {})
    data.setdefault("points", [])
    data.setdefault("chains", {})
    return data


# ------------------------------------------------------------------ pressure

def step_probability(finding: dict) -> float:
    base = SEV_BASE.get(finding.get("severity", "info"), 0.08)
    base *= CONF_FACTOR.get(finding.get("confidence", "confirmed"), 1.0)
    verification = finding.get("verification") or {}
    if verification and not verification.get("verified"):
        base *= UNVERIFIED_FACTOR
    instances = max(1, int(_num(finding.get("instances"), 1)))
    p = 1 - (1 - base) ** min(instances, 3)
    return round(max(P_FLOOR, min(P_CAP, p)), 4)


def _point(point: dict, findings: list, actor: dict) -> dict | None:
    matched = [f for f in findings if any(_matches(s, f) for s in point.get("selectors", []))]
    if not matched:
        return None
    matched.sort(key=lambda f: step_probability(f), reverse=True)
    strongest = matched[0]
    p = step_probability(strongest)
    rate = _num(actor.get("hourly_rate_usd"), 60)
    gb = _num(actor.get("proxy_usd_per_gb"), 1.0)
    req_bytes = _num(actor.get("request_bytes"), 25000)
    minutes = _num(point.get("minutes"), 15)
    requests = _num(point.get("requests"), 20)
    labour = minutes / 60 * rate
    traffic = requests * req_bytes / 1e9 * gb
    reward = point.get("reward") or {}
    return {
        "id": point.get("id"),
        "family": point.get("family", "other"),
        "entry": bool(point.get("entry", True)),
        "title": point.get("title", ""),
        "surface": point.get("surface", ""),
        "counter": point.get("counter", ""),
        "step": point.get("step", ""),
        "p": p,
        "band": band(p),
        "minutes": minutes,
        "requests": requests,
        "cost_usd": round(labour + traffic, 4),
        "labour_usd": round(labour, 4),
        "traffic_usd": round(traffic, 6),
        "detection": round(_num(point.get("detection"), 0.05), 3),
        "reward": {"tier": reward.get("tier", "access"), "value": int(_num(reward.get("value"), 20))},
        "findings": [
            {"check": f.get("check"), "title": f.get("title"), "severity": f.get("severity"),
             "confidence": f.get("confidence"), "instances": f.get("instances"),
             "url": (f.get("urls") or [""])[0], "p": step_probability(f)}
            for f in matched[:6]
        ],
    }


# --------------------------------------------------------------------- routes

def _route(steps: list, title: str, family: str, chain_id=None, reward=None) -> dict:
    reached = 1.0
    expected_minutes = 0.0
    expected_usd = 0.0
    p = 1.0
    detection_survive = 1.0
    for step in steps:
        expected_minutes += step["minutes"] / reached
        expected_usd += step["cost_usd"] / reached
        p *= step["p"]
        detection_survive *= 1 - step["detection"]
        reached *= step["p"]
    p = max(p, 1e-6)
    noticed_per_try = 1 - detection_survive
    clean = p / (p + noticed_per_try) if (p + noticed_per_try) > 0 else 0.0
    prize = reward or steps[-1]["reward"]
    return {
        "id": chain_id or ("ROUTE-" + "+".join(s["id"].replace("AP-", "") for s in steps)),
        "title": title,
        "family": family,
        "chain_id": chain_id,
        "entry": any(s["entry"] for s in steps),
        "p": round(p, 4),
        "p_low": round(max(P_FLOOR, p * 0.72), 4),
        "p_high": round(min(0.98, p * 1.18), 4),
        "band": band(p),
        "attempts": round(1 / p, 2) if p > 0 else None,
        "minutes": round(expected_minutes, 1),
        "usd": round(expected_usd, 2),
        "detection": round(noticed_per_try, 4),
        "undetected": round(clean, 4),
        "reward": {"tier": prize.get("tier", "access"), "value": int(_num(prize.get("value"), 20))},
        "steps": [
            {"point": s["id"], "title": s["title"], "p": s["p"], "minutes": s["minutes"],
             "cost_usd": s["cost_usd"], "detection": s["detection"],
             "reward": s["reward"], "url": (s["findings"][0]["url"] if s["findings"] else ""),
             "do": s["step"]}
            for s in steps
        ],
    }


def _resolve(selector, points):
    pool = [p for p in points if any(_matches(selector, f) for f in p["_matched"])]
    if not pool:
        return None
    pool.sort(key=lambda p: p["p"], reverse=True)
    return pool[0]


def sequence_route(points_by_id: dict, ids: list) -> dict:
    steps = [points_by_id[i] for i in ids if i in points_by_id]
    missing = [i for i in ids if i not in points_by_id]
    route = _route(steps, "Operator sequence: " + " -> ".join(s["title"] for s in steps),
                   steps[0]["family"] if steps else "other")
    route["missing"] = missing
    return route


# --------------------------------------------------------------------- build

def build(issues, chains, engagement=None, catalog=None, actor_override=None, verification=None) -> dict:
    catalog = catalog or {}
    actor = dict(catalog.get("actor") or {})
    actor.update(actor_override or {})
    findings = []
    for issue in issues:
        f = _finding(issue)
        if verification:
            key = issue.get("check") if isinstance(issue, dict) else getattr(issue, "check", "")
            f["verification"] = verification.get(key)
        findings.append(f)

    points = []
    for definition in catalog.get("points", []):
        built = _point(definition, findings, actor)
        if built:
            built["_matched"] = [f for f in findings
                                 if any(_matches(s, f) for s in definition.get("selectors", []))]
            points.append(built)

    routes = []
    for point in points:
        routes.append(_route([point], point["title"], point["family"]))

    chain_rewards = catalog.get("chains") or {}
    for chain in chains:
        requires = chain.get("requires") if isinstance(chain, dict) else getattr(chain, "requires", [])
        cid = chain.get("id") if isinstance(chain, dict) else getattr(chain, "id", "")
        title = chain.get("title") if isinstance(chain, dict) else getattr(chain, "title", "")
        steps, seen = [], set()
        ok = True
        for selector in requires or []:
            point = _resolve(selector, points)
            if not point:
                ok = False
                break
            if point["id"] in seen:
                continue
            seen.add(point["id"])
            steps.append(point)
        if not ok or len(steps) < 2:
            continue
        prize = chain_rewards.get(cid)
        route = _route(steps, title, steps[0]["family"], chain_id=cid, reward=prize)
        routes.append(route)

    for point in points:
        point.pop("_matched", None)
    routes.sort(key=lambda r: (r["p"], r["reward"]["value"]), reverse=True)

    entry_routes = [r for r in routes if r["entry"]]
    best_by_family = {}
    for route in entry_routes:
        current = best_by_family.get(route["family"])
        if current is None or route["p"] > current["p"]:
            best_by_family[route["family"]] = route
    miss = 1.0
    for route in best_by_family.values():
        miss *= 1 - route["p"]
    entry_probability = min(0.97, 1 - miss) if best_by_family else 0.0

    # A clean entry: the route with the best chance of finishing unnoticed.
    clean_routes = [r for r in entry_routes if r["undetected"] > 0]
    clean_best = max(clean_routes, key=lambda r: r["undetected"]) if clean_routes else None
    cheapest = min(entry_routes, key=lambda r: r["usd"]) if entry_routes else None
    richest = max(routes, key=lambda r: (r["reward"]["value"], r["p"])) if routes else None
    entry_point = None
    if entry_routes:
        top_family = max(best_by_family.values(), key=lambda r: r["p"])
        point_id = top_family["steps"][0]["point"]
        entry_point = {"id": point_id, "title": top_family["steps"][0]["title"],
                       "route": top_family["id"], "p": top_family["p"]}

    return {
        "generated": util.utc_now(),
        "engagement": engagement or {},
        "actor": {k: actor.get(k) for k in
                  ("label", "hourly_rate_usd", "proxy_usd_per_gb", "request_bytes")},
        "headline": {
            "entry_probability": round(entry_probability, 4),
            "entry_band": band(entry_probability),
            "entry_point": entry_point,
            "best_route": entry_routes[0] if entry_routes else None,
            "clean_route": clean_best,
            "cheapest": cheapest,
            "richest": richest,
            "families": {name: {"route": r["id"], "p": r["p"]}
                         for name, r in sorted(best_by_family.items())},
        },
        "points": points,
        "routes": routes,
        "notes": [
            "Probabilities are structured priors from finding severity, confidence and reproduction, "
            "not measured rates; override them per engagement when evidence is better.",
            "Costs are skilled labour at the actor hourly rate plus estimated proxy traffic, not a quote.",
            "A route succeeds only if every step works; independent families combine towards the headline chance.",
            "Detection is per attempt and is a signal someone reads, not every log line written.",
        ],
    }


def from_run(run_dir: str, catalog_path=None, actor=None) -> dict:
    import json
    report_path = os.path.join(run_dir, "report", "report.json")
    if not os.path.exists(report_path):
        raise SystemExit(f"no report/report.json in {run_dir}; run the audit first")
    with open(report_path) as handle:
        payload = json.load(handle)
    catalog = load_catalog(catalog_path)
    return build(payload.get("findings", []), payload.get("chains", []),
                 payload.get("engagement"), catalog, actor)


# --------------------------------------------------------------------- output

def _pct(value: float) -> str:
    return f"{round((value or 0) * 100)}%"


def _money(value: float) -> str:
    if value is None:
        return "—"
    return f"${value:,.2f}" if value < 10 else f"${value:,.0f}"


def summary_line(model: dict) -> str:
    h = model["headline"]
    best = h.get("best_route") or {}
    clean = h.get("clean_route") or {}
    cheapest = h.get("cheapest") or {}
    point = h.get("entry_point") or {}
    ways = len(h.get("families") or {})
    return (f"Chance of entry {_pct(h['entry_probability'])} ({h['entry_band']}) across {ways} "
            f"independent ways in, most likely at {point.get('title', 'no clear point')}; "
            f"the leading route is {best.get('id', '—')} at "
            f"{_pct(best.get('p', 0))}, {float(best.get('attempts') or 0):.1f} expected attempts and "
            f"{_money(best.get('usd'))} of work. Cleanest entry ({_pct(clean.get('undetected', 0))} "
            f"unnoticed) is {clean.get('id', '—')}; cheapest is {cheapest.get('id', '—')} at "
            f"{_money(cheapest.get('usd'))}.")


def markdown(model: dict) -> str:
    h = model["headline"]
    lines = ["## Access model — could someone get in, and what would it cost", ""]
    lines.append(summary_line(model))
    lines.append("")
    lines.append(f"*Actor:* {model['actor'].get('label') or 'unspecified'}; "
                 f"labour ${model['actor'].get('hourly_rate_usd')}/h, proxy "
                 f"${model['actor'].get('proxy_usd_per_gb')}/GB. Probabilities are priors from "
                 f"finding severity, confidence and reproduction — not measured attack rates.")
    lines.append("")
    lines.append("### Routes in, ranked by chance")
    lines.append("")
    lines.append("| # | Route | Inside | Chance | Cost | Attempts | Time | Detected / try | Gets in clean | Reward |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|")
    for i, route in enumerate(model["routes"][:12], 1):
        lines.append(f"| {i} | {route['title']} | {'yes' if route['entry'] else 'no'} | {_pct(route['p'])} "
                     f"({_pct(route['p_low'])}–{_pct(route['p_high'])}) | {_money(route['usd'])} | "
                     f"{route['attempts']} | {route['minutes']:.0f} min | {_pct(route['detection'])} | "
                     f"{_pct(route['undetected'])} | {route['reward']['tier']} ({route['reward']['value']}) |")
    lines.append("")
    lines.append("### Pressure points")
    lines.append("")
    lines.append("| Surface | Weakness | Chance | Cost / try | Detect | Reward | Counter |")
    lines.append("|---|---|---|---|---|---|---|")
    for point in sorted(model["points"], key=lambda p: p["p"], reverse=True):
        lines.append(f"| {point['surface']} | {point['title']} | {_pct(point['p'])} | "
                     f"{_money(point['cost_usd'])} | {_pct(point['detection'])} | "
                     f"{point['reward']['tier']} | {point['counter']} |")
    lines.append("")
    best = h.get("best_route")
    if best:
        lines.append(f"### The route we would take — {best['title']}")
        lines.append("")
        for i, step in enumerate(best["steps"], 1):
            lines.append(f"{i}. **{step['title']}** ({_pct(step['p'])}, {_money(step['cost_usd'])}, "
                         f"{_pct(step['detection'])} detection) — {step['do']}"
                         + (f" Evidence: `{step['url']}`" if step["url"] else ""))
        lines.append("")
        lines.append(f"All {len(best['steps'])} steps together: {_pct(best['p'])} chance, {best['attempts']} expected "
                     f"attempts, {_money(best['usd'])} and {best['minutes']:.0f} skilled minutes, "
                     f"{_pct(best['detection'])} chance of being noticed, {_pct(best['undetected'])} of "
                     f"finishing unnoticed, ending with {best['reward']['tier']}.")
        lines.append("")
    lines.append("### How to read the model")
    lines.append("")
    for note in model["notes"]:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def compare_markdown(models: list) -> str:
    rows = []
    for model in models:
        h = model["headline"]
        name = (model.get("engagement") or {}).get("client") or \
               (model.get("engagement") or {}).get("base_url") or model.get("out", "portal")
        best = h.get("best_route") or {}
        cheapest = h.get("cheapest") or {}
        clean = h.get("clean_route") or {}
        richest = h.get("richest") or {}
        rows.append({
            "name": name,
            "base_url": (model.get("engagement") or {}).get("base_url", ""),
            "entry": h["entry_probability"],
            "band": h["entry_band"],
            "route": cheapest.get("title", "—"),
            "best_p": best.get("p", 0),
            "usd": cheapest.get("usd"),
            "attempts": cheapest.get("attempts"),
            "clean": clean.get("undetected", 0),
            "reward": richest.get("reward", {}),
            "points": len(model["points"]),
        })
    rows.sort(key=lambda r: (r["entry"], -(r["usd"] or 1e9)), reverse=True)
    lines = ["## Portal comparison — which is easiest to enter, and at what price", ""]
    lines.append("| Rank | Portal | Chance of entry | Cheapest route in | Expected cost | Attempts | Gets in clean | Best reward | Pressure points |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for i, row in enumerate(rows, 1):
        lines.append(f"| {i} | {row['name']} | {_pct(row['entry'])} ({row['band']}) | "
                     f"{row['route']} | {_money(row['usd'])} | {row['attempts']} | "
                     f"{_pct(row['clean'])} | {row['reward'].get('tier', '—')} "
                     f"({row['reward'].get('value', 0)}) | {row['points']} |")
    lines.append("")
    if rows:
        lines.append(f"Easiest to enter: **{rows[0]['name']}** at {_pct(rows[0]['entry'])}. "
                     f"Cheapest at a comparable gate: compare the cost and attempt columns, not the headline alone.")
        lines.append("")
    lines.append("*Same actor profile and probability priors for every portal; run each audit with the "
                 "same coverage for the comparison to mean anything.*")
    lines.append("")
    return "\n".join(lines)
