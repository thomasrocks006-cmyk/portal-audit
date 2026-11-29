"""Business-logic layer.

Three parts:
  * a small YAML scenario language, so a tester writes the expected behaviour of
    a flow in plain steps and any deviation becomes a finding;
  * a rate-limit probe on the authentication endpoint;
  * an account-enumeration probe that compares a valid and an invalid identity.

The scenario file is the part a human extends per client. It is deliberately
plain: method, url, expected status/body, extract a variable, carry on.
"""
from __future__ import annotations

import json
import re
import statistics
import time
from urllib.parse import urljoin

import yaml

from . import catalog, util
from .model import Finding

TOKEN_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}")


# ---------------------------------------------------------------------- render
def render(value, variables):
    if isinstance(value, str):
        def sub(match):
            found = variables.get(match.group(1))
            return "" if found is None else str(found)
        return TOKEN_RE.sub(sub, value)
    if isinstance(value, list):
        return [render(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: render(v, variables) for k, v in value.items()}
    return value


def base_variables(ctx):
    acct = ctx.cfg.account("primary")
    vars_ = {
        "base": ctx.cfg.base_url,
        "host": ctx.cfg.host,
        "nonce": util.stable_id(util.utc_now(), str(time.time())),
        "acct.username": acct.get("username", ""),
        "acct.password": acct.get("password", ""),
        "acct.name": acct.get("name", "primary"),
        "acct2.username": ctx.cfg.account("secondary").get("username", ""),
        "acct2.password": ctx.cfg.account("secondary").get("password", ""),
    }
    return vars_


# ---------------------------------------------------------------------- engine
def run(ctx) -> list:
    out = []
    out += scenarios(ctx)
    out += rate_limit(ctx)
    out += enumeration(ctx)
    return out


def load_scenarios(ctx) -> list:
    path = ctx.cfg.resolved((ctx.cfg.data.get("logic") or {}).get("scenarios", ""))
    if not path:
        return []
    try:
        with open(path) as handle:
            data = yaml.safe_load(handle) or {}
    except Exception as exc:
        ctx.log(f"logic: cannot read {path}: {exc}")
        return []
    return [s for s in data.get("scenarios", []) if s.get("enabled", True)]


def scenarios(ctx) -> list:
    out = []
    for scenario in load_scenarios(ctx):
        if scenario.get("requires_accounts") and not ctx.cfg.has_accounts():
            ctx.skipped.append(f"scenario {scenario.get('id')} (no test accounts)")
            continue
        finding = run_scenario(ctx, scenario)
        if finding:
            out.append(finding)
    return out


def run_scenario(ctx, scenario) -> object:
    sid = scenario.get("id", "scenario")
    variables = base_variables(ctx)
    session = ctx.client.session("logic-" + util.slug(sid, 12))
    trace = []
    for index, step in enumerate(scenario.get("steps", [])):
        name = step.get("name") or f"step {index + 1}"
        request = render(step.get("request") or {}, variables)
        expect = render(step.get("expect") or {}, variables)
        url = request.get("url", "")
        if url and not url.startswith("http"):
            url = urljoin(ctx.cfg.base_url + "/", url.lstrip("/"))
        method = (request.get("method") or "GET").upper()
        try:
            resp = ctx.client.request(
                method, url,
                data=request.get("form"),
                json_body=request.get("json"),
                headers=request.get("headers"),
                session=session,
                follow=bool(request.get("follow", True)),
            )
        except Exception as exc:
            trace.append({"step": name, "url": url, "error": str(exc)[:200]})
            return _finding(ctx, scenario, trace, f"request failed: {exc}")
        trace.append({
            "step": name, "method": method, "url": url, "status": resp.status,
            "request": {"form": request.get("form"), "json": request.get("json")},
            "response": resp.excerpt(500),
        })
        _extract(step.get("extract") or {}, resp, variables, trace)
        failures = _expect(expect, resp)
        if failures:
            return _finding(ctx, scenario, trace, "; ".join(failures))
    return None


def _extract(spec, resp, variables, trace):
    for name, rule in (spec or {}).items():
        source = (rule.get("from") or "body").lower()
        value = ""
        try:
            if source == "json":
                value = util.dig(resp.json({}), rule.get("path", ""), "")
            elif source == "header":
                value = resp.header(rule.get("header") or rule.get("path", ""), "")
            elif source == "url":
                value = resp.url
            else:
                body = resp.text
                if rule.get("path"):
                    value = util.dig(resp.json({}), rule["path"], "")
                elif rule.get("regex"):
                    m = re.search(rule["regex"], body)
                    if m:
                        group = int(rule.get("group", 1))
                        value = m.group(group) if m.groups() else m.group(0)
        except Exception:
            value = ""
        if value:
            variables[name] = str(value)
            trace[-1].setdefault("extracted", {})[name] = util.truncate(str(value), 80)


def _expect(expect, resp) -> list:
    failures = []
    if not expect:
        return failures
    if "status" in expect and resp.status != int(expect["status"]):
        failures.append(f"expected status {expect['status']}, got {resp.status}")
    if "status_in" in expect and resp.status not in [int(s) for s in expect["status_in"]]:
        failures.append(f"expected status in {expect['status_in']}, got {resp.status}")
    body = resp.text or ""
    for needle in _as_list(expect.get("contains")):
        if needle not in body:
            failures.append(f"expected response to contain {needle!r}")
    for needle in _as_list(expect.get("not_contains")):
        if needle in body:
            failures.append(f"response unexpectedly contains {needle!r}")
    for header, needle in (expect.get("header") or {}).items():
        actual = resp.header(header)
        if needle and needle not in actual:
            failures.append(f"header {header} was {actual!r}, expected to contain {needle!r}")
        if needle is True and not actual:
            failures.append(f"header {header} missing")
    for path, want in (expect.get("json") or {}).items():
        actual = util.dig(resp.json({}), path, None)
        if actual != want:
            failures.append(f"json {path} was {actual!r}, expected {want!r}")
    if "max_ms" in expect and resp.elapsed * 1000 > float(expect["max_ms"]):
        failures.append(f"took {int(resp.elapsed * 1000)}ms, over {expect['max_ms']}ms")
    if "redirect_to" in expect:
        location = resp.header("location", "")
        if expect["redirect_to"] not in location:
            failures.append(f"redirected to {location!r}, expected {expect['redirect_to']!r}")
    return failures


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _finding(ctx, scenario, trace, reason):
    meta = scenario
    finding = Finding(
        check="LOGIC-" + util.slug(meta.get("id", "scenario"), 24).upper(),
        title=meta.get("title") or meta.get("id", "Business logic deviation"),
        severity=meta.get("severity", "medium"),
        url=trace[-1].get("url") or ctx.cfg.base_url,
        evidence={"scenario_id": meta.get("id"), "reason": reason, "steps": trace[-6:]},
        description=meta.get("description", "The flow did not behave as specified."),
        impact=meta.get("impact", "The business rule can be bypassed or the flow abused."),
        remediation=meta.get("remediation", "Enforce the rule server-side and add a test for it."),
        asvs=meta.get("asvs", ["V2.2.1"]),
        tags=["logic"],
        phase="logic",
        confidence="confirmed",
    )
    finding.evidence["expected_failure"] = reason
    return finding


# ---------------------------------------------------------------------- rate limit
def probe_login(ctx):
    page, form = ctx.crawl.login_form()
    if not form:
        return None, None, None
    return page, form, form["action"]


def rate_limit(ctx) -> list:
    cfg = (ctx.cfg.data.get("logic") or {}).get("rate_limit") or {}
    samples = int(cfg.get("samples", 12))
    page, form = ctx.crawl.login_form()
    if not form:
        ctx.skipped.append("rate limit (no login form found)")
        return []
    action = form["action"]
    user_field = next((f["name"] for f in form["fields"] if f["type"] in ("email", "text") and f["name"]), "email")
    pass_field = next((f["name"] for f in form["fields"] if f["type"] == "password" and f["name"]), "password")
    username = ctx.cfg.account("primary").get("username") or "audit-probe@example.invalid"
    statuses, times, lengths = [], [], []
    session = ctx.client.session("ratelimit")
    started = time.time()
    throttled = 0
    for i in range(samples):
        data = {user_field: username, pass_field: f"Wrong-password-{i}-Aa1!"}
        try:
            resp = ctx.client.post(action, data=data, session=session, follow=False)
        except Exception:
            continue
        statuses.append(resp.status)
        times.append(resp.elapsed * 1000)
        lengths.append(len(resp.content))
        if resp.status in (429, 423, 503) or "too many" in resp.text.lower() or "rate limit" in resp.text.lower():
            throttled += 1
    elapsed = time.time() - started
    if not statuses:
        return []
    spread = max(times) - min(times) if len(times) > 1 else 0
    growing = len(times) > 3 and statistics.mean(times[-3:]) > statistics.mean(times[:3]) * 1.5 + 50
    evidence = {
        "samples": len(statuses), "statuses": sorted(set(statuses)), "throttled": throttled,
        "elapsed_s": round(elapsed, 2), "median_ms": round(statistics.median(times)),
        "spread_ms": round(spread), "delay_growing": growing,
        "endpoint": action, "fields": [user_field, pass_field],
    }
    if throttled == 0 and not growing:
        return [catalog.make("RATE-LIMIT", action, **evidence)]
    return []


# ---------------------------------------------------------------------- enumeration
def enumeration(ctx) -> list:
    cfg = (ctx.cfg.data.get("logic") or {}).get("enumeration") or {}
    samples = int(cfg.get("samples", 5))
    page, form = ctx.crawl.login_form()
    if not form:
        return []
    action = form["action"]
    user_field = next((f["name"] for f in form["fields"] if f["type"] in ("email", "text") and f["name"]), "email")
    pass_field = next((f["name"] for f in form["fields"] if f["type"] == "password" and f["name"]), "password")
    valid = cfg.get("valid_username") or ctx.cfg.account("primary").get("username") or ""
    invalid = (cfg.get("invalid_username") or "no-such-user-{{nonce}}@example.invalid").replace(
        "{{nonce}}", util.stable_id(str(time.time())))
    if not valid:
        ctx.skipped.append("enumeration (no known username)")
        return []
    stats = {"valid": {"status": [], "len": [], "ms": []}, "invalid": {"status": [], "len": [], "ms": []}}
    session = ctx.client.session("enum")
    for i in range(samples * 2):
        who = "valid" if i % 2 == 0 else "invalid"
        user = valid if who == "valid" else invalid.replace("@example.invalid", f"-{i}@example.invalid")
        try:
            resp = ctx.client.post(action, data={user_field: user, pass_field: f"Wrong-{i}-Aa1!"},
                                   session=session, follow=False)
        except Exception:
            continue
        stats[who]["status"].append(resp.status)
        stats[who]["len"].append(len(resp.content))
        stats[who]["ms"].append(resp.elapsed * 1000)
    if not stats["valid"]["status"] or not stats["invalid"]["status"]:
        return []
    v_status, i_status = set(stats["valid"]["status"]), set(stats["invalid"]["status"])
    v_len, i_len = statistics.median(stats["valid"]["len"]), statistics.median(stats["invalid"]["len"])
    v_ms, i_ms = statistics.median(stats["valid"]["ms"]), statistics.median(stats["invalid"]["ms"])
    len_gap = abs(v_len - i_len)
    ms_gap = abs(v_ms - i_ms)
    reasons = []
    if v_status != i_status:
        reasons.append(f"status differs: valid {sorted(v_status)} vs invalid {sorted(i_status)}")
    if len_gap > 8 and len_gap / max(v_len, i_len, 1) > 0.02:
        reasons.append(f"response length differs by {int(len_gap)} bytes")
    if ms_gap > 120 and ms_gap / max(v_ms, i_ms, 1) > 0.25:
        reasons.append(f"timing differs by {int(ms_gap)}ms")
    if not reasons:
        return []
    return [catalog.make("ENUM-LOGIN", action,
                         valid_user=valid, invalid_user=invalid, reasons=reasons,
                         valid={"status": sorted(v_status), "median_len": int(v_len), "median_ms": int(v_ms),
                                "samples": len(stats["valid"]["status"])},
                         invalid={"status": sorted(i_status), "median_len": int(i_len), "median_ms": int(i_ms),
                                  "samples": len(stats["invalid"]["status"])})]
