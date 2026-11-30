"""Run orchestration: phases, evidence, verification, triage, chains, report."""
from __future__ import annotations

import json
import os
import shutil
import time
from urllib.parse import urljoin

from . import (access, analytics, asvs, authz, chains, checks_assets, checks_dns, checks_tls,
               checks_web, logic, report, runners, triage, util, verify)
from .catalog import CHECKS
from .config import Config
from .crawl import Crawler
from .http import Client

PHASES = ("web", "tls", "dns", "assets", "logic", "authz", "external")


class Context:
    def __init__(self, cfg: Config, out: str, log=None):
        self.cfg = cfg
        self.out = out
        self.log = log or (lambda *a, **k: None)
        self.artefacts = os.path.join(out, "artefacts")
        os.makedirs(self.artefacts, exist_ok=True)
        os.makedirs(os.path.join(out, "raw"), exist_ok=True)
        os.makedirs(os.path.join(out, "findings"), exist_ok=True)
        os.makedirs(os.path.join(out, "report"), exist_ok=True)
        self.client = Client(cfg, self.artefacts, logger=self.log)
        self.crawl = Crawler(cfg, self.client, logger=self.log)
        self.skipped = []
        self.login_state = {}
        self.pre_login_cookies = {}
        self.timings = {}
        self.findings = []

    def phase(self, name):
        start = time.time()
        self.log(f"phase {name}: start")
        self.timings[name] = {"start": util.utc_now()}
        return start

    def end(self, name, start, findings):
        elapsed = round(time.time() - start, 1)
        self.timings[name]["seconds"] = elapsed
        self.timings[name]["findings"] = len(findings)
        self.findings.extend(findings)
        self.log(f"phase {name}: {len(findings)} findings in {elapsed}s")
        with open(os.path.join(self.out, "raw", f"{name}.jsonl"), "w") as handle:
            for finding in findings:
                handle.write(finding.to_jsonl() + "\n")
        return findings


def checks_for(phase):
    return [c for c, m in CHECKS.items() if m.get("phase") == phase]


def run_audit(cfg: Config, out: str, only=None, logger=None) -> dict:
    log = logger or (lambda *a, **k: None)
    os.makedirs(out, exist_ok=True)
    ctx = Context(cfg, out, log=log)
    enabled = {p for p in PHASES if cfg.phase(p)}
    if only:
        enabled &= set(only)
    shutil.copyfile(cfg.path, os.path.join(out, "portal.yml")) if cfg.path else None
    asvs.ensure_local(os.path.join(out, "patterns")) if os.path.isdir(os.path.join(out, "patterns")) else None

    # ---------------------------------------------------------------- baseline
    start = ctx.phase("recon")
    base = ctx.client.get(cfg.base_url)
    log(f"target {cfg.base_url} -> {base.status} {base.header('server')}")
    ctx.crawl.crawl()
    if cfg.has_accounts():
        for which in ("primary", "secondary"):
            account = cfg.account(which)
            url = urljoin(cfg.base_url + "/", (account.get("login_url") or "/login").lstrip("/"))
            session = ctx.client.session(f"auth-{which}")
            try:
                ctx.client.get(url, session=session)
            except Exception:
                continue
            ctx.pre_login_cookies[which] = dict(session.cookies)
    ctx.end("recon", start, [])
    log(f"crawl: {len(ctx.crawl.pages)} pages, {len(ctx.crawl.forms())} forms, "
        f"{len(ctx.crawl.third_party)} third-party hosts")

    # ---------------------------------------------------------------- phases
    if "web" in enabled:
        start = ctx.phase("web")
        ctx.end("web", start, checks_web.run(ctx))
    if "tls" in enabled:
        start = ctx.phase("tls")
        ctx.end("tls", start, checks_tls.run(ctx))
    if "dns" in enabled:
        start = ctx.phase("dns")
        ctx.end("dns", start, checks_dns.run(ctx))
    if "assets" in enabled:
        start = ctx.phase("assets")
        ctx.end("assets", start, checks_assets.run(ctx))
    if "logic" in enabled:
        start = ctx.phase("logic")
        ctx.end("logic", start, logic.run(ctx))
    if "authz" in enabled:
        start = ctx.phase("authz")
        ctx.end("authz", start, authz.run(ctx))
    if "external" in enabled:
        start = ctx.phase("external")
        ctx.end("external", start, runners.run_all(ctx))

    ctx.client.close()

    # ---------------------------------------------------------------- verify
    start = ctx.phase("verify")
    verification = verify.verify_all(ctx, ctx.findings)
    confirmed = sum(1 for v in verification.values() if v.get("verified"))
    ctx.timings["verify"]["confirmed"] = confirmed
    ctx.timings["verify"]["checked"] = len(verification)
    ctx.log(f"verify: {confirmed}/{len(verification)} reproduced")
    ctx.end("verify", start, [])

    # ---------------------------------------------------------------- triage
    triaged = triage.run(ctx, ctx.findings, verification)
    triage.write(ctx, triaged)

    # ---------------------------------------------------------------- chains
    rules = chains.load_rules(cfg.resolved("patterns/chains.yml"))
    built = chains.build(triaged["issues"], rules)

    # ---------------------------------------------------------------- asvs
    checks_run = set()
    for phase in enabled:
        checks_run.update(checks_for(phase))
    coverage = asvs.coverage(ctx, triaged["issues"], checks_run)

    # --------------------------------------------------------------- access model
    acc_catalog = access.load_catalog(cfg.resolved("patterns/access.yml"))
    ver_by_check = {}
    for issue in triaged["issues"]:
        if issue.findings:
            ver_by_check[issue.check] = verification.get(issue.findings[0].id)
    access_model = access.build(
        triaged["issues"], built, cfg.describe(), acc_catalog,
        cfg.data.get("access") or {}, verification=ver_by_check,
    ) if acc_catalog.get("points") else None

    # ---------------------------------------------------------------- analytics
    stats = analytics.compute(ctx, triaged["issues"], built, coverage, ctx.timings)

    # ---------------------------------------------------------------- report
    paths = report.write_all(ctx, triaged, built, coverage, stats, verification, access_model)
    run_meta = {
        "generated": util.utc_now(),
        "engagement": cfg.describe(),
        "phases": sorted(enabled),
        "tools": runners.inventory(),
        "skipped": ctx.skipped,
        "stats": stats,
        "report": paths,
        "access": (access_model or {}).get("headline"),
    }
    with open(os.path.join(out, "run.json"), "w") as handle:
        json.dump(run_meta, handle, indent=2, ensure_ascii=False)
    return {
        "out": out,
        "issues": triaged["issues"],
        "chains": built,
        "coverage": coverage,
        "stats": stats,
        "verification": verification,
        "report": paths,
        "access": access_model,
        "run": run_meta,
    }
