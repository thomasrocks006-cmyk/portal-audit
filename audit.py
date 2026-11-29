#!/usr/bin/env python3
"""portal-audit — command line entry point.

  python3 audit.py init --url https://portal.example.com [--config portal.yml]
  python3 audit.py run  --config portal.yml [--out runs/name] [--phase web,tls]
  python3 audit.py tools
  python3 audit.py show --run runs/name
  python3 audit.py demo            # start the vulnerable demo portal and audit it
"""
from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from pa import engine, report, runners, util  # noqa: E402
from pa.config import Config  # noqa: E402


def cmd_init(args):
    cfg = Config.template(args.url, args.client or "", args.reference or "", args.contact or "")
    path = args.config or "portal.yml"
    if os.path.exists(path) and not args.force:
        raise SystemExit(f"{path} already exists; use --force to overwrite")
    with open(path, "w") as handle:
        handle.write(Config.render_template(args.url, args.client, args.reference, args.contact))
    print(f"wrote {path}")
    print("edit the accounts block, then: python3 audit.py run --config " + path)


def cmd_run(args):
    cfg = Config.load(args.config)
    only = [p.strip() for p in args.phase.split(",")] if args.phase else None
    if args.fast:
        cfg.data.setdefault("external", {})
        for name in ("nuclei", "wapiti", "testssl", "ffuf"):
            cfg.data["external"].setdefault(name, {})["enabled"] = False
    ref = util.slug(cfg.engagement.get("reference") or cfg.host, 40)
    out = args.out or os.path.join("runs", f"{ref}-{util.utc_now().replace(':','').replace('-','')[:15]}")
    out = os.path.abspath(out)
    print(f"portal-audit {cfg.base_url}")
    print(f"output      {out}")
    result = engine.run_audit(cfg, out, only=only, logger=(lambda m: print("  " + m)) if not args.quiet else None)
    _print_result(result)
    print(f"\nreport  {result['report']['html']}")
    print(f"        {result['report']['md']}")
    return 0


def _print_result(result):
    stats = result["stats"]
    sev = stats["severity"]
    print("\n== result")
    print(f"  risk index {stats['risk']['score']} ({stats['risk']['label']})")
    print(f"  issues: {sev['critical']} critical, {sev['high']} high, {sev['medium']} medium, "
          f"{sev['low']} low, {sev['info']} info")
    print(f"  chains: {stats['chains']['count']}  asvs automated: {stats['asvs']['automated_percent']}%")
    for issue in result["issues"][:12]:
        print(f"    [{issue.severity:>8}] {issue.title} ({issue.instances}x)")
    if result["chains"]:
        print("  chains")
        for chain in result["chains"][:6]:
            print(f"    {chain.severity:>8}  {chain.title}")


def cmd_tools(args):
    inventory = runners.inventory()
    available = runners.available()
    print("external tools")
    for name, version in sorted(inventory.items()):
        print(f"  {'ok ' if available[name] else '-- '} {name:<12} {version}")
    print("\nmissing tools are skipped; every phase still runs from the built-in checks.")
    return 0


def cmd_show(args):
    path = os.path.join(os.path.abspath(args.run), "run.json")
    if not os.path.exists(path):
        raise SystemExit(f"no run.json in {args.run}")
    with open(path) as handle:
        meta = json.load(handle)
    _print_result({"stats": meta["stats"], "issues": [], "chains": [],
                   "report": meta.get("report", {})})
    print(json.dumps(meta["engagement"], indent=2))
    return 0


def cmd_demo(args):
    import subprocess
    import threading
    import time
    sys.path.insert(0, os.path.join(HERE, "demo"))
    import demo_server  # noqa: E402
    server = demo_server.serve(port=args.port, quiet=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.4)
    url = f"http://127.0.0.1:{args.port}"
    print(f"demo portal on {url} (planted issues, see demo/README)")
    cfg = Config.load(os.path.join(HERE, "demo", "portal.demo.yml"))
    cfg.data["target"]["base_url"] = url
    cfg.data["target"]["allowed_hosts"] = ["127.0.0.1"]
    out = os.path.abspath(os.path.join("runs", "demo-" + util.utc_now().replace(":", "").replace("-", "")[:15]))
    result = engine.run_audit(cfg, out, logger=lambda m: print("  " + m))
    _print_result(result)
    print(f"\nreport  {result['report']['html']}")
    server.shutdown()
    return 0


def main():
    parser = argparse.ArgumentParser(prog="audit.py", description="open-source portal security audit")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="write an engagement file")
    p_init.add_argument("--url", required=True)
    p_init.add_argument("--config", default="portal.yml")
    p_init.add_argument("--client", default="")
    p_init.add_argument("--reference", default="")
    p_init.add_argument("--contact", default="")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_run = sub.add_parser("run", help="run an audit")
    p_run.add_argument("--config", default="portal.yml")
    p_run.add_argument("--out", default="")
    p_run.add_argument("--phase", default="")
    p_run.add_argument("--fast", action="store_true", help="skip the external scanners")
    p_run.add_argument("--quiet", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_tools = sub.add_parser("tools", help="show external tool versions")
    p_tools.set_defaults(func=cmd_tools)

    p_show = sub.add_parser("show", help="summarise an existing run")
    p_show.add_argument("--run", required=True)
    p_show.set_defaults(func=cmd_show)

    p_demo = sub.add_parser("demo", help="audit the bundled vulnerable portal")
    p_demo.add_argument("--port", type=int, default=8765)
    p_demo.set_defaults(func=cmd_demo)

    args = parser.parse_args()
    sys.exit(args.func(args) or 0)


if __name__ == "__main__":
    main()
