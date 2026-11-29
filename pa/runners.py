"""Adapters for the external scanners.

Each adapter is optional: if the binary is missing or the phase is disabled the
run continues and the report says which tools were not available. Output is
normalised into the same Finding model as the built-in checks, tagged with the
tool name, so triage treats them uniformly.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urljoin

from .model import Finding

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")


def _s(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(value)


def tool_path(name):
    local = os.path.join(BIN, name)
    if not os.path.isfile(local) and name == "testssl.sh":
        local = os.path.join(BIN, "testssl", "testssl.sh")
    if os.path.isfile(local) and os.access(local, os.X_OK):
        return local
    venv = os.path.join(os.path.dirname(BIN), ".venv-tools", "bin", name)
    if os.path.isfile(venv) and os.access(venv, os.X_OK):
        return venv
    return shutil.which(name)


def version(name) -> str:
    path = tool_path(name)
    if not path:
        return "missing"
    env = dict(os.environ)
    env["PATH"] = BIN + os.pathsep + os.path.join(BIN, "testssl") + os.pathsep + env.get("PATH", "")
    for flag in ("--version", "-version", "-V"):
        try:
            out = subprocess.run([path, flag] if not path.endswith("testssl.sh") else ["bash", path, flag],
                                 capture_output=True, text=True, timeout=25, env=env)
            text = (out.stdout or "") + (out.stderr or "")
            line = next((l.strip() for l in text.splitlines() if l.strip()), "")
            if line:
                return re.sub(r"\x1b\[[0-9;]*m", "", line)[:120]
        except Exception:
            continue
    return "unknown"


def inventory() -> dict:
    return {name: version(name) for name in ("nuclei", "ffuf", "subfinder", "osv-scanner", "testssl.sh")}


def available() -> dict:
    return {name: bool(tool_path(name)) for name in ("nuclei", "ffuf", "subfinder", "osv-scanner", "testssl.sh")}


def run_all(ctx) -> list:
    out = []
    cfg = ctx.cfg
    out += nuclei(ctx)
    out += wapiti(ctx)
    out += testssl(ctx)
    out += ffuf(ctx)
    return out


# ---------------------------------------------------------------------- nuclei
SEV_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
           "info": "info", "unknown": "info"}


def nuclei(ctx) -> list:
    cfg = ctx.cfg.ext("nuclei") or {}
    if not cfg.get("enabled", True):
        return []
    path = tool_path("nuclei")
    if not path:
        ctx.skipped.append("nuclei (binary not found)")
        return []
    out_file = os.path.join(ctx.artefacts, "nuclei.jsonl")
    cmd = [path, "-u", ctx.cfg.base_url, "-jsonl", "-silent", "-no-color", "-duc",
           "-severity", cfg.get("severity", "low,medium,high,critical"),
           "-rate-limit", str(cfg.get("rate_limit", 60)),
           "-timeout", "10", "-retries", "1", "-o", out_file]
    templates = cfg.get("templates") or ""
    if templates:
        resolved = ctx.cfg.resolved(templates)
        cmd += ["-t", resolved if os.path.exists(resolved) else templates]
    ctx.log("running nuclei")
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=int(cfg.get("timeout", 900)))
    except subprocess.TimeoutExpired:
        ctx.skipped.append("nuclei timed out (partial results kept)")
    except Exception as exc:
        ctx.skipped.append(f"nuclei failed: {exc}")
        return []
    return _parse_nuclei(ctx, out_file)


def _parse_nuclei(ctx, path) -> list:
    out = []
    if not os.path.exists(path):
        return out
    with open(path) as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = data.get("info") or {}
            severity = SEV_MAP.get((info.get("severity") or "info").lower(), "info")
            classification = info.get("classification") or {}
            raw_tags = info.get("tags") or []
            if isinstance(raw_tags, str):
                raw_tags = raw_tags.split(",")
            tags = ["nuclei"] + [str(t).strip() for t in raw_tags if str(t).strip()][:6]
            finding = Finding(
                check="NUCLEI-" + (data.get("template-id") or "unknown")[:40].upper(),
                title=info.get("name") or data.get("template-id", "nuclei finding"),
                severity=severity,
                url=data.get("matched-at") or data.get("host") or ctx.cfg.base_url,
                confidence="probable",
                description=info.get("description") or "",
                impact=info.get("impact") or "",
                remediation=info.get("remediation") or "",
                evidence={
                    "template": data.get("template-id"),
                    "matcher": data.get("matcher-name"),
                    "extracted": data.get("extracted-results"),
                    "cve": classification.get("cve-id"),
                    "cwe": classification.get("cwe-id"),
                    "cvss_score": classification.get("cvss-score"),
                    "reference": (info.get("reference") or [])[:3],
                },
                tags=tags,
                source="nuclei",
                phase="external",
                cvss={"score": float(classification.get("cvss-score") or 0) or 0.0,
                      "vector": classification.get("cvss-metrics") or ""},
            )
            out.append(finding)
    return out


# ---------------------------------------------------------------------- wapiti
def wapiti(ctx) -> list:
    cfg = ctx.cfg.ext("wapiti") or {}
    if not cfg.get("enabled", True):
        return []
    path = tool_path("wapiti")
    if not path:
        ctx.skipped.append("wapiti (not installed)")
        return []
    out_file = os.path.join(ctx.artefacts, "wapiti.json")
    cmd = [path, "-u", ctx.cfg.base_url, "-f", "json", "-o", out_file,
           "--flush-session", "-l", str(cfg.get("level", 1)), "--color",
           "-m", cfg.get("modules", "xss,sql,exec,file,ssrf,crlf,htaccess,backup,http_headers,cookieflags,csrf"),
           "--scope", "page", "-t", "10", "--no-bugreport"]
    ctx.log("running wapiti")
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=int(cfg.get("timeout", 1200)), env=env)
    except subprocess.TimeoutExpired:
        ctx.skipped.append("wapiti timed out (partial results kept)")
    except Exception as exc:
        ctx.skipped.append(f"wapiti failed: {exc}")
        return []
    return _parse_wapiti(ctx, out_file)


WAPITI_SEV = {
    "SQL Injection": "high", "Blind SQL Injection": "high", "XSS": "medium",
    "Cross Site Scripting": "medium", "Reflected Cross Site Scripting": "medium",
    "Stored Cross Site Scripting": "high", "File Inclusion": "high",
    "Command execution": "high", "SSRF": "high", "Server Side Request Forgery": "high",
    "CRLF Injection": "medium", "Htaccess Bypass": "medium", "Backup file": "medium",
    "Path Traversal": "high", "Unrestricted File Upload": "high", "Weak credentials": "high",
    "Secure Flag cookie": "low", "HttpOnly Flag cookie": "low", "HTTP Secure Headers": "low",
    "CSRF": "medium", "Cross Site Request Forgery": "medium", "Open Redirect": "low",
    "Unencrypted Channels": "low", "Content Security Policy Configuration": "low",
    "Clickjacking Protection": "low", "MIME Type Confusion": "low",
    "HTML Injection": "low", "Stored HTML Injection": "low", "Potentially dangerous file": "low",
    "Log4Shell": "high", "Spring4Shell": "high",
}
# pure fingerprint categories: our own checks cover them better
SKIP_WAPITI = {"Fingerprint web application framework", "Fingerprint web server",
               "TLS/SSL misconfigurations", "Vulnerable software", "Subdomain takeover"}


def _parse_wapiti(ctx, path) -> list:
    out = []
    if not os.path.exists(path):
        return out
    try:
        with open(path) as handle:
            data = json.load(handle)
    except Exception:
        return out
    for category, findings in (data.get("vulnerabilities") or {}).items():
        if category in SKIP_WAPITI or not findings:
            continue
        sample = findings[0]
        level = int(sample.get("level") or 1)
        severity = {1: "low", 2: "medium", 3: "high", 4: "high"}.get(level, WAPITI_SEV.get(category, "info"))
        path = _s(sample.get("path") or "/")
        url = urljoin(ctx.cfg.base_url + "/", path.lstrip("/"))
        out.append(Finding(
            check="WAPITI-" + re.sub(r"[^A-Z0-9]+", "-", category.upper())[:40],
            title=category,
            severity=severity,
            url=url,
            confidence="probable",
            description=f"Wapiti reported {len(findings)} instance(s) of {category} (level {level}).",
            evidence={"instances": len(findings),
                      "samples": [{"url": _s(f.get("path")), "parameter": _s(f.get("parameter")),
                                   "info": _s(f.get("info"))[:200],
                                   "curl": _s(f.get("curl_command"))[:300]} for f in findings[:3]]},
            tags=["wapiti", _s(sample.get("module"))], source="wapiti", phase="external",
        ))
    return out


# ---------------------------------------------------------------------- testssl
def testssl(ctx) -> list:
    cfg = ctx.cfg.ext("testssl") or {}
    if not cfg.get("enabled", True) or not ctx.cfg.base_url.startswith("https"):
        return []
    path = tool_path("testssl.sh")
    if not path:
        ctx.skipped.append("testssl.sh (script not found)")
        return []
    out_file = os.path.join(ctx.artefacts, "testssl.json")
    cmd = ["bash", path, "--jsonfile", out_file, "--quiet", "--color", "0", "--warnings", "off",
           "--ssl-native", "--severity", "LOW", ctx.cfg.host]
    ctx.log("running testssl.sh")
    env = dict(os.environ)
    env["PATH"] = BIN + os.pathsep + env.get("PATH", "")
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=int(cfg.get("timeout", 420)), env=env)
    except subprocess.TimeoutExpired:
        ctx.skipped.append("testssl.sh timed out (partial results kept)")
    except Exception as exc:
        ctx.skipped.append(f"testssl.sh failed: {exc}")
        return []
    return _parse_testssl(ctx, out_file)


SKIP_TESTSSL = {"engine_problem", "cmdline_ssl-native", "clientsimulation", "pre_128cipher"}
SEV_TESTSSL = {"CRITICAL": "high", "FATAL": "high", "ERROR": "high", "HIGH": "high",
               "WARN": "low", "WARNING": "low", "MEDIUM": "medium", "LOW": "low"}


def _parse_testssl(ctx, path) -> list:
    out = []
    if not os.path.exists(path):
        return out
    try:
        with open(path) as handle:
            data = json.load(handle)
    except Exception:
        return out
    seen = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        ident = str(entry.get("id") or "")
        severity = str(entry.get("severity", "")).upper()
        if not ident or ident in SKIP_TESTSSL:
            continue
        # per-cipher lines are collapsed; the cipherlist_* summaries carry the verdict
        if ident.startswith(("cipher-tls", "cipher_", "cipherorder_")) and not ident.startswith("cipherlist_"):
            continue
        if "not tested" in str(entry.get("finding", "")).lower():
            continue
        if ident in seen:
            continue
        seen.add(ident)
        out.append(Finding(
            check="TESTSSL-" + re.sub(r"[^A-Z0-9]+", "-", ident.upper())[:34],
            title=str(entry.get("finding", ident))[:160],
            severity=SEV_TESTSSL.get(severity, "info"),
            url=f"https://{ctx.cfg.host}",
            confidence="probable",
            description=f"testssl.sh {ident}: {str(entry.get('finding', ''))[:400]}",
            evidence={"id": ident, "cve": entry.get("cve"), "finding": entry.get("finding")},
            tags=["testssl", "tls"], source="testssl.sh", phase="external",
        ))
    return out


# ---------------------------------------------------------------------- ffuf
def ffuf(ctx) -> list:
    cfg = ctx.cfg.ext("ffuf") or {}
    if not cfg.get("enabled", False):
        return []
    path = tool_path("ffuf")
    wordlist = ctx.cfg.resolved(cfg.get("wordlist") or "")
    if not path or not wordlist or not os.path.exists(wordlist):
        ctx.skipped.append("ffuf (not configured or no wordlist)")
        return []
    out_file = os.path.join(ctx.artefacts, "ffuf.json")
    cmd = [path, "-u", ctx.cfg.base_url + "/FUZZ", "-w", wordlist, "-of", "json", "-o", out_file,
           "-mc", "200,204,301,302,401,403", "-t", "20", "-s"]
    ctx.log("running ffuf")
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=int(cfg.get("timeout", 300)))
    except Exception as exc:
        ctx.skipped.append(f"ffuf failed: {exc}")
        return []
    out = []
    if not os.path.exists(out_file):
        return out
    try:
        with open(out_file) as handle:
            data = json.load(handle)
    except Exception:
        return out
    results = [r for r in (data.get("results") or []) if r.get("status") == 200]
    if results:
        finding = Finding(
            check="FFUF-CONTENT",
            title="Undocumented paths reachable",
            severity="info",
            url=ctx.cfg.base_url,
            confidence="probable",
            description=f"{len(results)} paths outside the crawled set answered 200.",
            evidence={"paths": [{"url": r.get("url"), "length": r.get("length")} for r in results[:40]],
                      "wordlist": os.path.basename(wordlist)},
            tags=["ffuf", "content"], source="ffuf", phase="external",
        )
        out.append(finding)
    return out
