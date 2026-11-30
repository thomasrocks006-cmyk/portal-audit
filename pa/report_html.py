"""Standalone HTML dashboard. No CDN, no JavaScript, prints cleanly."""
from __future__ import annotations

import html
import json

from . import util

CSS = """
:root{
  --bg:#0b0d10; --panel:#12161b; --line:#1f2630; --ink:#e8edf4; --dim:#8b97a8;
  --crit:#ff4d4f; --high:#ff8a3d; --med:#ffd166; --low:#4cc9f0; --info:#7b8798; --ok:#3ddc97;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
 font:14px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}
.wrap{max-width:1080px;margin:0 auto;padding:32px 24px 80px}
header{border-bottom:1px solid var(--line);padding-bottom:20px;margin-bottom:28px;
 display:flex;justify-content:space-between;align-items:flex-start;gap:24px;flex-wrap:wrap}
h1{font-size:22px;margin:0 0 6px;letter-spacing:-.2px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.14em;color:var(--dim);
 margin:44px 0 14px;border-bottom:1px solid var(--line);padding-bottom:8px;font-weight:600}
h3{font-size:15px;margin:22px 0 8px}
.meta{color:var(--dim);font-size:12px;line-height:1.9}
.meta b{color:var(--ink);font-weight:600}
.risk{text-align:center;min-width:150px}
.risk .band{font-size:11px;letter-spacing:.18em;text-transform:uppercase;color:var(--dim)}
.risk .val{font-size:13px;margin-top:4px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:0 0 8px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:14px}
.kpi .n{font-size:26px;line-height:1;font-weight:600}
.kpi .l{font-size:10px;text-transform:uppercase;letter-spacing:.14em;color:var(--dim);margin-top:6px}
.bar{display:flex;height:8px;border-radius:4px;overflow:hidden;background:#1a2028;margin:14px 0 26px}
.bar span{display:block;height:100%}
.legend{display:flex;gap:18px;flex-wrap:wrap;font-size:11px;color:var(--dim)}
.legend i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:6px}
.story{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--crit);
 border-radius:6px;padding:18px 20px;margin:0 0 16px}
.story .tag{font-size:10px;letter-spacing:.16em;text-transform:uppercase;color:var(--dim)}
.story h3{margin:6px 0 10px;font-size:16px}
.story p{color:#c8d2e0;margin:0 0 12px}
.story ol{margin:0;padding-left:20px;color:#c8d2e0}
.story li{margin:6px 0}
details{background:var(--panel);border:1px solid var(--line);border-radius:6px;margin:0 0 10px}
details[open]{border-color:#2a3543}
summary{cursor:pointer;padding:13px 16px;display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}
summary::-webkit-details-marker{display:none}
.pill{font-size:9px;letter-spacing:.12em;text-transform:uppercase;padding:2px 7px;border-radius:3px;
 background:#1c232c;color:var(--dim);border:1px solid #263140;white-space:nowrap}
.critical{color:var(--crit);border-color:#5a2225;background:#241416}
.high{color:var(--high);border-color:#5a3a1e;background:#241a12}
.medium{color:var(--med);border-color:#5a4c1a;background:#221f12}
.low{color:var(--low);border-color:#1e4457;background:#101f27}
.info{color:var(--info)}
.body{padding:0 16px 16px;border-top:1px solid var(--line)}
.body p{margin:12px 0}
.body .lbl{font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:var(--dim);margin-top:16px}
pre{background:#080a0c;border:1px solid var(--line);border-radius:5px;padding:12px;overflow-x:auto;
 font-size:11.5px;color:#a9b7c9;white-space:pre-wrap;word-break:break-word}
code{color:#9fd0ff}
table{width:100%;border-collapse:collapse;font-size:12px;margin:10px 0}
th{text-align:left;color:var(--dim);font-weight:600;font-size:10px;letter-spacing:.1em;
 text-transform:uppercase;border-bottom:1px solid var(--line);padding:8px}
td{padding:8px;border-bottom:1px solid #161c23;vertical-align:top}
tr:hover td{background:#10151a}
.warn{color:var(--high)}
.ok{color:var(--ok)}
.quiet{color:var(--dim)}
footer{margin-top:50px;padding-top:18px;border-top:1px solid var(--line);color:var(--dim);font-size:11px}
@media print{body{background:#fff;color:#111}.story,details,.kpi{border-color:#ccc;background:#fff}
 summary{color:#111}.wrap{max-width:none}}
"""


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def dial(band: int, label: str, score: int) -> str:
    pct = max(0.0, min(1.0, (band - 0.6) / 4.4))
    colour = ["#3ddc97", "#4cc9f0", "#ffd166", "#ff8a3d", "#ff4d4f"][max(0, min(4, band - 1))]
    dash = round(pct * 213, 1)
    return f"""
<div class="risk">
  <svg width="86" height="86" viewBox="0 0 86 86">
    <circle cx="43" cy="43" r="34" fill="none" stroke="#1f2630" stroke-width="8"/>
    <circle cx="43" cy="43" r="34" fill="none" stroke="{colour}" stroke-width="8"
      stroke-linecap="round" stroke-dasharray="{dash} 213" transform="rotate(-90 43 43)"/>
    <text x="43" y="49" text-anchor="middle" fill="{colour}"
      font-size="17" font-family="monospace">{score}</text>
  </svg>
  <div class="band">risk</div>
  <div class="val">{esc(label)}</div>
</div>"""


def severity_bar(sev: dict) -> str:
    total = sum(sev.values()) or 1
    order = [("critical", "--crit"), ("high", "--high"), ("medium", "--med"), ("low", "--low"), ("info", "--info")]
    parts = [f'<span style="width:{100 * sev.get(k, 0) / total:.1f}%;background:var({var})"></span>'
             for k, var in order if sev.get(k, 0)]
    return f'<div class="bar">{"".join(parts)}</div>'


def chains_block(chains, findings) -> str:
    if not chains:
        return '<p class="quiet">No cross-finding chain reached the threshold on this run.</p>'
    out = []
    for chain in chains:
        steps = "".join(f"<li>{_fill(esc(s), findings)}</li>" for s in chain.get("steps", []))
        out.append(f"""
<div class="story" style="border-left-color:{ {'critical': '#ff4d4f', 'high': '#ff8a3d'}.get(chain['severity'], '#ffd166') }">
  <div class="tag">{esc(chain['severity'])} chain · {esc(chain['id'])}</div>
  <h3>{esc(chain['title'])}</h3>
  <p>{esc(chain.get('narrative', ''))}</p>
  <ol>{steps}</ol>
</div>""")
    return "".join(out)


def _fill(text, findings):
    for finding in findings:
        text = text.replace("{" + finding["check"] + "}",
                            f"<b>{esc(finding['title'])}</b> <span class='quiet'>{esc((finding['urls'] or [''])[0])}</span>")
    return text


def findings_block(findings) -> str:
    if not findings:
        return '<p class="quiet">No issues raised outside the suppressed set.</p>'
    out = []
    for i, f in enumerate(findings, 1):
        sev = f["severity"]
        open_attr = " open" if i <= 3 or sev in ("critical",) else ""
        urls = "".join(f"<div><code>{esc(u)}</code></div>" for u in f["urls"][:6])
        ev = esc(json.dumps(f["evidence"], indent=1, ensure_ascii=False)[:3000]) if f["evidence"] else ""
        ver = f.get("verification") or {}
        ver_line = ("reproduced on a second request" if ver.get("verified") else ver.get("note") or "")
        corrob = [t.split(":", 1)[1] for f2 in [f] for t in f["tags"] if t.startswith("corroborates:")]
        corrob_html = "".join(f"<span class='pill ok'>agrees with {esc(c)}</span>" for c in corrob)
        out.append(f"""
<details{open_attr}>
  <summary>
    <span class="pill {sev}">{esc(sev)}</span>
    <strong>{esc(f['title'])}</strong>
    <span class="pill">{esc(f['confidence'])}</span>
    <span class="pill">{esc(f['check'])}</span>
    <span class="quiet">×{f['instances']}</span>
    <span class="quiet">CVSS {esc(f['cvss'].get('score', 0))}</span>
    {corrob_html}
  </summary>
  <div class="body">
    <p>{esc(f['description'])}</p>
    <div class="lbl">Impact</div><p>{esc(f['impact'])}</p>
    <div class="lbl">Remediation</div><p>{esc(f['remediation'])}</p>
    {f'<div class="lbl">Affected</div>{urls}' if urls else ''}
    <div class="lbl">Standard</div>
    <p class="quiet">{esc(', '.join(f['asvs']) or '—')} · CVSS <code>{esc(f['cvss'].get('vector', ''))}</code>
    {f' · {esc(ver_line)}' if ver_line else ''}</p>
    {f'<div class="lbl">Evidence</div><pre>{ev}</pre>' if ev else ''}
  </div>
</details>""")
    return "".join(out)


def asvs_block(asvs) -> str:
    rows = []
    for ch in asvs.get("chapters", []):
        cls = "warn" if ch["verdict"] == "fail" else ("ok" if ch["verdict"].startswith("pass") else "quiet")
        rows.append(f"<tr><td>{esc(ch['chapter'])} {esc(ch['name'])}</td><td>{ch['total']}</td>"
                    f"<td>{ch['finding']}</td><td>{ch['verified']}</td><td>{ch['manual']}</td>"
                    f"<td class='{cls}'>{esc(ch['verdict'])}</td></tr>")
    counts = asvs.get("counts", {})
    return f"""
<table>
<thead><tr><th>Chapter</th><th>Reqs</th><th>Findings</th><th>Verified pass</th><th>Manual</th><th>Verdict</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<p class="quiet">Level {esc(asvs.get('level'))} · {esc(asvs.get('total'))} applicable requirements ·
automated evidence {esc(asvs.get('automated_percent'))}% · manual review {esc(asvs.get('manual_percent'))}% ·
findings against {counts.get('finding', 0)} requirements.</p>"""


def _pct(value) -> str:
    return f"{round((value or 0) * 100)}%"


def _money(value) -> str:
    if value is None:
        return "—"
    return f"${value:,.2f}" if value < 10 else f"${value:,.0f}"


def _chance_colour(p) -> str:
    if p >= 0.85:
        return "var(--crit)"
    if p >= 0.65:
        return "var(--high)"
    if p >= 0.45:
        return "var(--med)"
    return "var(--ok)"


def access_block(model) -> str:
    if not model:
        return '<p class="quiet">No access model was built for this run.</p>'
    h = model["headline"]
    best = h.get("best_route") or {}
    clean = h.get("clean_route") or {}
    cheap = h.get("cheapest") or {}
    rich = h.get("richest") or {}
    point = h.get("entry_point") or {}
    rows = []
    for i, route in enumerate(model["routes"][:10], 1):
        rows.append(
            f"<tr><td>{i}</td><td>{esc(route['title'])}</td>"
            f"<td style='color:{_chance_colour(route['p'])}'><b>{_pct(route['p'])}</b> "
            f"<span class='quiet'>({_pct(route['p_low'])}–{_pct(route['p_high'])})</span></td>"
            f"<td>{_money(route['usd'])}</td><td>{route['attempts']}</td>"
            f"<td>{route['minutes']:.0f} min</td><td>{_pct(route['detection'])}</td>"
            f"<td>{_pct(route['undetected'])}</td>"
            f"<td>{esc(route['reward']['tier'])} <span class='quiet'>({route['reward']['value']})</span></td></tr>")
    steps = ""
    if best:
        items = "".join(
            f"<li><b>{esc(step['title'])}</b> — {_pct(step['p'])} chance, {_money(step['cost_usd'])}, "
            f"{_pct(step['detection'])} detection. {esc(step['do'])}"
            + (f" <span class='quiet'>{esc(step['url'])}</span>" if step.get('url') else "")
            + "</li>" for step in best.get("steps", []))
        steps = f"""
<div class="story" style="border-left-color:{_chance_colour(best.get('p', 0))}">
  <div class="tag">the route we would take · {esc(best.get('id'))}</div>
  <h3>{esc(best.get('title'))}</h3>
  <p>{esc(best.get('chain_id') and 'Findings that join into one path.' or 'One weak point, priced on its own.')}</p>
  <ol>{items}</ol>
  <p class="quiet">Together: {_pct(best.get('p'))} chance, {best.get('attempts')} expected attempts,
  {_money(best.get('usd'))} and {best.get('minutes', 0):.0f} skilled minutes,
  {_pct(best.get('detection'))} chance of being noticed, {_pct(best.get('undetected'))} of finishing
  unnoticed, ending with {esc(best.get('reward', {}).get('tier'))}.</p>
</div>"""
    return f"""
<div class="kpis">
  <div class="kpi"><div class="n" style="color:{_chance_colour(h['entry_probability'])}">{_pct(h['entry_probability'])}</div><div class="l">chance of entry</div></div>
  <div class="kpi"><div class="n" style="color:{_chance_colour((clean or {}).get('undetected', 0))}">{_pct((clean or {}).get('undetected', 0))}</div><div class="l">entry unseen</div></div>
  <div class="kpi"><div class="n">{_money((cheap or {}).get('usd'))}</div><div class="l">cheapest route</div></div>
  <div class="kpi"><div class="n" style="font-size:15px;line-height:1.25">{esc((rich or {}).get('reward', {}).get('tier', '—'))}</div><div class="l">richest prize</div></div>
  <div class="kpi"><div class="n">{best.get('attempts', '—')}</div><div class="l">expected attempts</div></div>
</div>
<p>{esc(point.get('title') and 'Most likely point of entry: ' + point.get('title') + '.')}
<span class="quiet">Actor: {esc(model['actor'].get('label'))}; labour ${esc(model['actor'].get('hourly_rate_usd'))}/h,
proxy ${esc(model['actor'].get('proxy_usd_per_gb'))}/GB. Probabilities are priors from severity, confidence
and reproduction — not measured attack rates.</span></p>
{steps}
<table>
<thead><tr><th>#</th><th>Route</th><th>Chance (range)</th><th>Cost</th><th>Attempts</th><th>Time</th>
<th>Noticed</th><th>Clean</th><th>Reward</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<p class="quiet">Cost is expected skilled labour plus proxy traffic for the whole route, retries included.
A route succeeds only if every step works; independent families combine into the headline chance.</p>"""


def render_html(payload) -> str:
    e = payload["engagement"]
    s = payload["stats"]
    sev = s["severity"]
    surface = s["surface"]
    tools = s.get("tools") or {}
    tool_rows = "".join(f"<tr><td>{esc(k)}</td><td class='quiet'>{esc(v)}</td></tr>"
                        for k, v in sorted(tools.items()))
    chains = payload["chains"]
    findings = payload["findings"]
    skipped = payload.get("skipped") or []
    plan = []
    for horizon, sevs in (("Now · 0–14 days", ("critical", "high")),
                          ("30 days", ("medium",)),
                          ("90 days", ("low", "info"))):
        group = [f for f in findings if f["severity"] in sevs]
        if not group:
            continue
        items = "".join(f"<li>{esc(f['title'])} <span class='quiet'>({esc(f['check'])})</span></li>" for f in group)
        plan.append(f"<h3>{esc(horizon)}</h3><ul>{items}</ul>")

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(e.get('client') or 'Portal')} — security review {esc(e.get('reference'))}</title>
<style>{CSS}</style></head>
<body><div class="wrap">
<header>
  <div>
    <h1>{esc(e.get('client') or 'Portal')} — security review</h1>
    <div class="meta">
      <div><b>{esc(e.get('reference'))}</b> · {esc(e.get('base_url'))}</div>
      <div>{esc(payload['generated'][:10])} · OWASP ASVS 5.0 level {esc(e.get('asvs_level'))} ·
          auditor {esc(e.get('auditor'))}</div>
      <div class="quiet">{esc(e.get('scope_note'))}</div>
    </div>
  </div>
  {dial(payload['risk']['band'], payload['risk']['label'], payload['risk']['score'])}
</header>

<h2>Signal</h2>
<div class="kpis">
  <div class="kpi"><div class="n" style="color:var(--crit)">{sev['critical']}</div><div class="l">critical</div></div>
  <div class="kpi"><div class="n" style="color:var(--high)">{sev['high']}</div><div class="l">high</div></div>
  <div class="kpi"><div class="n" style="color:var(--med)">{sev['medium']}</div><div class="l">medium</div></div>
  <div class="kpi"><div class="n" style="color:var(--low)">{sev['low']}</div><div class="l">low</div></div>
  <div class="kpi"><div class="n">{s['chains']['count']}</div><div class="l">chains</div></div>
  <div class="kpi"><div class="n">{s['asvs']['automated_percent']}%</div><div class="l">ASVS automated</div></div>
  <div class="kpi"><div class="n" style="color:var(--ok)">{s['confidence']['confirmed']}</div><div class="l">reproduced</div></div>
</div>
{severity_bar(sev)}
<div class="legend">
  <span><i style="background:var(--crit)"></i>critical</span>
  <span><i style="background:var(--high)"></i>high</span>
  <span><i style="background:var(--med)"></i>medium</span>
  <span><i style="background:var(--low)"></i>low</span>
  <span><i style="background:var(--info)"></i>info</span>
  <span class="quiet">{surface['pages']} pages · {surface['forms']} forms ·
  {surface['third_party_hosts']} third-party hosts · {surface['requests']} requests</span>
</div>

<h2>Access model · could someone get in?</h2>
{access_block(payload.get("access"))}

<h2>Chained consequence</h2>
{chains_block(chains, findings)}

<h2>Findings · {len(findings)}</h2>
{findings_block(findings)}

<h2>ASVS 5.0 coverage</h2>
{asvs_block(payload['asvs'])}

<h2>Remediation plan</h2>
{''.join(plan) or '<p class="quiet">Nothing outstanding.</p>'}

<h2>Method</h2>
<table><thead><tr><th>Tool</th><th>Version</th></tr></thead><tbody>{tool_rows}</tbody></table>
<p class="quiet">{esc('; '.join(skipped)) if skipped else 'All configured phases ran.'}</p>
<p class="quiet">Suppressed: {len(payload.get('suppressed') or [])} findings carried an accepted-risk note.</p>

<footer>portal-audit · generated {esc(payload['generated'])} · evidence in artefacts/ ·
findings in findings/triaged.json · machine-readable report in report/report.json</footer>
</div></body></html>"""
