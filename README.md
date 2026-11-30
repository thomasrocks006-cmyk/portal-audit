# portal-audit

An end-to-end, open-source security audit for a website or portal: methodology,
automation, business-logic testing, triage and a client-ready report.

It is built to be run by one person on one machine and to produce evidence for
every claim. Nothing is asserted that was not observed twice.

```
init → recon → web → tls → dns → assets → logic → authz → external
     → verify → triage → chains → ASVS coverage → report
```

## What it actually does

| Layer | Built in | External tools (optional) |
|---|---|---|
| Recon and crawl | own crawler, scope guard, screenshot-free page inventory | subfinder |
| Transport | TLS versions, cipher, certificate, HSTS | testssl.sh |
| Headers and cookies | 15 deterministic checks | nuclei (misconfiguration tags) |
| Email posture | SPF, DMARC, DKIM, CAA over DoH | — |
| Client assets | secrets in JS, outdated libraries, source maps, SRI, eval | retire.js style regex set |
| Injection surface | form/CSRF/password-GET review | nuclei, wapiti |
| **Business logic** | YAML scenario DSL, rate-limit probe, enumeration probe | — |
| **Authorisation** | two-account IDOR matrix, vertical escalation, session fixation | — |
| Verification | every finding re-tested on a second request | — |
| Triage | dedupe, confidence, suppression with reasons, corroboration | — |
| **Chains** | cross-finding rules that escalate three mediums into one critical path | — |
| Reporting | markdown, JSON, standalone HTML dashboard, ASVS verdict per chapter | DefectDojo / SysReptor for a house style |

Built-in checks need nothing but Python and `pyyaml`. External tools are used
when present and skipped with a stated reason when not.

## Install

```bash
python3 -m venv .venv-tools && .venv-tools/bin/pip install wapiti3   # optional scanner
python3 bin/fetch-tools.py                                           # nuclei, ffuf, subfinder, osv-scanner, testssl.sh
pip install pyyaml
```

`bin/hexdump` and `bin/dig` are shims so testssl.sh works without
bsdmainutils or bind-utils.

## Use

```bash
python3 audit.py init --url https://portal.client.com --client "Client" --config portal.yml
$EDITOR portal.yml          # scope, test accounts, object patterns
python3 audit.py run --config portal.yml
```

Output lands in `runs/<reference>-<timestamp>/`:

```
artefacts/http.jsonl      every request and response, with hashes
artefacts/bodies/         captured HTML/JS/JSON
raw/<phase>.jsonl         raw findings per phase
findings/triaged.json     deduped, verified, suppressed
report/report.html        the deliverable
report/report.md          same, for editing into a proposal
report/report.json        machine-readable
```

`python3 audit.py tools` shows which scanners were found.
`python3 audit.py show --run runs/<dir>` re-prints a summary.

## Scope guard

Only hosts in `target.allowed_hosts` are requested. Anything else raises rather
than silently scanning a third party. Add staging hosts deliberately.

## The business-logic DSL

A scenario states what the application *should* do; a failed expectation becomes
a finding that carries the steps that produced it.

```yaml
- id: negative-quantity
  title: "Cart accepts a negative quantity"
  severity: medium
  asvs: ["V2.2.1"]
  steps:
    - name: login
      request: {method: POST, url: "{{base}}/login", form: {email: "{{acct.username}}", password: "{{acct.password}}"}}
      expect: {status: 200, contains: "Log out"}
    - name: add
      request: {method: POST, url: "{{base}}/cart/add", form: {sku: "X", qty: "-2"}}
    - name: read
      request: {method: GET, url: "{{base}}/cart"}
      expect: {not_contains: "-2"}
```

Expectations: `status`, `status_in`, `contains`, `not_contains`, `header`,
`json`, `max_ms`, `redirect_to`. Extractions: `{var: {from: body|json|header|url,
regex|path|header, group}}` feed later steps. Placeholders: `{{base}} {{host}}
{{nonce}} {{acct.username}} {{acct.password}} {{acct2.*}}`.

## The IDOR matrix

`object_patterns` say how to spot an identifier and how to request one. The
engine logs in as two real accounts, harvests identifiers from each account's own
pages, then asks account B for account A's objects and compares B's answer with
A's answer and with a deliberately missing identifier. A hit needs B to receive
the owner's content *and* the control page to look different.

```yaml
object_patterns:
  - {name: order, pattern: "/orders/{id}", discover_regex: "/orders/(\\d+)"}
```

## Chains

`patterns/chains.yml` holds rules; each names the findings it needs, an escalated
severity and a numbered story. Selectors: `CHECK-ID`, `tag:logic`,
`severity:high`, `re:^TLS-`. Add rules as you learn the client's stack.

## Access model — pressure points, routes in, and what a breach costs

The findings say what is broken; the access model says what it would take to walk
in. Every finding is mapped to a *pressure point* in `patterns/access.yml` (the
bundle secret, the enumerable login, the missing object check, the unbounded
login, the exposed file). Each point carries a per-attempt success probability
derived from severity, confidence and reproduction, a cost per attempt (skilled
minutes plus proxy traffic), a detection probability, and the reward at the end.
Points join into *routes*: single weak points and the sequences `chains.yml`
already knows.

```bash
python3 audit.py access --run runs/<dir>                  # write report/access.{md,json}
python3 audit.py access --run runs/<dir> \
        --sequence AP-CREDS,AP-ENUM,AP-RATE                # price an exact order of attack
python3 audit.py compare --runs runs/portal-a --runs runs/portal-b
```

The model answers, in numbers a client can check by hand:

- **Chance of entry** — combined across independent families, with the best single
  route, its range and the point of entry named.
- **What it costs** — expected attempts, skilled minutes and dollars, retries
  included (`cost = sum(step_cost / P(reached))`).
- **Whether it is noticed** — per-attempt detection for the route and the chance
  of finishing clean (`P / (P + noticed)`).
- **What you get** — the reward tier at the end of each route.
- **Which portal is softer** — `compare` ranks several audited sites side by side.

Probabilities are structured priors, not measured attack rates; the engagement
file can override the actor (`access: {hourly_rate_usd: 90}`) and any point's
numbers. Reports get an Access model section from a normal `run`.

## Verification and triage

Every deterministic finding is re-requested before it reaches the report.
Reproduced findings are `confirmed`; the rest become `candidate` and say so. A
third-party tool hit is `probable` until one of our own checks agrees, at which
point both are tagged as corroborating each other.

Suppressions live in `patterns/suppressions.yml` and carry a reason, an owner and
a review date:

```yaml
suppressions:
  - {check: HDR-BANNER, url: "*", status: accepted, reason: "Platform-controlled", owner: "Hosting", until: "2027-06-30"}
```

## ASVS

`patterns/asvs-5.0.0.flat.json` is the official OWASP ASVS 5.0.0 catalogue. Each
check maps to requirement IDs. The report gives a per-chapter verdict and states
plainly what automation covered, what it could not and what needs a human. Level
is set per engagement (`engagement.asvs_level`); level 2 is the default.

## Demo

`python3 audit.py demo` starts a deliberately weak local portal, audits it, and
prints the result. `demo/README.md` lists the planted issues; a run that misses
one is a regression.

## Docker

`docker compose up audit` gives a box with nuclei, wapiti, testssl, ffuf and
DefectDojo. Set `target.base_url` to the client and mount the run directory.

## Limits, stated honestly

- Authenticated coverage depends entirely on the quality of the scenarios you
  write. The engine tests the flows you describe, not the ones you forgot.
- IDOR coverage is identifier-pattern based: a UUID object with no discovery page
  will not be found by the crawler.
- Parametric SQLi/XSS depth comes from nuclei and wapiti; neither replaces a
  person with a proxy.
- Cloud, container and mobile layers are out of scope here; `Prowler` and
  `trivy` are the tools for those.
- `CSP`/`HSTS` findings are only meaningful over HTTPS: an HTTP-only target skips
  the transport checks.
- Rate-limit and enumeration probes send 12–24 requests quickly; agree a window
  with the client before running against production.

## Authorisation

Get written scope and a test window before running. The crawler only GETs, but
nuclei, wapiti and the logic probes submit forms. Do not point it at a system
nobody has agreed to.
