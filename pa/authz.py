"""Authorisation layer: log in as two real accounts and test what each can see.

The object matrix is the part scanners cannot do. For every object id harvested
from account A's own pages, it asks account B for the same id and compares the
answer against A's answer and against a deliberately missing id. A hit is only
reported when B gets the owner's content and the control page looks different,
which keeps the false-positive rate near zero.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

from . import catalog, util


class LoginFailed(RuntimeError):
    pass


def login(ctx, which: str, session_name: str = None):
    cfg = ctx.cfg
    account = cfg.account(which)
    if not account:
        raise LoginFailed(f"no {which} account configured")
    login_url = account.get("login_url") or "/login"
    url = urljoin(cfg.base_url + "/", login_url.lstrip("/"))
    session = ctx.client.session(session_name or f"auth-{which}")
    page = ctx.client.get(url, session=session)
    form = None
    for candidate in util.find_forms(page.text, page.url):
        if any(f["type"] == "password" for f in candidate["fields"]):
            form = candidate
            break
    if form is None:
        raise LoginFailed(f"no password form at {url}")
    user_field = account.get("username_field") or "email"
    pass_field = account.get("password_field") or "password"
    data = {}
    for field in form["fields"]:
        if field["name"] and field["type"] == "hidden":
            data[field["name"]] = _hidden_value(page.text, field["name"])
    if not any(f["name"] == user_field for f in form["fields"]):
        user_field = next((f["name"] for f in form["fields"] if f["type"] in ("email", "text") and f["name"]),
                          user_field)
    data[user_field] = account.get("username")
    data[pass_field] = account.get("password")
    resp = ctx.client.post(form["action"], data=data, session=session)
    marker = account.get("success_marker") or ""
    text = resp.text
    ok = (resp.status in (200, 302, 303) and
          (not marker or marker.lower() in text.lower()) and
          "incorrect" not in text.lower()[:4000] and "invalid" not in text.lower()[:2000])
    ctx.login_state[which] = {"ok": ok, "url": resp.url, "status": resp.status,
                              "cookies": sorted(session.cookies), "session": session}
    if not ok:
        raise LoginFailed(f"{which} login did not show the success marker at {resp.url} ({resp.status})")
    return session, resp


def _hidden_value(html: str, name: str) -> str:
    pattern = re.compile(rf"<input[^>]*name=[\"']{re.escape(name)}[\"'][^>]*>", re.I)
    for chunk in pattern.findall(html):
        value = re.search(r"value=[\"']([^\"']*)[\"']", chunk)
        if value:
            return value.group(1)
    return ""


# ---------------------------------------------------------------------- harvest
def harvest(ctx) -> dict:
    """{pattern_name: {id: owner_name}} harvested from each account's pages."""
    found = {}
    pages = [p for p in (ctx.cfg.accounts.get("discovery_pages") or []) if p]
    if not pages:
        pages = ["/", "/account", "/orders"]
    for which in ("primary", "secondary"):
        state = ctx.login_state.get(which)
        if not state or not state.get("ok"):
            continue
        for page_path in pages:
            url = urljoin(ctx.cfg.base_url + "/", page_path.lstrip("/"))
            try:
                resp = ctx.client.get(url, session=state["session"])
            except Exception:
                continue
            body = resp.text or ""
            for pattern in ctx.cfg.object_patterns:
                name = pattern.get("name") or "object"
                regex = pattern.get("discover_regex") or r"/(\d+)"
                for match in re.finditer(regex, body):
                    ident = match.group(1) if match.groups() else match.group(0)
                    found.setdefault(name, {}).setdefault(str(ident), which)
    return found


# ---------------------------------------------------------------------- matrix
def run(ctx) -> list:
    out = []
    if not ctx.cfg.has_accounts():
        ctx.skipped.append("authorisation (no test accounts)")
        return out
    for which in ("primary", "secondary"):
        try:
            login(ctx, which)
        except LoginFailed as exc:
            ctx.skipped.append(f"authorisation: {which} login failed ({exc})")
    if not all(ctx.login_state.get(w, {}).get("ok") for w in ("primary", "secondary")):
        return out

    objects = harvest(ctx)
    if not objects:
        ctx.skipped.append("authorisation: no object identifiers found on the discovery pages")
    for pattern in ctx.cfg.object_patterns:
        name = pattern.get("name") or "object"
        template = pattern.get("pattern") or "/{id}"
        owned = {k: v for k, v in objects.get(name, {}).items() if v == "primary"}
        if not owned:
            continue
        out += cross_account(ctx, name, template, list(owned)[:12])

    out += vertical(ctx)
    out += session_rotation(ctx)
    return out


def _url(ctx, template, ident):
    path = template.replace("{id}", str(ident))
    return urljoin(ctx.cfg.base_url + "/", path.lstrip("/"))


def cross_account(ctx, name, template, identifiers):
    a = ctx.login_state["primary"]["session"]
    b = ctx.login_state["secondary"]["session"]
    control_url = _url(ctx, template, "999999999")
    try:
        control = ctx.client.get(control_url, session=b)
        control_ref = control.text if control.status == 200 else ""
    except Exception:
        control_ref = ""
    accessible, checked, samples = 0, 0, []
    for ident in identifiers:
        url = _url(ctx, template, ident)
        try:
            mine = ctx.client.get(url, session=a)
            theirs = ctx.client.get(url, session=b)
        except Exception:
            continue
        if mine.status != 200:
            continue
        checked += 1
        if theirs.status != 200:
            continue
        sim_owner = util.similarity(mine.text, theirs.text)
        sim_control = util.similarity(control_ref, theirs.text) if control_ref else 0.0
        if sim_owner > 0.80 and sim_control < 0.80:
            accessible += 1
            if len(samples) < 3:
                samples.append({"id": ident, "url": url, "status": theirs.status,
                                "similarity_to_owner": round(sim_owner, 2),
                                "similarity_to_control": round(sim_control, 2),
                                "snippet": util.truncate(theirs.text, 320)})
    if accessible:
        first = samples[0]["url"] if samples else _url(ctx, template, identifiers[0])
        return [catalog.make("AUTHZ-IDOR", first, object=name, template=template,
                             accessible=accessible, checked=checked, examples=samples)]
    return []


def vertical(ctx) -> list:
    paths = [p for p in (ctx.cfg.accounts.get("privileged_paths") or []) if p]
    if not paths:
        return []
    state = ctx.login_state.get("secondary")
    if not state or not state.get("ok"):
        return []
    reached = []
    for path in paths:
        url = urljoin(ctx.cfg.base_url + "/", path.lstrip("/"))
        try:
            resp = ctx.client.get(url, session=state["session"], follow=False)
        except Exception:
            continue
        if resp.status == 200 and not re.search(r"(not authori[sz]ed|forbidden|access denied)", resp.text, re.I):
            reached.append({"url": url, "status": resp.status, "title": util.page_title(resp.text)})
    if reached:
        return [catalog.make("AUTHZ-VERTICAL", reached[0]["url"], account="secondary", paths=reached)]
    return []


def session_rotation(ctx) -> list:
    """A new session identifier must appear after login."""
    out = []
    for which in ("primary", "secondary"):
        state = ctx.login_state.get(which)
        if not state or not state.get("ok"):
            continue
        before = ctx.pre_login_cookies.get(which) or {}
        after = ctx.client.session(f"auth-{which}").cookies
        shared = [k for k in after if k in before and before[k] == after[k]]
        if shared:
            finding = catalog.make("LOGIC-SESSION-FIXATION", ctx.cfg.base_url,
                                   cookies=shared, account=which,
                                   before=sorted(before), after=sorted(after))
            out.append(finding)
    return out
