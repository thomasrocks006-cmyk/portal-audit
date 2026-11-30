"""Checks for the access model. Run with: python3 tests/test_access.py"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from pa import access  # noqa: E402

CATALOG = {
    "actor": {"label": "test", "hourly_rate_usd": 60, "proxy_usd_per_gb": 2.0, "request_bytes": 50000},
    "chains": {"CHAIN-TEST": {"tier": "records", "value": 70}},
    "points": [
        {"id": "AP-IDOR", "family": "authorisation", "entry": True,
         "title": "Objects readable", "surface": "records", "selectors": ["AUTHZ-IDOR"],
         "minutes": 30, "requests": 100, "detection": 0.1,
         "reward": {"tier": "records", "value": 65}, "step": "walk ids", "counter": "own it"},
        {"id": "AP-ENUM", "family": "credential", "entry": False,
         "title": "Accounts enumerable", "surface": "login", "selectors": ["ENUM-LOGIN"],
         "minutes": 10, "requests": 10, "detection": 0.1,
         "reward": {"tier": "list", "value": 25}, "step": "enumerate", "counter": "one response"},
        {"id": "AP-UNUSED", "family": "logic", "entry": True,
         "title": "Not present", "surface": "x", "selectors": ["NOT-THERE"],
         "minutes": 5, "requests": 5, "detection": 0.0,
         "reward": {"tier": "x", "value": 1}, "step": "", "counter": ""},
    ],
}

FINDINGS = [
    {"check": "AUTHZ-IDOR", "title": "Objects readable", "severity": "high",
     "confidence": "confirmed", "instances": 1, "urls": ["https://p/order/1"], "tags": []},
    {"check": "ENUM-LOGIN", "title": "Accounts enumerable", "severity": "low",
     "confidence": "confirmed", "instances": 1, "urls": ["https://p/login"], "tags": []},
]

CHAIN = [{"id": "CHAIN-TEST", "title": "Records plus a customer list", "severity": "high",
          "requires": ["AUTHZ-IDOR", "ENUM-LOGIN"]}]


def close(a, b, tol=1e-6):
    assert abs(a - b) < tol, (a, b)


def test_probability():
    close(access.step_probability({"severity": "high", "confidence": "confirmed", "instances": 1}), 0.65)
    close(access.step_probability({"severity": "medium", "confidence": "confirmed", "instances": 2}), 0.6975)
    p = access.step_probability({"severity": "critical", "confidence": "confirmed", "instances": 9})
    assert p <= access.P_CAP, p
    low = access.step_probability({"severity": "info", "confidence": "candidate", "instances": 1})
    assert low >= access.P_FLOOR


def test_route_maths():
    model = access.build(FINDINGS, CHAIN, {"client": "Test"}, CATALOG)
    by_id = {r["chain_id"]: r for r in model["routes"] if r["chain_id"]}
    route = by_id["CHAIN-TEST"]
    close(route["p"], 0.65 * 0.30, 1e-4)
    close(route["attempts"], 1 / (0.65 * 0.30), 0.01)
    # expected cost: step1 once, step2 1/0.65 times
    c1 = 30 / 60 * 60 + 100 * 50000 / 1e9 * 2.0
    c2 = 10 / 60 * 60 + 10 * 50000 / 1e9 * 2.0
    close(route["usd"], c1 + c2 / 0.65, 0.02)
    close(route["detection"], 1 - (0.9 * 0.9), 1e-4)
    close(route["undetected"], route["p"] / (route["p"] + route["detection"]), 1e-4)
    assert route["reward"] == {"tier": "records", "value": 70}
    # only one entry family, so the headline is that family's best route
    close(model["headline"]["entry_probability"], 0.65, 1e-4)
    assert model["headline"]["entry_point"]["id"] == "AP-IDOR"


def test_families_combine():
    extra = dict(FINDINGS[0])
    findings = FINDINGS + [{"check": "FORM-CSRF", "title": "No CSRF", "severity": "medium",
                            "confidence": "confirmed", "instances": 1, "urls": [], "tags": []}]
    catalog = {
        "actor": CATALOG["actor"], "chains": {},
        "points": CATALOG["points"] + [
            {"id": "AP-CSRF", "family": "session", "entry": True, "title": "CSRF",
             "surface": "forms", "selectors": ["FORM-CSRF"], "minutes": 20, "requests": 20,
             "detection": 0.05, "reward": {"tier": "action", "value": 45},
             "step": "post", "counter": "token"},
        ],
    }
    model = access.build(findings, [], {}, catalog)
    close(model["headline"]["entry_probability"], 1 - (1 - 0.65) * (1 - 0.45), 1e-4)
    assert model["headline"]["entry_band"] in ("near-certain", "likely")


def test_sequence_and_compare():
    model = access.build(FINDINGS, CHAIN, {"client": "Test"}, CATALOG)
    by_id = {p["id"]: p for p in model["points"]}
    route = access.sequence_route(by_id, ["AP-IDOR", "AP-ENUM"])
    close(route["p"], 0.65 * 0.30, 1e-4)
    # a hardened variant: the object bug becomes low severity
    soft = [dict(FINDINGS[0], severity="low"), FINDINGS[1]]
    other = access.build(soft, [], {"client": "Hardened"}, CATALOG)
    other["out"] = "hardened"
    text = access.compare_markdown([other, model])
    assert text.index("Test") < text.index("Hardened"), text
    assert "Chance of entry" in text


def test_catalogue_loads():
    path = os.path.join(os.path.dirname(HERE), "patterns", "access.yml")
    catalog = access.load_catalog(path)
    assert len(catalog["points"]) >= 10
    ids = {p["id"] for p in catalog["points"]}
    assert "AP-IDOR" in ids and "AP-INJECT" in ids


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok  {name}")
    print("all access-model checks pass")
