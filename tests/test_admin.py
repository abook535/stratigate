"""B1 (ROADMAP Epic B): the embedded Gate Manager admin API (/admin/*).

Exercised over the real Starlette app (httpx ASGI transport) because the
admin routes are fastmcp custom routes with their OWN bearer check — the
in-process FastMCP client never touches them.
"""

import httpx
import pytest

from app import mcp as app_mcp
from conftest import TEST_POLICY_YAML, put_call

import admin  # noqa: F401 — registers /admin/* on app_mcp
import policy as policy_mod

ADMIN = {"Authorization": "Bearer admin-sekrit"}


@pytest.fixture
def admin_env(monkeypatch):
    monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN", "admin-sekrit")
    monkeypatch.delenv("STRATIGATE_ADMIN_TOKEN_FILE", raising=False)


async def _req(method, path, headers=None, **kw):
    app = app_mcp.http_app(path="/mcp", transport="http")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport,
                                 base_url="http://gate") as hc:
        return await hc.request(method, path, headers=headers, **kw)


# --------------------------------------------------------------------------- #
# auth: fail closed, dedicated credential
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_admin_disabled_without_token(monkeypatch):
    monkeypatch.delenv("STRATIGATE_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("STRATIGATE_ADMIN_TOKEN_FILE", raising=False)
    for path in ("/admin/policy", "/admin/sessions", "/admin/status",
                 "/admin/upstreams", "/admin/ledger"):
        r = await _req("GET", path)
        assert r.status_code == 403, path
        assert r.json()["error"] == "ADMIN_DISABLED"


@pytest.mark.asyncio
async def test_admin_rejects_wrong_or_missing_token(admin_env):
    r = await _req("GET", "/admin/status")
    assert r.status_code == 401
    r = await _req("GET", "/admin/status",
                   headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_admin_token_is_not_the_mcp_credential(admin_env, monkeypatch):
    """The gated party's MCP bearer must not open the admin surface."""
    monkeypatch.setenv("STRATIGATE_AUTH_TOKEN", "mcp-credential")
    r = await _req("GET", "/admin/status",
                   headers={"Authorization": "Bearer mcp-credential"})
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_admin_token_file_rotates_without_restart(monkeypatch, tmp_path):
    tok = tmp_path / "admin-token"
    tok.write_text("first\n")
    monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN_FILE", str(tok))
    r = await _req("GET", "/admin/status",
                   headers={"Authorization": "Bearer first"})
    assert r.status_code == 200
    tok.write_text("second\n")            # secret rotated on disk
    r = await _req("GET", "/admin/status",
                   headers={"Authorization": "Bearer first"})
    assert r.status_code == 401
    r = await _req("GET", "/admin/status",
                   headers={"Authorization": "Bearer second"})
    assert r.status_code == 200


# --------------------------------------------------------------------------- #
# policy read / validate / reload
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_policy_view_gated(admin_env, engine):
    r = await _req("GET", "/admin/policy", headers=ADMIN)
    assert r.status_code == 200
    body = r.json()
    assert body["gated"] is True
    patterns = {p["name"]: p for p in body["policy"]["patterns"]}
    assert "diagnose-then-fix" in patterns
    # B5: steps carry STRUCTURED requires clauses (the flow diagram draws
    # evidence edges from a clause's required_calls; describe() strings
    # alone can't).
    remediate = patterns["diagnose-then-fix"]["steps"][1]
    detail = remediate["requires_detail"][0]
    assert detail["required_calls"] == ["toy__get_status"]
    assert detail["result_checks"] == [
        {"required_call_result_path": "health", "equals": "degraded"}]


@pytest.mark.asyncio
async def test_policy_view_plain_proxy(admin_env):
    r = await _req("GET", "/admin/policy", headers=ADMIN)
    assert r.status_code == 200
    assert r.json()["gated"] is False


@pytest.mark.asyncio
async def test_validate_accepts_the_live_policy_yaml(admin_env):
    r = await _req("POST", "/admin/policy/validate", headers=ADMIN,
                   content=TEST_POLICY_YAML)
    assert r.status_code == 200
    assert r.json()["valid"] is True


@pytest.mark.asyncio
async def test_validate_rejects_bad_yaml_schema_and_lint(admin_env):
    r = await _req("POST", "/admin/policy/validate", headers=ADMIN,
                   content=": not [ yaml")
    assert r.status_code == 422
    assert r.json()["errors"][0]["code"] == "YAML_PARSE"

    r = await _req("POST", "/admin/policy/validate", headers=ADMIN,
                   content="version: 1\nnot_a_section: {}\n")
    assert r.status_code == 422
    assert r.json()["errors"][0]["code"] == "SCHEMA"

    # Structurally valid but incoherent: a blocked tool used in a pattern
    # step — exactly what lint_policy exists to refuse (fail closed).
    bad = """
version: 1
classification:
  default: gated
  blocked: ["toy__delete_volume"]
patterns:
  - name: p
    steps:
      - name: s
        tools: [toy__delete_volume]
"""
    r = await _req("POST", "/admin/policy/validate", headers=ADMIN, content=bad)
    assert r.status_code == 422
    assert r.json()["valid"] is False and r.json()["errors"]


@pytest.mark.asyncio
async def test_validate_json_body_form(admin_env):
    r = await _req("POST", "/admin/policy/validate", headers=ADMIN,
                   json={"policy_yaml": TEST_POLICY_YAML})
    assert r.status_code == 200 and r.json()["valid"] is True


# D2: the console preflight must migrate exactly like a booting gate — these
# go through the ROUTE, not resolve_raw, because that is where the console and
# the control-plane proxy actually meet the migration layer.

@pytest.mark.asyncio
async def test_validate_refuses_a_schema_from_the_future(admin_env):
    r = await _req("POST", "/admin/policy/validate", headers=ADMIN,
                   content=f"version: {policy_mod.SCHEMA_VERSION + 1}\n")
    assert r.status_code == 422
    assert r.json()["errors"][0]["code"] == "SCHEMA_VERSION"
    assert "upgrade the gate" in r.json()["errors"][0]["message"]


@pytest.mark.asyncio
async def test_reload_swaps_policy_from_disk(admin_env, engine,
                                             monkeypatch, tmp_path):
    pfile = tmp_path / "policy.yaml"
    pfile.write_text(TEST_POLICY_YAML.replace(
        "description: test policy", "description: reloaded!"))
    monkeypatch.setenv("STRATIGATE_POLICY", str(pfile))

    r = await _req("POST", "/admin/policy/reload", headers=ADMIN)
    assert r.status_code == 200 and r.json()["reloaded"] is True
    assert engine.policy.description == "reloaded!"

    # A broken candidate must leave the reloaded policy in force.
    pfile.write_text("version: 1\nnot_a_section: {}\n")
    r = await _req("POST", "/admin/policy/reload", headers=ADMIN)
    assert r.status_code == 422 and r.json()["reloaded"] is False
    assert engine.policy.description == "reloaded!"


@pytest.mark.asyncio
async def test_reload_refused_in_plain_proxy_mode(admin_env, monkeypatch):
    monkeypatch.setenv("STRATIGATE_POLICY", "")
    r = await _req("POST", "/admin/policy/reload", headers=ADMIN)
    assert r.status_code == 409
    assert r.json()["error"] == "NOT_GATED"


# --------------------------------------------------------------------------- #
# provenance browsing
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_sessions_and_detail(admin_env, engine):
    opened = engine.gate.open_session("fix the pump", "test goal", engine.policy_version_id)
    sid = opened["gate_session_id"]

    r = await _req("GET", "/admin/sessions", headers=ADMIN)
    assert r.status_code == 200
    ids = [s["gate_session_id"] for s in r.json()["sessions"]]
    assert sid in ids

    r = await _req("GET", f"/admin/sessions/{sid}", headers=ADMIN)
    assert r.status_code == 200
    assert r.json()["goal"] == "fix the pump"

    r = await _req("GET", "/admin/sessions/ses-nope", headers=ADMIN)
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_ledger_pagination_and_blocked_filter(admin_env, engine):
    for i in range(3):
        put_call(engine.store, tool=f"toy__t{i}", kind="gated", ok=True,
                                 verdict="allowed")
    put_call(engine.store, tool="toy__evil", kind="gated", ok=False,
                             verdict="blocked")

    r = await _req("GET", "/admin/ledger?limit=2", headers=ADMIN)
    body = r.json()
    assert body["total"] == 4 and len(body["calls"]) == 2

    r = await _req("GET", "/admin/ledger?verdict=blocked", headers=ADMIN)
    body = r.json()
    assert body["total"] == 1
    assert body["calls"][0]["tool"] == "toy__evil"


# --------------------------------------------------------------------------- #
# B4: validator test endpoint
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_validator_test_endpoint(admin_env, engine, monkeypatch):
    import httpx
    import outbound

    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json as _json
        seen.append(_json.loads(request.content))
        return httpx.Response(200, json={"verdict": "ok"})

    outbound.set_transport(httpx.MockTransport(handler))
    try:
        # The engine fixture's policy has an EMPTY allowlist: reported, not called.
        r = await _req("POST", "/admin/validators/test", headers=ADMIN,
                       json={"endpoint": "http://validator.test/check",
                             "expect": {"path": "verdict", "equals": "ok"}})
        assert r.status_code == 200
        body = r.json()
        assert body["allowlisted"] is False and body["tested"] is False
        assert not seen                        # nothing left the gate

        # Allowlist it -> the sample call fires and expect is evaluated.
        engine.policy.outbound.allowlist.append("http://validator.test")
        r = await _req("POST", "/admin/validators/test", headers=ADMIN,
                       json={"endpoint": "http://validator.test/check",
                             "expect": {"path": "verdict", "equals": "ok"}})
        body = r.json()
        assert body["tested"] and body["expect_met"] is True
        assert seen and seen[0]["tool"] == "sample__tool"

        # Wrong expectation: reachable, but reported as not met.
        r = await _req("POST", "/admin/validators/test", headers=ADMIN,
                       json={"endpoint": "http://validator.test/check",
                             "expect": {"path": "verdict", "equals": "nope"}})
        assert r.json()["expect_met"] is False

        # Nothing was recorded as evidence or in the ledger.
        _, total = engine.store.fetch_calls(tool="validate:sample__tool")
        assert total == 0

        r = await _req("POST", "/admin/validators/test", headers=ADMIN,
                       content=b"not json")
        assert r.status_code == 422
    finally:
        outbound.set_transport(None)


# --------------------------------------------------------------------------- #
# upstreams + status
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_upstreams_and_status(admin_env, engine, toy_handle):
    r = await _req("GET", "/admin/upstreams", headers=ADMIN)
    assert r.status_code == 200
    names = [u["name"] for u in r.json()["upstreams"]]
    assert "toy" in names

    r = await _req("GET", "/admin/status", headers=ADMIN)
    body = r.json()
    assert body["gated"] is True
    assert body["patterns"] >= 1
    assert "active_sessions" in body
    assert body["pending_approvals"] == 0     # H1: surfaced for the badge


# --------------------------------------------------------------------------- #
# Epic H: the approvals admin API (over the real ASGI transport, so it also
# guards the route wiring — e.g. that json is imported)
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_approvals_queue_and_decide_routes(admin_env, engine):
    r = await _req("GET", "/admin/approvals", headers=ADMIN)
    assert r.status_code == 200 and r.json() == {"pending": []}

    # A bogus id must be a clean 404 UNKNOWN_APPROVAL — not a 500 (the route
    # parses the engine refusal, which needs json imported).
    r = await _req("POST", "/admin/approvals/appr-nope/approve",
                   headers=ADMIN, json={"comment": "x"})
    assert r.status_code == 404
    assert r.json()["error"] == "UNKNOWN_APPROVAL"

    r = await _req("POST", "/admin/approvals/appr-nope/deny", headers=ADMIN)
    assert r.status_code == 404


# --------------------------------------------------------------------------- #
# Epic K / K5 slice: the profiles, beside root's scalars (never instead of them)
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_status_and_profiles_list_the_profiles(admin_env, engine, tmp_path):
    import build
    import router
    import upstreams
    from store import Store

    ops_file = tmp_path / "ops.yaml"
    ops_file.write_text("version: 1\nclassification:\n  default: open\n")
    gate = build.build_gate(policy=policy_mod.load_policy(ops_file),
                            store=Store(":memory:"),
                            upstreams=upstreams.ROOT_VIEW,
                            name="stratigate/ops", profile="ops")
    router.SUBGATEWAYS["root"] = router.Subgateway("root", "/")
    router.SUBGATEWAYS["ops"] = router.Subgateway("ops", "/ops", gate=gate,
                                                  source=ops_file)
    try:
        r = await _req("GET", "/admin/status", headers=ADMIN)
        body = r.json()
        # E2/E3/E4 read these scalars as ROOT's; they must not move.
        assert body["policy_version"] == engine.policy_version_id
        profiles = {d["name"]: d for d in body["subgateways"]}
        assert set(profiles) == {"root", "ops"}
        assert profiles["ops"]["policy_version"] == gate.engine.policy_version_id
        assert profiles["ops"]["source_sha256"] and profiles["ops"]["healthy"]

        r = await _req("GET", "/admin/profiles", headers=ADMIN)
        assert {d["name"] for d in r.json()["profiles"]} == {"root", "ops"}
    finally:
        gate.close()


@pytest.mark.asyncio
async def test_per_profile_admin_surface_binds_that_profiles_engine(admin_env, engine,
                                                              tmp_path):
    """K5: /admin/profiles/{profile}/… reads and decides THAT profile's state
    through the same handlers root uses; bare /admin/* stays root's; the
    `all=1` ledger merges every profile, stamped."""
    import build
    import router
    import upstreams
    from store import Store

    ops_file = tmp_path / "ops.yaml"
    ops_file.write_text("version: 1\nclassification:\n  default: open\n")
    gate = build.build_gate(policy=policy_mod.load_policy(ops_file),
                            store=Store(":memory:"),
                            upstreams=upstreams.ROOT_VIEW,
                            name="stratigate/ops", profile="ops")
    router.SUBGATEWAYS["root"] = router.Subgateway("root", "/")
    router.SUBGATEWAYS["ops"] = router.Subgateway("ops", "/ops", gate=gate,
                                                  source=ops_file)
    router.SUBGATEWAYS["bad"] = router.Subgateway("bad", "/bad",
                                                  error="PolicyError: x")
    try:
        # A session on ops lives in ops' store, not root's.
        sid = gate.engine.gate.open_session("profile work", "r", gate.engine.policy_version_id)["gate_session_id"]
        put_call(gate.engine.store, tool="toy__get_status", kind="gated",
                                      ok=True, session_id=sid)
        r = await _req("GET", "/admin/profiles/ops/sessions", headers=ADMIN)
        assert r.status_code == 200
        assert sid in {s["gate_session_id"] for s in r.json()["sessions"]}
        r = await _req("GET", "/admin/sessions", headers=ADMIN)
        assert sid not in {s["gate_session_id"] for s in r.json()["sessions"]}
        r = await _req("GET", f"/admin/profiles/ops/sessions/{sid}",
                       headers=ADMIN)
        assert r.status_code == 200
        r = await _req("GET", "/admin/profiles/ops/policy/versions",
                       headers=ADMIN)
        assert r.json()["current"] == gate.engine.policy_version_id
        r = await _req("GET", "/admin/profiles/ops/status", headers=ADMIN)
        assert r.json()["name"] == "ops" and r.json()["healthy"]
        r = await _req("GET", "/admin/profiles/ops/approvals", headers=ADMIN)
        assert r.json() == {"pending": []}

        # The merged ledger: root's rows and ops' rows, each stamped.
        put_call(engine.store, tool="toy__list_alerts", kind="gated", ok=True)
        r = await _req("GET", "/admin/ledger?all=1", headers=ADMIN)
        body = r.json()
        assert body["merged"] is True
        profiles = {(c["profile"], c["tool"]) for c in body["calls"]}
        assert ("ops", "toy__get_status") in profiles
        assert ("root", "toy__list_alerts") in profiles
        # ...and the plain ledger is still root's alone.
        r = await _req("GET", "/admin/ledger", headers=ADMIN)
        assert "merged" not in r.json()
        assert all(c["tool"] != "toy__get_status" for c in r.json()["calls"])

        # Fail closed: unknown profile 404 (naming nothing), broken profile 503,
        # a process-level action (policy reload) not reachable per profile,
        # no auth = 401.
        r = await _req("GET", "/admin/profiles/nosuch/ledger", headers=ADMIN)
        assert r.status_code == 404 and "ops" not in r.text
        r = await _req("GET", "/admin/profiles/bad/ledger", headers=ADMIN)
        assert r.status_code == 503
        r = await _req("POST", "/admin/profiles/ops/policy/reload",
                       headers=ADMIN)
        assert r.status_code == 404
        # N3: a profile's upstreams ARE readable per profile, and what comes
        # back is that profile's own view of them, named as its own.
        r = await _req("GET", "/admin/profiles/ops/upstreams", headers=ADMIN)
        assert r.status_code == 200
        assert r.json()["profile"] == "ops"
        assert isinstance(r.json()["upstreams"], list)
        r = await _req("GET", "/admin/profiles/ops/sessions")
        assert r.status_code == 401
    finally:
        gate.close()


@pytest.mark.asyncio
async def test_profiles_lists_root_alone_when_unconfigured(admin_env, engine):
    """'This gateway has one profile' is true of every pre-K gate; the control
    plane's per-profile view must not need to special-case it."""
    r = await _req("GET", "/admin/profiles", headers=ADMIN)
    rows = r.json()["profiles"]
    assert len(rows) == 1 and rows[0]["name"] == "root"
    assert rows[0]["policy_version"] == engine.policy_version_id
    r = await _req("GET", "/admin/status", headers=ADMIN)
    assert "subgateways" not in r.json()


# --------------------------------------------------------------------------- #
# M1: root's serving axis on the probe, from the same derivation the
# heartbeat sends.
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_status_reports_roots_serving_state(admin_env, engine):
    r = await _req("GET", "/admin/status", headers=ADMIN)
    assert r.status_code == 200
    body = r.json()
    assert body["state"] == "serving" and body["reason"] == ""
    # Beside root's delivery, never instead of it.
    assert body["gated"] is True and "policy_version" in body


@pytest.mark.asyncio
async def test_status_reports_a_wedged_store_as_degraded(admin_env, engine,
                                                         monkeypatch):
    """A store that will not answer is a STATUS, not a crash and not a lie:
    the gate is up, so `/healthz` stays green, but it cannot do useful work."""
    def boom(*a, **kw):
        raise RuntimeError("database is locked")

    monkeypatch.setattr(engine.store, "probe", boom)
    body = (await _req("GET", "/admin/status", headers=ADMIN)).json()
    assert body["state"] == "degraded"
    assert "store unavailable" in body["reason"]


# ---- an admin token file that cannot be read denies, it does not raise -------

@pytest.mark.asyncio
@pytest.mark.parametrize("make", ["missing", "directory", "not_text"])
async def test_an_unreadable_admin_token_file_denies_every_request(
        monkeypatch, tmp_path, capsys, make):
    """The file is set but cannot be read (a Secret mount that failed). That
    was an unhandled error, a 500. It is a refusal now, for a caller with no
    token, with a wrong one, and with the inline token the file replaces."""
    path = tmp_path / "admin-token"
    if make == "directory":
        path.mkdir()
    elif make == "not_text":
        path.write_bytes(b"\xff\xfe\xff")
    monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN_FILE", str(path))
    monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN", "inline")
    admin._said_unreadable.clear()
    for headers in (None, {"Authorization": "Bearer wrong"},
                    {"Authorization": "Bearer inline"}):
        for method, where in (("GET", "/admin/status"), ("GET", "/admin/ledger"),
                              ("POST", "/admin/policy/reload")):
            r = await _req(method, where, headers=headers)
            assert r.status_code == 503, (where, headers)
            assert r.json()["error"] == "ADMIN_UNAVAILABLE"
            assert str(path) not in r.text and "admin-token" not in r.text
    said = capsys.readouterr().err
    assert said.count("admin token file cannot be read") == 1   # once, not per request
    assert str(path) in said


@pytest.mark.asyncio
async def test_admin_works_again_when_the_token_file_comes_back(monkeypatch, tmp_path):
    path = tmp_path / "admin-token"
    monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN_FILE", str(path))
    admin._said_unreadable.clear()
    good = {"Authorization": "Bearer good"}
    assert (await _req("GET", "/admin/status", headers=good)).status_code == 503
    path.write_text("good\n")
    assert (await _req("GET", "/admin/status", headers=good)).status_code == 200
    assert (await _req("GET", "/admin/status")).status_code == 401



def test_groups_and_disqualifying_clauses_are_given_as_the_clauses_they_hold():
    """The diagram draws one evidence edge a clause. A group is given as its
    clauses, each saying its group; a disqualifying clause names its calls
    under `required_calls` too, so its edge is found the same way."""
    from tmspl.model import RequireClause
    details = admin._clause_details(RequireClause.model_validate({"any_of": [
        {"required_call": "t__ticket"},
        {"all_of": ["t__change", {
            "disqualifying_call": "t__tests",
            "result_checks": [{"disqualifying_call_result_path": "status",
                               "equals": "failed"}]}]}]}))
    assert [(d["required_calls"], d["group"], d.get("disqualifying", False))
            for d in details] == [(["t__ticket"], "any_of", False),
                                  (["t__change"], "any_of", False),
                                  (["t__tests"], "any_of", True)]
    assert details[2]["result_checks"] == [
        {"disqualifying_call_result_path": "status", "equals": "failed"}]
    [plain] = admin._clause_details(RequireClause.model_validate("t__x"))
    assert "group" not in plain and "disqualifying" not in plain
