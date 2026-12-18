"""Epic K / K2: the router, and one gate instance per profile.

`/xyz/mcp` and `/abc/mcp` are two gates in one process, not two views of one.
These tests cover what that buys and — first — what it could cost if the
router were written the obvious way.

THE FIRST TEST IS THE POINT. Mounting `/` last as a catch-all makes
`/nosuch/mcp` fall through to root, i.e. THE FULL SURFACE. Today an
unrecognised profile name resolves to the EMPTY surface, deliberately, so a
typo can only ever narrow access. Preserving that under a router is an
acceptance criterion of K2, not an implementation detail — it is the one place
this design is less safe by default than the runtime filter it replaces.
"""

import json

import pytest
import yaml
from starlette.testclient import TestClient

import build
import policy as policy_mod
import profiles
import router
import upstreams
from profiles import ROOT
from store import Store

GATED = """
version: 1
description: strict profile
classification:
  default: gated
patterns:
  - name: look
    description: look only
    steps:
      - name: peek
        tools: [toy__get_status]
        min_calls: 1
"""

OPEN = """
version: 1
description: open profile
classification:
  default: open
"""

BROKEN = """
version: 1
classification:
  default: not-a-classification
"""


@pytest.fixture
def policies(tmp_path):
    (tmp_path / "gated.yaml").write_text(GATED)
    (tmp_path / "open.yaml").write_text(OPEN)
    (tmp_path / "broken.yaml").write_text(BROKEN)
    return tmp_path


@pytest.fixture
def root_gate(tmp_path, test_policy):
    gate = build.build_gate(policy=test_policy,
                            store=Store(tmp_path / "root.db"),
                            upstreams=upstreams.ROOT_VIEW, name="stratigate")
    yield gate
    gate.close()


def configure(monkeypatch, config: dict):
    monkeypatch.setattr(profiles, "PROFILES", profiles._build(config))


def routed(root_gate, transport="streamable-http"):
    subs = router.build_all(root_gate)
    return subs, TestClient(router.build_router(subs, transport))


# --------------------------------------------------------------------- #
# ⚠️ the fail-closed rule — write this one first, ship it last
# --------------------------------------------------------------------- #

def test_an_unknown_first_segment_is_refused_not_served_by_root(
        monkeypatch, policies, root_gate):
    """The regression K2 could most easily introduce. `/` is mounted last as
    a catch-all, so without an explicit guard Starlette's longest-prefix
    match hands `/nosuch/mcp` to ROOT — the full surface — turning a typo
    into a widening."""
    configure(monkeypatch, {"ops": {"upstreams": ["toy"],
                                    "policy": str(policies / "gated.yaml")}})
    _, client = routed(root_gate)

    r = client.get("/nosuch/mcp")
    assert r.status_code == 404
    assert r.json()["code"] == "UNKNOWN_SUBGATEWAY"


def test_the_refusal_does_not_enumerate_the_other_profiles(
        monkeypatch, policies, root_gate):
    """A 404 that listed what DOES exist would hand any caller the map the
    profiles exist to withhold."""
    configure(monkeypatch, {"ops": {"upstreams": ["toy"],
                                    "policy": str(policies / "gated.yaml")},
                            "secret": {"upstreams": ["toy"],
                                       "policy": str(policies / "open.yaml")}})
    _, client = routed(root_gate)

    body = client.get("/nosuch/mcp").text
    assert "ops" not in body and "secret" not in body


@pytest.mark.parametrize("path", ["/healthz", "/readyz", "/admin/status",
                                  "/mcp", "/sse", "/messages/"])
def test_the_guard_lets_the_process_endpoints_through(
        monkeypatch, policies, root_gate, path):
    """`RESERVED` is exactly the set of first segments that belong to the
    router/root — which is why a profile may not take one of those names.

    Asserted as "the GUARD did not reject it", not "the endpoint answered":
    this test builds a synthetic root gate, and `/healthz` / `/readyz` /
    `/admin/*` are custom routes `health.py` and `admin.py` register on the
    real one. What is under test here is the routing decision.
    """
    configure(monkeypatch, {"ops": {"upstreams": ["toy"],
                                    "policy": str(policies / "gated.yaml")}})
    subs = router.build_all(root_gate)
    try:
        # `with` runs the lifespans, so `/mcp` reaches a live session manager
        # rather than failing before the routing decision is observable.
        with TestClient(router.build_router(subs, "streamable-http")) as client:
            # Body, not status: a real 404 from the app underneath is fine
            # here, the guard's own refusal is not. (`r.json()` would raise on
            # Starlette's plain-text 404.)
            assert "UNKNOWN_SUBGATEWAY" not in client.get(path).text
    finally:
        subs["ops"].close()


# --------------------------------------------------------------------- #
# one instance per profile
# --------------------------------------------------------------------- #

def test_each_profile_is_its_own_gate(monkeypatch, policies, root_gate):
    configure(monkeypatch, {
        "ops": {"upstreams": ["toy"], "policy": str(policies / "gated.yaml")},
        "reads": {"upstreams": ["toy"], "policy": str(policies / "open.yaml")},
    })
    subs, _ = routed(root_gate)
    try:
        ops, reads = subs["ops"], subs["reads"]
        assert ops.gate.engine is not reads.gate.engine
        assert ops.gate.store is not reads.gate.store
        assert ops.gate.mcp is not reads.gate.mcp
        # ...and different policies, which is the whole point
        assert ops.gate.policy_version != reads.gate.policy_version
    finally:
        for name, sub in subs.items():
            if name != ROOT:
                sub.close()


def test_root_is_the_gate_already_built_never_a_second_one(monkeypatch,
                                                           root_gate):
    """Root carries /healthz, /readyz and /admin/*, and is what `set_engine`
    installed process-wide. Building it again would give one path two
    stores."""
    configure(monkeypatch, {})
    subs, _ = routed(root_gate)
    assert subs[ROOT].gate is root_gate
    assert subs[ROOT].path == "/"


def test_an_unconfigured_gate_has_exactly_one_profile(monkeypatch, root_gate):
    """The compatibility contract: with no profiles, Epic K changes nothing."""
    configure(monkeypatch, {})
    subs, _ = routed(root_gate)
    assert list(subs) == [ROOT]


def test_a_profile_binds_its_own_profile_without_parsing_a_url(monkeypatch,
                                                            policies,
                                                            root_gate):
    """An instance cannot be wrong about which profile it is — which is what
    retires the streamable-http/SSE path disagreement that once silently
    served the full surface."""
    configure(monkeypatch, {"ops": {"upstreams": ["toy"],
                                    "policy": str(policies / "gated.yaml")}})
    subs, _ = routed(root_gate)
    try:
        assert subs["ops"].gate.profile == "ops"
        assert subs[ROOT].gate.profile is None
    finally:
        subs["ops"].close()


# --------------------------------------------------------------------- #
# policy: omitted vs null vs a path
# --------------------------------------------------------------------- #

def test_an_omitted_policy_inherits_roots_source(monkeypatch, policies,
                                                 root_gate, tmp_path):
    """Adding a profile stays a surface-only change: its own instance and its
    own store, built from the same policy text."""
    monkeypatch.setenv("STRATIGATE_POLICY", str(policies / "gated.yaml"))
    configure(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    subs, _ = routed(root_gate)
    try:
        ops = subs["ops"]
        assert ops.gate.gated is True
        assert ops.gate.store is not root_gate.store
    finally:
        subs["ops"].close()


def test_policy_null_is_a_plain_proxy_for_that_profile_alone(monkeypatch,
                                                          policies, root_gate):
    """`null` must never inherit and never fall back — the profile is
    deliberately ungated, and binding "no engine" is what stops it reaching
    a sibling's rules or sessions."""
    configure(monkeypatch, {"open": {"upstreams": ["toy"], "policy": None}})
    subs, _ = routed(root_gate)
    try:
        assert subs["open"].gate.gated is False
        assert subs["open"].gate.engine is None
        # the binder binds NOTHING, rather than falling through to the global
        from build import _InstanceBinder
        binder = [m for m in subs["open"].gate.mcp.middleware
                  if isinstance(m, _InstanceBinder)][0]
        assert binder._bind_engine is True      # "explicitly no engine"
        assert binder._engine is None
    finally:
        subs["open"].close()


def test_omitted_and_null_are_not_the_same_state():
    """Collapsing them would make a typo silently ungate a path."""
    built = profiles._build({"a": {"upstreams": ["toy"]},
                             "b": {"upstreams": ["toy"], "policy": None}})
    assert built["a"].policy is profiles.INHERIT
    assert built["b"].policy is None


def test_a_policy_path_is_loaded_through_the_ordinary_loader(monkeypatch,
                                                             policies,
                                                             root_gate):
    """K adds no file semantics of its own — `includes:` and fragment
    directories already work, so a shared baseline across profiles is free."""
    configure(monkeypatch, {"ops": {"upstreams": ["toy"],
                                    "policy": str(policies / "gated.yaml")}})
    subs, _ = routed(root_gate)
    try:
        assert subs["ops"].gate.gated
        assert subs["ops"].gate.engine.policy.description == "strict profile"
    finally:
        subs["ops"].close()


# --------------------------------------------------------------------- #
# fail closed, per profile, and only that one
# --------------------------------------------------------------------- #

def test_a_broken_policy_refuses_its_own_path(monkeypatch, policies,
                                              root_gate):
    configure(monkeypatch, {"bad": {"upstreams": ["toy"],
                                    "policy": str(policies / "broken.yaml")}})
    subs, client = routed(root_gate)
    assert subs["bad"].healthy is False
    r = client.get("/bad/mcp")
    assert r.status_code == 503
    assert r.json()["code"] == "SUBGATEWAY_UNAVAILABLE"


@pytest.mark.parametrize("broken", ["policy", "missing policy", "token file"])
def test_a_broken_profile_does_not_say_why_to_whoever_asks(
        monkeypatch, policies, root_gate, tmp_path, broken):
    """Security review 2026-12-08, finding 27e. A broken profile has no login
    check, so its 503 answers anyone: it must not carry the load error, which
    quotes file paths and the policy. The operator's views still do."""
    entry = {"upstreams": ["toy"], "policy": str(policies / "broken.yaml")}
    if broken == "missing policy":
        entry["policy"] = str(tmp_path / "secret-place" / "gone.yaml")
    if broken == "token file":
        empty = tmp_path / "secret-place-token"
        empty.write_text("")
        entry = {"upstreams": ["toy"], "policy": None,
                 "auth_token_file": str(empty)}
    configure(monkeypatch, {"bad": entry})
    subs, client = routed(root_gate)
    why = subs["bad"].error
    assert subs["bad"].healthy is False and len(why) > 10
    for path in ("/bad/mcp", "/bad/anything"):
        r = client.get(path)
        assert r.status_code == 503
        body = r.json()
        assert set(body) == {"code", "message"}
        assert "sgctl profile status bad" in body["message"]
        text = r.text
        assert why not in text and str(tmp_path) not in text
        assert "secret-place" not in text and ".yaml" not in text
    # the operator is still told
    assert subs["bad"].status()["error"] == why


def test_a_missing_policy_file_refuses_rather_than_ungating(monkeypatch,
                                                            root_gate,
                                                            tmp_path):
    """The failure that matters most: a profile whose policy vanished must not
    quietly become a plain proxy."""
    configure(monkeypatch, {"bad": {"upstreams": ["toy"],
                                    "policy": str(tmp_path / "gone.yaml")}})
    subs, client = routed(root_gate)
    assert subs["bad"].healthy is False
    assert client.get("/bad/mcp").status_code == 503


def test_a_broken_profile_does_not_take_the_others_down(monkeypatch, policies,
                                                     root_gate, tmp_path):
    configure(monkeypatch, {
        "bad": {"upstreams": ["toy"], "policy": str(tmp_path / "gone.yaml")},
        "ops": {"upstreams": ["toy"], "policy": str(policies / "gated.yaml")},
    })
    subs, client = routed(root_gate)
    try:
        assert subs["bad"].healthy is False
        assert subs["ops"].healthy is True
        assert client.get("/bad/mcp").status_code == 503
        # ...and the healthy sibling is untouched: its own engine, its own
        # store, its own policy version, none of it disturbed by the failure
        # beside it.
        assert subs["ops"].gate.policy_version
        assert subs["ops"].gate.store is not subs["bad"].gate
    finally:
        subs["ops"].close()


def test_a_broken_profile_never_falls_through_to_root(monkeypatch, root_gate,
                                                   tmp_path):
    """503 ("this profile is broken") and 404 ("no such profile") are different
    operator problems, and NEITHER may be "here is the full surface"."""
    configure(monkeypatch, {"bad": {"upstreams": ["toy"],
                                    "policy": str(tmp_path / "gone.yaml")}})
    _, client = routed(root_gate)
    r = client.get("/bad/mcp")
    assert r.status_code == 503
    assert r.status_code != 200


# --------------------------------------------------------------------- #
# status
# --------------------------------------------------------------------- #

def test_status_reports_every_profile(monkeypatch, policies, root_gate,
                                   tmp_path):
    configure(monkeypatch, {
        "ops": {"upstreams": ["toy"], "policy": str(policies / "gated.yaml")},
        "bad": {"upstreams": ["toy"], "policy": str(tmp_path / "gone.yaml")},
    })
    subs, _ = routed(root_gate)
    try:
        rows = {r["name"]: r for r in router.status(subs)}
        assert rows[ROOT]["path"] == "/" and rows[ROOT]["healthy"]
        assert rows["ops"]["path"] == "/ops" and rows["ops"]["gated"]
        assert rows["bad"]["healthy"] is False and rows["bad"]["error"]
        # each healthy profile reports its OWN store and version
        assert rows["ops"]["store"] != rows[ROOT]["store"]
    finally:
        subs["ops"].close()


def test_status_carries_the_source_hash_and_follows_reloads(
        monkeypatch, policies, root_gate):
    """K9b-on-B2: the control plane confirms a ConfigMap delivery by
    comparing the sha256 it published with the sha256 of the bytes the profile
    actually loaded — so the status must carry that hash, and the version it
    reports must be the ENGINE's live one, not the value captured at build."""
    import hashlib
    configure(monkeypatch, {
        "ops": {"upstreams": ["toy"], "policy": str(policies / "gated.yaml")},
        "same": {"upstreams": ["toy"]},                     # inherits root's
    })
    subs, _ = routed(root_gate)
    try:
        # `build_all` publishes the profiles process-wide for watch/admin.
        assert set(router.SUBGATEWAYS) == {ROOT, "ops", "same"}
        rows = {r["name"]: r for r in router.status()}      # no arg = process
        expect = hashlib.sha256((policies / "gated.yaml").read_bytes()).hexdigest()
        assert rows["ops"]["source_sha256"] == expect
        assert rows["ops"]["policy_source"] == str(policies / "gated.yaml")
        assert rows["ops"]["inherits_root_policy"] is False
        assert rows["same"]["inherits_root_policy"] is True
        assert rows["ops"]["active_sessions"] == 0
        assert rows["ops"]["pending_approvals"] == 0

        before = rows["ops"]["policy_version"]
        subs["ops"].engine.set_policy(
            policy_mod.load_policy(policies / "open.yaml"), source="test")
        after = {r["name"]: r for r in router.status()}["ops"]["policy_version"]
        assert after != before
        assert after == subs["ops"].engine.policy_version_id
    finally:
        subs["ops"].close()
        subs["same"].close()


# --------------------------------------------------------------------- #
# K4 — credentials per profile. ⚠️ Found LIVE 2026-09-05: K2 built every profile
# with `auth=None`, so `/ops/mcp` answered without a token while `/mcp`
# demanded one. The first test here is the regression test for that.
# --------------------------------------------------------------------- #

INIT = {"protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "k4", "version": "0"}}


def _init(client, path, token=None):
    headers = {"content-type": "application/json",
               "accept": "application/json, text/event-stream"}
    if token:
        headers["authorization"] = f"Bearer {token}"
    return client.post(path, headers=headers, json={
        "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": INIT})


def _close(subs):
    for name, sub in subs.items():
        if name != ROOT:
            sub.close()


def test_profiles_inherit_the_gate_wide_credential_by_default(
        monkeypatch, policies, root_gate):
    """A profile is never built more open than the gate it belongs to."""
    monkeypatch.setenv("STRATIGATE_AUTH_TOKEN", "gate-secret")
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN_FILE", raising=False)
    configure(monkeypatch, {
        "ops": {"upstreams": ["toy"], "policy": str(policies / "gated.yaml")},
        "same": {"upstreams": ["toy"]},                     # inherits root
    })
    subs = router.build_all(root_gate)
    try:
        with TestClient(router.build_router(subs, "streamable-http")) as c:
            for path in ("/ops/mcp", "/same/mcp"):
                assert _init(c, path).status_code == 401, path
                assert _init(c, path, "nope").status_code == 401, path
                assert _init(c, path, "gate-secret").status_code == 200, path
        assert subs["ops"].status()["credential_scoped"] is False
    finally:
        _close(subs)


def test_a_scoped_profile_accepts_only_its_own_credential(
        monkeypatch, policies, root_gate):
    """The property `profiles.py`'s docstring said it did not have: a
    credential minted for `ops` cannot reach another profile, and the gate-wide
    credential does not open `ops` either — or "scoped" would mean nothing."""
    monkeypatch.setenv("STRATIGATE_AUTH_TOKEN", "gate-secret")
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN_FILE", raising=False)
    configure(monkeypatch, {
        "ops": {"upstreams": ["toy"], "policy": str(policies / "gated.yaml"),
                "auth_tokens": ["ops-only", "ops-rotating"]},
        "same": {"upstreams": ["toy"]},
    })
    subs = router.build_all(root_gate)
    try:
        with TestClient(router.build_router(subs, "streamable-http")) as c:
            assert _init(c, "/ops/mcp").status_code == 401
            assert _init(c, "/ops/mcp", "gate-secret").status_code == 401
            assert _init(c, "/ops/mcp", "ops-only").status_code == 200
            assert _init(c, "/ops/mcp", "ops-rotating").status_code == 200
            assert _init(c, "/same/mcp", "ops-only").status_code == 401
            assert _init(c, "/same/mcp", "gate-secret").status_code == 200
        assert subs["ops"].status()["credential_scoped"] is True
        assert subs["same"].status()["credential_scoped"] is False
    finally:
        _close(subs)


def test_a_profile_key_file_names_callers_and_is_reread(
        monkeypatch, policies, root_gate, tmp_path):
    """dev-note 0015, phase 1: a profile's key file is its membership list.
    Adding a line grants the role and deleting one revokes it, with no
    restart."""
    import os
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN_FILE", raising=False)
    members = tmp_path / "ops-keys"
    members.write_text("alice: key-a\n")
    configure(monkeypatch, {"ops": {"upstreams": ["toy"],
                                    "policy": str(policies / "gated.yaml"),
                                    "auth_token_file": str(members)}})
    subs = router.build_all(root_gate)
    try:
        with TestClient(router.build_router(subs, "streamable-http")) as c:
            assert _init(c, "/ops/mcp", "key-a").status_code == 200
            assert _init(c, "/ops/mcp", "key-b").status_code == 401
            fresh = tmp_path / "ops-keys.new"
            fresh.write_text("bob: key-b\n")
            os.replace(fresh, members)
            assert _init(c, "/ops/mcp", "key-a").status_code == 401     # revoked
            assert _init(c, "/ops/mcp", "key-b").status_code == 200     # granted
    finally:
        _close(subs)


def test_a_profile_credential_file_is_read_and_a_missing_one_breaks_the_profile(
        monkeypatch, policies, root_gate, tmp_path):
    """The k8s shape: one token per line in a mounted file. A file that is
    missing or empty leaves a BROKEN profile (503), never an open one."""
    monkeypatch.setenv("STRATIGATE_AUTH_TOKEN", "gate-secret")
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN_FILE", raising=False)
    secret = tmp_path / "ops-token"
    secret.write_text("from-file\n")
    empty = tmp_path / "empty"
    empty.write_text("\n")
    configure(monkeypatch, {
        "ops": {"upstreams": ["toy"], "policy": str(policies / "gated.yaml"),
                "auth_token_file": str(secret)},
        "gone": {"upstreams": ["toy"],
                 "auth_token_file": str(tmp_path / "nope")},
        "blank": {"upstreams": ["toy"], "auth_token_file": str(empty)},
    })
    subs = router.build_all(root_gate)
    try:
        assert subs["ops"].healthy
        assert not subs["gone"].healthy and "credential" in subs["gone"].error
        assert not subs["blank"].healthy and "no tokens" in subs["blank"].error
        with TestClient(router.build_router(subs, "streamable-http")) as c:
            assert _init(c, "/ops/mcp", "from-file").status_code == 200
            assert _init(c, "/ops/mcp", "gate-secret").status_code == 401
            assert c.get("/gone/mcp").status_code == 503
            assert _init(c, "/gone/mcp", "anything").status_code == 503
    finally:
        _close(subs)


def test_no_gate_credential_means_open_profiles_as_before(monkeypatch, policies,
                                                       root_gate):
    """Local dev: no STRATIGATE_AUTH_TOKEN anywhere = the gate runs open, and
    so do its profiles — unchanged behaviour, stated as a test so the default
    above is visibly "inherit", not "require"."""
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN_FILE", raising=False)
    configure(monkeypatch, {
        "ops": {"upstreams": ["toy"], "policy": str(policies / "gated.yaml")}})
    subs = router.build_all(root_gate)
    try:
        with TestClient(router.build_router(subs, "streamable-http")) as c:
            assert _init(c, "/ops/mcp").status_code == 200
    finally:
        _close(subs)


# --------------------------------------------------------------------- #
# K3 — selectors at construction: an out-of-profile tool is ABSENT from the
# profile's instance, not filtered out of it. `tests/test_profiles.py` remains
# the oracle for what the runtime filter produced; these assert the
# constructed surface matches it.
# --------------------------------------------------------------------- #

TAGGED = """
version: 1
description: tagged profile
tags:
  safe: ['toy__get_*', 'toy__list_*']
classification:
  default: open
"""


def _profile_view(subs, name):
    return subs[name].gate.view


@pytest.mark.asyncio
async def test_a_narrow_profile_contains_only_its_tools(monkeypatch, policies,
                                                     root_gate, toy_handle):
    """The dispatcher on a `tools:`-narrowed profile lists and resolves only
    the selected tools — the rest are not "hidden", they are not there."""
    from fastmcp import Client
    from fastmcp.exceptions import ToolError
    from conftest import unwrap
    configure(monkeypatch, {
        "reads": {"tools": ["toy__get_*"], "policy": str(policies / "open.yaml")},
        "whole": {"upstreams": ["toy"], "policy": str(policies / "open.yaml")},
        "none": {"tools": ["other__*"], "policy": str(policies / "open.yaml")},
    })
    subs = router.build_all(root_gate)
    try:
        reads, whole, none = (_profile_view(subs, n) for n in ("reads", "whole", "none"))
        # By construction: the handle a narrowed view hands out is a COPY
        # holding only the selected tools; the pool's handle is untouched.
        assert {t.name for h in reads.wrapped_handles() for t in h.tools} == {"get_status"}
        assert len({t.name for h in whole.wrapped_handles() for t in h.tools}) > 1
        assert len(toy_handle.tools) > 1
        # An upstream with no tool inside the surface is not in the view.
        # (The test fixture registers the toy handle without a boot probe,
        # so the probe-derived `known_names` is empty everywhere here — the
        # handles are the truth this test can see.)
        assert none.wrapped_handles() == [] and none.dispatcher_handles() == []
        assert [h.name for h in reads.wrapped_handles()] == ["toy"]
        assert not none.allows("toy__get_status")
        # ...and the same is what the profile's own tools answer.
        async with Client(subs["reads"].gate.mcp) as c:
            found = unwrap(await c.call_tool("find_tools", {"query": ""}))
            assert {f["name"] for f in found} == {"toy__get_status"}
            with pytest.raises(ToolError, match="Unknown tool"):
                await c.call_tool("call_tool", {"name": "toy__restart_service",
                                                "args": {"service": "db"}})
        async with Client(subs["none"].gate.mcp) as c:
            assert unwrap(await c.call_tool("find_tools", {"query": ""})) == []
        assert subs["reads"].status()["surface"]["narrowed"] is True
        assert subs["reads"].status()["surface"]["tools"] == 1
    finally:
        _close(subs)


def test_a_profiles_tags_resolve_against_its_own_policy_and_follow_its_reload(
        monkeypatch, root_gate, tmp_path, toy_handle):
    """K3's other half: `tags` expand against the PROFILE's policy, once, at
    build — and again when that policy reloads, as part of the reload."""
    import watch
    pfile = tmp_path / "tagged.yaml"
    pfile.write_text(TAGGED)
    configure(monkeypatch, {
        "tagged": {"tags": ["safe"], "policy": str(pfile)},
        "typo": {"tags": ["no_such_tag"], "policy": str(pfile)},
    })
    subs = router.build_all(root_gate)
    try:
        view = _profile_view(subs, "tagged")
        assert view.allows("toy__get_status") and view.allows("toy__list_alerts")
        assert not view.allows("toy__restart_service")
        # An unknown tag selects nothing — the profile has no surface at all.
        assert _profile_view(subs, "typo").known_names() == []

        state = {}
        watch.check_once(state)                          # baseline
        pfile.write_text(TAGGED.replace("'toy__get_*', 'toy__list_*'",
                                        "'toy__restart_*'"))
        assert watch.check_once(state) is True
        assert view.allows("toy__restart_service")
        assert not view.allows("toy__get_status")
        assert {t.name for h in view.wrapped_handles() for t in h.tools} == {"restart_service"}
    finally:
        _close(subs)


def test_a_profile_broken_at_boot_recovers_when_its_policy_is_fixed(
        monkeypatch, root_gate, tmp_path):
    """The profile kept as a 503 at boot is REBUILT in place when its file
    turns up / turns valid — no process restart — and serves from then on.
    The lifespan of the late-built app is entered on the server loop from
    the watcher's thread, which is what makes this work under a real
    streamable-http session manager."""
    import watch
    late = tmp_path / "late.yaml"
    configure(monkeypatch, {"late": {"upstreams": ["toy"], "policy": str(late)}})
    subs = router.build_all(root_gate)
    try:
        assert not subs["late"].healthy
        with TestClient(router.build_router(subs, "streamable-http")) as c:
            assert c.get("/late/mcp").status_code == 503
            state = {}
            watch.check_once(state)                      # baseline: missing
            late.write_text("version: 1\nclassification:\n  default: nonsense\n")
            assert watch.check_once(state) is False      # still broken: invalid
            assert not subs["late"].healthy
            assert c.get("/late/mcp").status_code == 503
            late.write_text(OPEN)
            assert watch.check_once(state) is True
            assert subs["late"].healthy and subs["late"].error == ""
            assert _init(c, "/late/mcp").status_code == 200
            assert subs["late"].status()["healthy"] is True
            assert subs["late"].status()["source_sha256"]
            # ...and from here on it reloads like any healthy profile.
            late.write_text(OPEN.replace("open profile", "edited"))
            assert watch.check_once(state) is True
            assert subs["late"].engine.policy.description == "edited"
    finally:
        _close(subs)


def test_root_and_plain_proxy_profiles_keep_the_full_or_selected_pool(
        monkeypatch, root_gate, toy_handle):
    """Root has no surface (the whole pool, as ever). A plain-proxy profile
    (`policy: null`) still gets its selectors — tags contribute nothing
    without a policy, exactly as the runtime filter behaved."""
    configure(monkeypatch, {
        "plain": {"upstreams": ["toy"], "tags": ["safe"], "policy": None},
    })
    subs = router.build_all(root_gate)
    try:
        assert upstreams.ROOT_VIEW.surface is None
        assert upstreams.ROOT_VIEW.allows("anything__at_all")
        view = _profile_view(subs, "plain")
        assert view.surface is not None
        assert view.allows("toy__delete_volume")          # whole upstream
        assert not view.allows("other__tool")
    finally:
        _close(subs)


# --------------------------------------------------------------------- #
# end to end, through the router, with the lifespans actually running
# --------------------------------------------------------------------- #

def _rpc(client, path, method, params=None, sid=None):
    headers = {"content-type": "application/json",
               "accept": "application/json, text/event-stream"}
    if sid:
        headers["mcp-session-id"] = sid
    return client.post(path, headers=headers, json={
        "jsonrpc": "2.0", "id": 1, "method": method,
        "params": params if params is not None else {}})


def test_each_profile_serves_its_own_policy_over_http(monkeypatch, policies,
                                                   root_gate):
    """The exit criterion, end to end: a tool `gated` on one path and `open`
    on another behaves accordingly on each, in one process.

    ⚠️ `with TestClient(...)` matters — the lifespan is what initialises each
    subgateway's streamable-http session manager. Before `_combined_lifespan`
    only root's ran, so every other profile failed at the first request with
    "task group is not initialized" while `/healthz` and `/` looked fine.
    """
    configure(monkeypatch, {
        "ops": {"upstreams": ["toy"], "policy": str(policies / "gated.yaml")},
        "reads": {"upstreams": ["toy"], "policy": str(policies / "open.yaml")},
    })
    subs = router.build_all(root_gate)
    try:
        with TestClient(router.build_router(subs, "streamable-http")) as client:
            for path in ("/ops/mcp", "/reads/mcp"):
                r = _rpc(client, path, "initialize", {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "k2", "version": "0"},
                })
                assert r.status_code == 200, (path, r.status_code, r.text)
                assert r.headers.get("mcp-session-id"), path
    finally:
        for name, sub in subs.items():
            if name != ROOT:
                sub.close()


def test_a_broken_profile_still_503s_while_its_neighbour_serves(monkeypatch,
                                                             policies,
                                                             root_gate,
                                                             tmp_path):
    configure(monkeypatch, {
        "bad": {"upstreams": ["toy"], "policy": str(tmp_path / "gone.yaml")},
        "ops": {"upstreams": ["toy"], "policy": str(policies / "gated.yaml")},
    })
    subs = router.build_all(root_gate)
    try:
        with TestClient(router.build_router(subs, "streamable-http")) as client:
            assert client.get("/bad/mcp").status_code == 503
            r = _rpc(client, "/ops/mcp", "initialize", {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "k2", "version": "0"}})
            assert r.status_code == 200
    finally:
        subs["ops"].close()
