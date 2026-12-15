"""A managed gateway boots on what it saved, and does not wait to be told.

The shape being pinned (decided 2026-12-08): a gateway pointed at a control
plane saves each profile's policy when it is applied, under the state
directory, which is meant to be a volume. After a restart it builds each
profile from its saved policy and starts serving; the control plane is asked
for anything newer afterwards, in the background. A profile with nothing saved
has no policy and refuses on its own path until its first one arrives, and is
then built in place.
"""

import os
import stat
import threading
import time

import httpx
import pytest
from starlette.testclient import TestClient

import enrollment
import policy as policy_mod
import profiles
import router
from app import ROOT
from cpclient import ControlPlaneClient, content_sha256
from test_cppull import BROKEN, GOOD, FakeCP

CP = "https://cp.test"
GATE = "gt-abc"


@pytest.fixture
def managed(monkeypatch, tmp_path):
    """A gateway that knows who it is and which control plane it answers to,
    with an empty state directory. Returns that directory."""
    state = tmp_path / "state"
    monkeypatch.setenv("STRATIGATE_CP_URL", CP)
    monkeypatch.setenv(enrollment.GATE_ID_ENV, GATE)
    monkeypatch.setenv(enrollment.ENROLL_TOKEN_ENV, "sge_ok")
    monkeypatch.setenv("STRATIGATE_STATE_DIR", str(state))
    monkeypatch.delenv("STRATIGATE_POLICY", raising=False)
    monkeypatch.delenv("STRATIGATE_IDENTITY_FILE", raising=False)
    monkeypatch.setenv("STRATIGATE_STORE", "memory")
    return state


@pytest.fixture
def cp():
    return FakeCP()


def client_for(cp) -> ControlPlaneClient:
    return ControlPlaneClient(CP, GATE, transport=cp.transport())


def boot(monkeypatch, config: dict) -> dict:
    """What server.py does to the profiles at start: build them all."""
    monkeypatch.setattr(profiles, "PROFILES", profiles._build(config))
    return router.build_all(ROOT)


def shut(subs) -> None:
    for name, sub in subs.items():
        if name != "root":
            sub.close()
    router.SUBGATEWAYS.clear()


def no_network(request):
    raise AssertionError(f"boot talked to the control plane: {request.url}")


# --------------------------------------------------------------- first boot ----

def test_a_profile_with_nothing_saved_waits_and_refuses(managed, monkeypatch):
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        sub = subs["ops"]
        assert not sub.healthy and sub.error == router.WAITING
        with TestClient(router.build_router(subs, "streamable-http")) as c:
            # Its own path refuses; it is not served by root and not open.
            assert c.get("/ops/mcp").status_code == 503
            ready = c.get("/readyz")
            assert ready.status_code == 503
            assert "no profile has a policy" in ready.json()["reason"]
            assert c.get("/healthz").status_code == 200
    finally:
        shut(subs)


def test_its_first_policy_builds_it_in_place_and_is_saved(managed, monkeypatch,
                                                          cp):
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        state = enrollment.PullState("inst-1")
        cp.publish(GOOD, "1.0.0")
        assert enrollment.check_once(client_for(cp), state) == "applied"

        sub = subs["ops"]
        assert sub.healthy and sub.error == ""
        assert sub.engine.policy.patterns[0].name == "pulled-pattern"
        assert cp.acks[-1]["status"] == "applied"
        assert cp.acks[-1]["profile"] == "ops"
        assert cp.acks[-1]["policy_version"] == sub.policy_version

        saved = policy_mod.saved_policy_path("ops")
        assert saved == managed / "policies" / "ops.yaml"
        assert saved.read_text() == GOOD
        # A policy can carry credentials for outside calls: nobody else reads it.
        for path in (saved, saved.parent / "index.json"):
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert enrollment.check_once(client_for(cp), state) == "unchanged"
    finally:
        shut(subs)


def test_a_first_policy_that_does_not_lint_leaves_it_waiting(managed,
                                                             monkeypatch, cp):
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        state = enrollment.PullState("inst-1")
        cp.publish(BROKEN, "1.0.0")
        assert enrollment.check_once(client_for(cp), state) == "lint_failed"
        assert not subs["ops"].healthy
        assert not policy_mod.saved_policy_path("ops").exists()
        assert cp.acks[-1]["phase"] == "lint"
    finally:
        shut(subs)


# ------------------------------------------------------------- the restart ----

@pytest.fixture
def saved(managed, monkeypatch, cp):
    """A gateway that ran once, was given a policy for `ops`, and stopped."""
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    cp.publish(GOOD, "1.0.0")
    assert enrollment.check_once(client_for(cp),
                                 enrollment.PullState("inst-0")) == "applied"
    shut(subs)
    return managed


def test_after_a_restart_it_serves_from_what_it_saved(saved, monkeypatch, cp):
    """The control plane is not asked anything to get here."""
    monkeypatch.setattr(enrollment.cpclient.httpx, "Client",
                        lambda *a, **kw: (_ for _ in ()).throw(
                            AssertionError("boot talked to the control plane")))
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        sub = subs["ops"]
        assert sub.healthy
        assert sub.source == saved / "policies" / "ops.yaml"
        assert sub.engine.policy.patterns[0].name == "pulled-pattern"
        with TestClient(router.build_router(subs, "streamable-http")) as c:
            assert c.get("/readyz").json() == {"status": "ok", "gated": True}
    finally:
        shut(subs)


def test_the_first_tick_after_a_restart_reports_what_is_running(
        saved, monkeypatch, cp):
    """Primed from the saved policy: the heartbeat names the version the
    profile already runs, and nothing is fetched or applied again."""
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        state = enrollment.PullState("inst-1")
        enrollment.prime(state)
        before = subs["ops"].policy_version
        acks = len(cp.acks)
        assert enrollment.check_once(client_for(cp), state) == "unchanged"
        row = {p["profile"]: p for p in cp.heartbeats[-1]["profiles"]}["ops"]
        assert row["active_version"] == "1.0.0"
        assert row["content_sha256"] == content_sha256(GOOD)
        assert subs["ops"].policy_version == before and len(cp.acks) == acks
    finally:
        shut(subs)


def test_something_newer_is_applied_and_replaces_what_was_saved(
        saved, monkeypatch, cp):
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        state = enrollment.PullState("inst-1")
        enrollment.prime(state)
        newer = GOOD.replace("pulled-pattern", "newer-pattern")
        cp.publish(newer, "1.1.0")
        assert enrollment.check_once(client_for(cp), state) == "applied"
        assert subs["ops"].engine.policy.patterns[0].name == "newer-pattern"
        assert policy_mod.saved_policy_path("ops").read_text() == newer
    finally:
        shut(subs)


def test_a_bad_publish_does_not_touch_what_was_saved(saved, monkeypatch, cp):
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        state = enrollment.PullState("inst-1")
        enrollment.prime(state)
        cp.publish(BROKEN, "1.1.0")
        assert enrollment.check_once(client_for(cp), state) == "lint_failed"
        assert policy_mod.saved_policy_path("ops").read_text() == GOOD
        assert subs["ops"].engine.policy.patterns[0].name == "pulled-pattern"
    finally:
        shut(subs)


# ------------------------------------- what a saved policy is trusted for ----

def test_a_policy_saved_for_another_control_plane_is_not_used(
        saved, monkeypatch):
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://another-cp.test")
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        assert not subs["ops"].healthy and subs["ops"].error == router.WAITING
    finally:
        shut(subs)


def test_a_policy_saved_for_another_gate_is_not_used(saved, monkeypatch):
    """A volume that came from a different gateway."""
    monkeypatch.setenv(enrollment.GATE_ID_ENV, "gt-someone-else")
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        assert not subs["ops"].healthy and subs["ops"].error == router.WAITING
    finally:
        shut(subs)


def test_a_saved_policy_that_was_changed_on_disk_is_not_used(saved,
                                                             monkeypatch):
    path = policy_mod.saved_policy_path("ops")
    path.write_text(GOOD.replace("default: gated", "default: open"))
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        assert not subs["ops"].healthy and subs["ops"].error == router.WAITING
    finally:
        shut(subs)


def test_a_gateway_that_never_joined_uses_nothing_saved(saved, monkeypatch):
    """No gate id from the environment and no identity file: it cannot say
    whose the saved policies are, so it treats them as nobody's."""
    monkeypatch.delenv(enrollment.GATE_ID_ENV, raising=False)
    assert enrollment.known_identity() is None
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        assert not subs["ops"].healthy
    finally:
        shut(subs)


# ------------------------------------------------- profiles beside each other ----

def test_one_waiting_profile_does_not_take_the_others_down(saved, monkeypatch,
                                                           cp):
    """`ops` has a saved policy; `new` was added since and has none. The
    gateway is ready and `ops` serves; `new` refuses on its own path."""
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]},
                              "new": {"upstreams": ["toy"]}})
    try:
        assert subs["ops"].healthy and not subs["new"].healthy
        with TestClient(router.build_router(subs, "streamable-http")) as c:
            assert c.get("/readyz").status_code == 200
            assert c.get("/new/mcp").status_code == 503
    finally:
        shut(subs)


def test_a_configured_file_is_where_a_managed_profile_starts(managed,
                                                             monkeypatch, cp,
                                                             tmp_path):
    """A profile that names a policy file starts from it, and what the control
    plane then gives it is what it boots on from there on."""
    start = tmp_path / "start.yaml"
    start.write_text(GOOD.replace("pulled-pattern", "local-pattern"))
    config = {"ops": {"upstreams": ["toy"], "policy": str(start)}}
    subs = boot(monkeypatch, config)
    assert subs["ops"].engine.policy.patterns[0].name == "local-pattern"
    cp.publish(GOOD, "1.0.0")
    assert enrollment.check_once(client_for(cp),
                                 enrollment.PullState("i")) == "applied"
    shut(subs)

    subs = boot(monkeypatch, config)
    try:
        assert subs["ops"].engine.policy.patterns[0].name == "pulled-pattern"
        assert subs["ops"].source == managed / "policies" / "ops.yaml"
    finally:
        shut(subs)


def test_a_profile_told_to_have_no_policy_is_never_given_one(managed,
                                                             monkeypatch, cp):
    subs = boot(monkeypatch, {"open": {"upstreams": ["toy"], "policy": None}})
    try:
        state = enrollment.PullState("inst-1")
        cp.publish(GOOD, "1.0.0", profile="open")
        enrollment.check_once(client_for(cp), state)
        assert state.profile_outcomes == {"open": "plain_proxy"}
        assert subs["open"].healthy and subs["open"].engine is None
        assert not policy_mod.saved_policy_path("open").exists()
    finally:
        shut(subs)


# ------------------------------------------------------ boot does not wait ----

def test_starting_the_pull_does_not_wait_for_the_control_plane(
        managed, monkeypatch):
    """A gateway with no identity has to JOIN, which is a call to the control
    plane. That call is made on the pull thread, never by whoever starts it:
    here the control plane never answers, and start_puller still returns."""
    monkeypatch.delenv(enrollment.GATE_ID_ENV, raising=False)
    monkeypatch.delenv(enrollment.ENROLL_TOKEN_ENV, raising=False)
    monkeypatch.setenv(enrollment.JOIN_TOKEN_ENV, "sgj_join")
    monkeypatch.setenv("STRATIGATE_CP_POLL", "3600")
    called, release = threading.Event(), threading.Event()

    def hang(request):
        called.set()
        release.wait(timeout=10)
        raise httpx.ConnectError("control plane never answered")

    started = time.perf_counter()
    thread = enrollment.start_puller(transport=httpx.MockTransport(hang))
    took = time.perf_counter() - started
    try:
        assert thread is not None and took < 1.0
        assert called.wait(timeout=5)        # the join IS attempted, off-thread
        assert thread.is_alive()
    finally:
        release.set()


def test_an_unmanaged_gateway_is_untouched(monkeypatch, tmp_path):
    """No control plane: a profile with no policy of its own uses the
    gateway's default policy file, as it always has."""
    monkeypatch.delenv("STRATIGATE_CP_URL", raising=False)
    default = tmp_path / "policy.yaml"
    default.write_text(GOOD)
    monkeypatch.setenv("STRATIGATE_POLICY", str(default))
    monkeypatch.setenv("STRATIGATE_STORE", "memory")
    subs = boot(monkeypatch, {"ops": {"upstreams": ["toy"]}})
    try:
        assert subs["ops"].source == default and subs["ops"].healthy
        assert enrollment.start_puller() is None
    finally:
        shut(subs)
