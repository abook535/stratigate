"""Per-profile health, and the heartbeat that carries it (ROADMAP M1).

Two axes, deliberately separate:

  DELIVERY  which document this profile holds (version + content hash)
  HEALTH    whether the profile is serving at all

They are independent, and the tests below pin that independence: a profile two
versions behind can be perfectly healthy, and a profile holding exactly the
published bytes can be degraded. Collapsing them into one field is the bug
this item exists to prevent.

The other thing pinned here is that there is ONE derivation. `/admin/status`
(the probe the control plane makes when it can reach a gate) and the heartbeat
(what the gate reports when nobody can) must never describe the same profile
differently, so both read `Subgateway.health()`.
"""

import pytest

import build
import enrollment
import router
import upstreams
from store import Store


@pytest.fixture
def profile(engine):
    """A built, healthy profile with its own engine and store."""
    gate = build.build_gate(policy=engine.policy, store=Store(":memory:"),
                            upstreams=upstreams.ROOT_VIEW,
                            name="stratigate/ops", profile="ops")
    sub = router.Subgateway("ops", "/ops", gate=gate)
    router.SUBGATEWAYS["ops"] = sub
    yield sub
    gate.close()


# ----------------------------------------------------------- the states ----

def test_a_built_profile_is_serving(profile):
    assert profile.health() == (router.SERVING, "")


def test_a_profile_that_failed_to_build_is_down():
    """A load or lint failure at boot is kept AS a subgateway rather than
    dropped, so it must report `down` — not be absent, which would read as
    "no such profile" and send an operator looking in the wrong place."""
    broken = router.Subgateway("ops", "/ops", error="policy.ops.yaml: no steps")
    state, reason = broken.health()
    assert state == router.DOWN
    assert "no steps" in reason


def test_a_down_profile_still_says_down_with_no_error_text():
    broken = router.Subgateway("ops", "/ops")
    assert broken.health() == (router.DOWN, "profile failed to build")


def test_a_refused_policy_is_degraded_not_down(profile):
    """THE case this vocabulary exists for. The control plane published, the
    profile refused the document, and the PREVIOUS policy is still in force — so
    the profile is emphatically not down, it is gating on something other than
    what was published. Those need different responses from the operator who
    just hit Publish."""
    profile.reload_error = "policy.ops.yaml: pattern 'x' has no steps"
    state, reason = profile.health()
    assert state == router.DEGRADED
    assert "refused" in reason and "no steps" in reason
    # And it is still serving traffic through its previous policy.
    assert profile.healthy and profile.engine is not None


def test_a_wedged_store_is_degraded(profile, monkeypatch):
    def boom(*a, **kw):
        raise RuntimeError("database is locked")

    monkeypatch.setattr(profile.engine.store, "probe", boom)
    state, reason = profile.health()
    assert state == router.DEGRADED
    assert "store unavailable" in reason and "RuntimeError" in reason


def test_a_refused_policy_outranks_a_wedged_store_in_the_reason(profile,
                                                                monkeypatch):
    """Both are `degraded`; the reason names the one somebody just caused."""
    monkeypatch.setattr(profile.engine.store, "probe",
                        lambda *a, **kw: (_ for _ in ()).throw(RuntimeError()))
    profile.reload_error = "bad document"
    assert profile.health() == (router.DEGRADED,
                             "published policy refused: bad document")


# --------------------------------------------- one derivation, two readers ----

def test_the_probe_and_the_heartbeat_cannot_disagree(profile):
    """`/admin/status` and the beat read the SAME derivation. If this ever
    needs two implementations, the control plane can be told a profile is
    serving by one channel and degraded by the other."""
    profile.reload_error = "bad document"
    status = profile.status()
    assert (status["state"], status["reason"]) == profile.health()


def test_status_probes_the_store_once(profile, monkeypatch):
    """`status()` already reads the store for its session and approval counts;
    health must reuse that answer rather than hitting a wedged store twice."""
    calls = []
    real = profile.engine.store.probe
    monkeypatch.setattr(profile.engine.store, "probe",
                        lambda *a, **kw: (calls.append(1), real(*a, **kw))[1])
    profile.status()
    # Exactly one: `list_sessions` reaches the store, and health is handed
    # that answer. Two would mean health re-probed behind status's back.
    assert len(calls) == 1


# ------------------------------------------------------- the profile report ----

def test_the_report_covers_every_served_profile_including_root(profile):
    """Every profile this process SERVES is reported, root included and in one
    uniform shape — not just the ones that have pulled something."""
    state = enrollment.PullState("inst-1")
    router.SUBGATEWAYS["root"] = router.Subgateway("root", "/", gate=profile.gate)
    state.active_version = "1.2.0"
    state.active_hash = "deadbeef"

    report = {e["profile"]: e for e in state.profile_report()}

    assert set(report) == {"root", "ops"}
    assert report["root"]["active_version"] == "1.2.0"
    assert report["root"]["content_sha256"] == "deadbeef"
    assert report["root"]["state"] == router.SERVING
    # `ops` has had nothing published to it — still reported, so the control
    # plane can tell "serving, nothing published" from "not deployed here".
    assert report["ops"]["active_version"] == ""
    assert report["ops"]["state"] == router.SERVING


def test_the_report_carries_health_beside_delivery(profile):
    """The independence claim, stated as a test: a profile holding a known
    version can be degraded, and the report says both things at once."""
    state = enrollment.PullState("inst-1")
    state.profiles["ops"] = {"active_version": "1.0.0", "active_hash": "abc123",
                          "policy_version": "pv-1"}
    profile.reload_error = "pattern 'x' has no steps"

    entry = state.profile_report()[0]

    assert entry["active_version"] == "1.0.0"      # delivery: what it holds
    assert entry["content_sha256"] == "abc123"
    assert entry["state"] == router.DEGRADED       # health: how it is doing
    assert "refused" in entry["reason"]


def test_a_profile_that_failed_to_build_is_reported_down(engine):
    state = enrollment.PullState("inst-1")
    router.SUBGATEWAYS["ops"] = router.Subgateway("ops", "/ops", error="boom")
    entry = {e["profile"]: e for e in state.profile_report()}["ops"]
    assert entry["state"] == router.DOWN and "boom" in entry["reason"]


def test_single_app_mode_reports_root_from_the_engine(engine):
    """No profiles configured: root is the process's own engine, and it still
    gets exactly one uniform entry."""
    state = enrollment.PullState("inst-1")
    state.active_version = "1.0.0"
    report = state.profile_report()
    assert [e["profile"] for e in report] == ["root"]
    assert report[0]["state"] == router.SERVING
    assert report[0]["active_version"] == "1.0.0"


def test_pull_mode_with_nothing_applied_reports_root_down():
    """The fail-open hole I4 closed, reported rather than merely refused: a
    pull-mode gate with no policy yet is serving nothing, and must not read
    as healthy just because the process is up."""
    assert router.engine_health(None, pull_configured=True) == (
        router.DOWN, "pull mode configured, no policy applied yet")


def test_a_deliberate_plain_proxy_is_not_down():
    """No engine AND no pull configured is an operator's decision to run
    open, not a failure — `/readyz` says the same."""
    assert router.engine_health(None, pull_configured=False) == (
        router.SERVING, "")
