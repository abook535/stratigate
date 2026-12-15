"""B2: the policy file-watcher — reload-from-disk on change, fail-closed."""

import pytest

from conftest import TEST_POLICY_YAML
import watch


@pytest.fixture
def watched_policy(engine, monkeypatch, tmp_path):
    pfile = tmp_path / "policy.yaml"
    pfile.write_text(TEST_POLICY_YAML)
    monkeypatch.setenv("STRATIGATE_POLICY", str(pfile))
    return pfile


def test_first_tick_baselines_without_reloading(watched_policy, engine):
    state = {}
    vid = engine.policy_version_id
    assert watch.check_once(state) is False
    assert engine.policy_version_id == vid


def test_change_reloads_into_new_pinned_version(watched_policy, engine):
    state = {}
    watch.check_once(state)                          # baseline
    old_vid = engine.policy_version_id
    sid = engine.gate.open_session("before edit", "r", engine.policy_version_id)["gate_session_id"]

    watched_policy.write_text(TEST_POLICY_YAML.replace(
        "description: test policy", "description: edited on disk"))
    assert watch.check_once(state) is True
    assert engine.policy_version_id != old_vid
    assert engine.policy.description == "edited on disk"
    # The in-flight session still gates through its pinned version.
    assert engine.gate.session(sid)["policy_version"] == old_vid


def test_unchanged_file_is_a_noop(watched_policy, engine):
    state = {}
    watch.check_once(state)
    assert watch.check_once(state) is False


def test_broken_file_keeps_running_policy(watched_policy, engine):
    state = {}
    watch.check_once(state)
    vid = engine.policy_version_id
    watched_policy.write_text("version: 1\nnot_a_section: {}\n")
    assert watch.check_once(state) is False
    assert engine.policy_version_id == vid
    # ...and a subsequent FIX is picked up (the bad signature was recorded).
    watched_policy.write_text(TEST_POLICY_YAML.replace(
        "description: test policy", "description: fixed"))
    assert watch.check_once(state) is True
    assert engine.policy.description == "fixed"


def test_the_admin_log_says_what_was_refused_and_what_replaced_what(
        watched_policy, engine, monkeypatch, tmp_path):
    """Same three facts as the control-plane path, from the file path: an
    explicit outcome, the reason for a refusal, and the fingerprint/sha of
    what was running so the change is an eyeball comparison."""
    import adminlog
    from router import source_sha256
    log = tmp_path / "admin.log"
    monkeypatch.setenv(adminlog.ADMIN_LOG_ENV, str(log))
    state = {}
    watch.check_once(state)
    running = engine.policy_version_id

    watched_policy.write_text("version: 1\nnot_a_section: {}\n")
    watch.check_once(state)
    refused = log.read_text().split(adminlog.BANNER)[-1]
    assert "policy.refused" in refused
    assert "outcome" in refused and "rejected" in refused
    assert "reason" in refused
    assert f"running_fingerprint  {running}" in refused

    watched_policy.write_text(TEST_POLICY_YAML.replace(
        "description: test policy", "description: edited"))
    watch.check_once(state)
    applied = log.read_text().split(adminlog.BANNER)[-1]
    assert "policy.applied" in applied
    assert "accepted" in applied
    assert f"previous_fingerprint  {running}" in applied
    assert f"content_sha256        {source_sha256(watched_policy)}" in applied


def test_watcher_off_without_env(monkeypatch):
    monkeypatch.delenv("STRATIGATE_POLICY_WATCH", raising=False)
    assert watch.start_watcher() is None
    monkeypatch.setenv("STRATIGATE_POLICY_WATCH", "not-a-number")
    assert watch.start_watcher() is None


# --------------------------------------------------------------------------- #
# Epic K (K2's deferred half, needed by K6): the watcher fans out per profile.
# --------------------------------------------------------------------------- #

import build
import router
import upstreams
from store import Store

OPEN = "version: 1\ndescription: open profile\nclassification:\n  default: open\n"


def _profile(name, source, *, inherits=False):
    """A built profile registered process-wide, the way `router.build_all`
    leaves it — constructed directly so the test controls its file."""
    import policy as policy_mod
    gate = build.build_gate(policy=policy_mod.load_policy(source),
                            store=Store(":memory:"),
                            upstreams=upstreams.ROOT_VIEW,
                            name=f"stratigate/{name}", profile=name)
    sub = router.Subgateway(name, f"/{name}", gate=gate, source=source,
                            inherits=inherits)
    router.SUBGATEWAYS[name] = sub
    return sub


def test_a_profiles_own_file_reloads_that_profile_alone(watched_policy, engine,
                                                  tmp_path):
    ops_file = tmp_path / "ops.yaml"
    ops_file.write_text(OPEN)
    ops = _profile("ops", ops_file)
    router.SUBGATEWAYS["root"] = router.Subgateway("root", "/", source=watched_policy)
    state = {}
    watch.check_once(state)                              # baseline everything
    root_vid, ops_vid, ops_sha = (engine.policy_version_id,
                                  ops.engine.policy_version_id,
                                  ops.source_sha256)

    ops_file.write_text(OPEN.replace("open profile", "edited profile"))
    assert watch.check_once(state) is True
    assert ops.engine.policy_version_id != ops_vid
    assert ops.engine.policy.description == "edited profile"
    assert ops.source_sha256 != ops_sha                  # the CP's ack signal
    assert engine.policy_version_id == root_vid          # root untouched


def test_a_root_edit_reaches_the_profiles_that_inherit_it(watched_policy, engine,
                                                       tmp_path):
    """K2 built an inheriting profile from root's text ONCE. An operator editing
    root expects every profile that said 'same as root' to follow — into its
    own engine, as its own pinned version."""
    same = _profile("same", watched_policy, inherits=True)
    own_file = tmp_path / "own.yaml"
    own_file.write_text(OPEN)
    own = _profile("own", own_file)
    state = {}
    watch.check_once(state)
    same_vid, own_vid = same.engine.policy_version_id, own.engine.policy_version_id

    watched_policy.write_text(TEST_POLICY_YAML.replace(
        "description: test policy", "description: root edited"))
    assert watch.check_once(state) is True
    assert engine.policy.description == "root edited"
    assert same.engine.policy.description == "root edited"
    assert same.engine.policy_version_id != same_vid
    assert own.engine.policy_version_id == own_vid       # its own file: untouched


def test_a_broken_profile_file_keeps_that_profile_running(watched_policy, engine,
                                                    tmp_path):
    ops_file = tmp_path / "ops.yaml"
    ops_file.write_text(OPEN)
    ops = _profile("ops", ops_file)
    state = {}
    watch.check_once(state)
    vid = ops.engine.policy_version_id
    ops_file.write_text("version: 1\nclassification:\n  default: nonsense\n")
    assert watch.check_once(state) is False
    assert ops.engine.policy_version_id == vid
    # "Delivered but refused" is reported, so the control plane can tell it
    # from "not delivered yet" — both leave the old sha256 in place.
    assert ops.reload_error and ops.status()["reload_error"]
    ops_file.write_text(OPEN.replace("open profile", "fixed"))
    assert watch.check_once(state) is True
    assert ops.engine.policy.description == "fixed"
    assert ops.reload_error == "" and ops.status()["reload_error"] is None


def test_watcher_starts_for_a_profile_file_when_root_is_a_plain_proxy(
        monkeypatch, tmp_path):
    """STRATIGATE_POLICY="" (root ungated) plus a gated profile is a real shape;
    the watcher must not decline to start just because root has no file."""
    monkeypatch.setenv("STRATIGATE_POLICY", "")
    monkeypatch.setenv("STRATIGATE_POLICY_WATCH", "3600")
    ops_file = tmp_path / "ops.yaml"
    ops_file.write_text(OPEN)
    _profile("ops", ops_file)
    thread = watch.start_watcher()
    assert thread is not None and thread.daemon


# ------------------------------------------------- M5: one writer per engine ----

def test_the_watcher_refuses_to_run_alongside_the_pull_channel(
        monkeypatch, tmp_path, capsys):
    """M5 closes I4's coexistence hole IN CODE rather than by convention.

    Two writers on one engine is the race I4 left open: the file-watcher and
    the control-plane puller both calling `set_policy`, with no rule about
    which wins. Enrolment wins because it is the channel that can be ACKED —
    the control plane learns what landed; a file swap is invisible to it.
    """
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text("version: 1\nclassification:\n  default: open\n")
    monkeypatch.setenv("STRATIGATE_POLICY", str(policy_file))
    monkeypatch.setenv("STRATIGATE_POLICY_WATCH", "1")
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.test")

    assert watch.start_watcher() is None
    err = capsys.readouterr().err
    assert "DISABLED" in err and "one writer" in err


def test_the_watcher_still_runs_for_a_gate_with_no_control_plane(
        monkeypatch, tmp_path):
    """Local development keeps editing policy on disk — the rule is about
    coexistence, not about deleting the file path."""
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text("version: 1\nclassification:\n  default: open\n")
    monkeypatch.setenv("STRATIGATE_POLICY", str(policy_file))
    monkeypatch.setenv("STRATIGATE_POLICY_WATCH", "1")
    monkeypatch.delenv("STRATIGATE_CP_URL", raising=False)

    thread = watch.start_watcher()
    assert thread is not None and thread.daemon
