"""Where the gateway finds its default policy file and keeps its state.

Replaces test_policy_cache.py. There used to be one "pull cache": the last
policy a control plane gave ROOT, read back at boot. Root holds no policy now;
what is kept is one saved policy per PROFILE, under the state directory, with
a record of who published it (policyfiles.py). How a managed gateway boots on
those is in test_profile_pull.py.
"""

import json
import os
import stat

import pytest

import policyfiles
from cpclient import content_sha256

BODY = "version: 1\nclassification:\n  default: gated\n"
WHO = {"control_plane": "https://cp.test", "gate_id": "gt-abc"}


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("STRATIGATE_STATE_DIR", str(tmp_path / "state"))
    return tmp_path / "state"


def save(profile="ops", body=BODY, version="1.0.0", **who) -> bool:
    return policyfiles.save_policy(profile, body, version=version,
                                   content_sha256=content_sha256(body),
                                   **{**WHO, **who})


# ------------------------------------------------------ the state directory ----

def test_the_state_directory_is_the_one_named(monkeypatch, tmp_path):
    monkeypatch.setenv("STRATIGATE_STATE_DIR", str(tmp_path / "s"))
    monkeypatch.setenv("STRATIGATE_POLICY_CACHE", str(tmp_path / "old" / "c.yaml"))
    assert policyfiles.state_dir() == tmp_path / "s"


def test_the_older_cache_variable_still_says_where(monkeypatch, tmp_path):
    """The operator's manifests name the gate's volume (or the pod's /tmp)
    with STRATIGATE_POLICY_CACHE. Its directory is the state directory."""
    monkeypatch.delenv("STRATIGATE_STATE_DIR", raising=False)
    monkeypatch.setenv("STRATIGATE_POLICY_CACHE",
                       str(tmp_path / "vol" / ".policy-pull-cache.yaml"))
    assert policyfiles.state_dir() == tmp_path / "vol"


def test_with_nothing_set_it_is_the_images_volume_or_beside_the_code(
        monkeypatch, tmp_path):
    monkeypatch.delenv("STRATIGATE_STATE_DIR", raising=False)
    monkeypatch.delenv("STRATIGATE_POLICY_CACHE", raising=False)
    monkeypatch.setattr(policyfiles, "_IMAGE_STATE", tmp_path / "absent")
    assert policyfiles.state_dir() == policyfiles._HERE
    volume = tmp_path / "volume"
    volume.mkdir()
    monkeypatch.setattr(policyfiles, "_IMAGE_STATE", volume)
    assert policyfiles.state_dir() == volume


def test_the_identity_and_the_admin_log_live_there_too(state, monkeypatch):
    import adminlog
    import enrollment
    monkeypatch.delenv(enrollment.IDENTITY_ENV, raising=False)
    monkeypatch.delenv(adminlog.ADMIN_LOG_ENV, raising=False)
    assert enrollment.identity_path() == state / ".gate-identity.json"
    assert adminlog.log_path() == state / "admin.log"


# -------------------------------------------------------- saving and loading ----

def test_a_saved_policy_comes_back_with_what_was_recorded(state):
    assert save() is True
    got = policyfiles.load_saved("ops", **WHO)
    assert got["path"] == state / "policies" / "ops.yaml"
    assert got["body"] == BODY and got["version"] == "1.0.0"
    assert got["content_sha256"] == content_sha256(BODY)


def test_each_profile_has_its_own(state):
    save("ops", BODY)
    other = BODY.replace("gated", "open")
    save("reads", other, version="2.0.0")
    assert policyfiles.load_saved("ops", **WHO)["body"] == BODY
    assert policyfiles.load_saved("reads", **WHO)["version"] == "2.0.0"
    assert policyfiles.load_saved("never", **WHO) is None


def test_what_is_saved_is_private(state):
    """A policy can carry credentials for the outside calls it makes."""
    save()
    folder = state / "policies"
    assert stat.S_IMODE(os.stat(folder).st_mode) == 0o700
    for name in ("ops.yaml", "index.json"):
        assert stat.S_IMODE(os.stat(folder / name).st_mode) == 0o600
    # Nothing is left behind by the write-then-rename.
    assert sorted(p.name for p in folder.iterdir()) == ["index.json", "ops.yaml"]


def test_a_save_that_cannot_be_written_does_not_raise(monkeypatch, tmp_path,
                                                      capsys):
    blocker = tmp_path / "a-file"
    blocker.write_text("not a directory")
    monkeypatch.setenv("STRATIGATE_STATE_DIR", str(blocker))
    assert save() is False
    assert "could not save" in capsys.readouterr().err


def test_it_is_only_used_by_the_gateway_it_was_published_to(state):
    save()
    assert policyfiles.load_saved("ops", control_plane="http://other",
                                  gate_id="gt-abc") is None
    assert policyfiles.load_saved("ops", control_plane="https://cp.test",
                                  gate_id="gt-other") is None
    # Not knowing who you are is not a match either.
    assert policyfiles.load_saved("ops", control_plane="https://cp.test",
                                  gate_id="") is None


def test_a_file_changed_since_it_was_saved_is_not_used(state):
    save()
    (state / "policies" / "ops.yaml").write_text(BODY + "# edited\n")
    assert policyfiles.load_saved("ops", **WHO) is None


def test_a_damaged_index_is_nothing_saved(state):
    save()
    (state / "policies" / "index.json").write_text("{ not json")
    assert policyfiles.load_saved("ops", **WHO) is None
    # ...and the next save starts a clean one.
    assert save() is True
    assert policyfiles.load_saved("ops", **WHO) is not None


def test_a_new_publisher_drops_what_the_last_one_saved(state):
    """The volume is now another gateway's: the first save under the new
    identity forgets every entry the previous one made."""
    save("ops")
    save("reads")
    save("ops", gate_id="gt-new")
    index = json.loads((state / "policies" / "index.json").read_text())
    assert index["gate_id"] == "gt-new" and list(index["profiles"]) == ["ops"]
    assert policyfiles.load_saved("reads", control_plane="https://cp.test",
                                  gate_id="gt-new") is None


@pytest.mark.parametrize("name", ["", "../escape", "a/b", ".hidden"])
def test_a_profile_name_cannot_point_outside_the_directory(state, name):
    with pytest.raises(ValueError):
        policyfiles.saved_policy_path(name)
    assert policyfiles.load_saved(name, **WHO) is None
    assert save(name) is False


# ------------------------------------------------- the default policy file ----

def test_an_explicit_policy_file_is_the_default(monkeypatch, tmp_path):
    real = tmp_path / "policy.yaml"
    real.write_text(BODY)
    monkeypatch.setenv("STRATIGATE_POLICY", str(real))
    assert policyfiles.policy_path() == real


def test_an_explicit_empty_policy_means_none(monkeypatch):
    monkeypatch.setenv("STRATIGATE_POLICY", "")
    assert policyfiles.policy_path() is None


def test_a_managed_gateway_has_no_default_file(monkeypatch, tmp_path, state):
    """Pointed at a control plane, the only policy a profile runs is one the
    control plane gave it. Nothing beside the module is searched (an image
    could ship a file there), and what was saved is a PROFILE's, found by
    `load_saved`, never returned here."""
    monkeypatch.delenv("STRATIGATE_POLICY", raising=False)
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.test")
    monkeypatch.setattr(policyfiles, "_HERE", tmp_path)
    (tmp_path / "policy.yaml").write_text(BODY)
    save()
    assert policyfiles.policy_path() is None


def test_an_unmanaged_gateway_finds_the_file_beside_the_module(monkeypatch,
                                                               tmp_path):
    monkeypatch.delenv("STRATIGATE_POLICY", raising=False)
    monkeypatch.delenv("STRATIGATE_CP_URL", raising=False)
    monkeypatch.setattr(policyfiles, "_HERE", tmp_path)
    assert policyfiles.policy_path() is None
    (tmp_path / "policy.yaml").write_text(BODY)
    assert policyfiles.policy_path() == tmp_path / "policy.yaml"
