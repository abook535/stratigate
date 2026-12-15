"""Epic N / N4: control-plane connectivity status."""

from __future__ import annotations

import enrollment
from starlette.testclient import TestClient

import ctl
from sgctl import client as api


def test_status_unconfigured(monkeypatch):
    monkeypatch.delenv("STRATIGATE_CP_URL", raising=False)
    out = enrollment.status()
    assert out["configured"] is False
    assert out["enrolled"] is False
    assert "message" in out


def test_status_configured_without_puller(monkeypatch):
    monkeypatch.setenv("STRATIGATE_CP_URL", "http://127.0.0.1:18105")
    monkeypatch.delenv("STRATIGATE_GATE_ID", raising=False)
    monkeypatch.delenv("STRATIGATE_ENROLL_TOKEN", raising=False)
    monkeypatch.delenv("STRATIGATE_ENROLL_TOKEN_FILE", raising=False)
    monkeypatch.setattr(enrollment, "load_identity", lambda: {})
    with enrollment._lock:
        enrollment._runtime.update({
            "puller_running": False, "instance_id": "", "registered": False,
            "last_tick_at": None, "last_outcome": None, "last_error": "",
            "cp_base": "", "gate_id": "", "state": None,
        })
    out = enrollment.status()
    assert out["configured"] is True
    assert out["control_plane"] == "http://127.0.0.1:18105"
    assert out["puller_running"] is False


def test_note_tick_surfaces_in_status(monkeypatch):
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.example:8090")
    state = enrollment.PullState("i-test")
    state.registered = True
    state.active_version = "1.2.3"
    state.active_hash = "abc"
    state.policy_version = "pv-xyz"
    state.profile_outcomes = {"ops": "unchanged"}

    class _C:
        base = "http://user:secret@cp.example:8090/v1"
        gate_id = "g-1"

    enrollment.note_tick("unchanged", state, client=_C())
    out = enrollment.status()
    assert out["configured"] is True
    assert out["registered"] is True
    assert out["instance_id"] == "i-test"
    assert out["gate_id"] == "g-1"
    assert out["last_outcome"] == "unchanged"
    assert out["active_version"] == "1.2.3"
    assert out["profile_outcomes"] == {"ops": "unchanged"}
    assert "secret" not in out["control_plane"]
    assert "user" not in out["control_plane"]
    assert "cp.example:8090" in out["control_plane"]
    assert out["last_tick_at"] is not None


def test_ctl_cp_endpoint(monkeypatch):
    monkeypatch.delenv("STRATIGATE_CP_URL", raising=False)
    with TestClient(ctl.build_ctl_app()) as client:
        r = client.get("/admin/cp")
        assert r.status_code == 200, r.text
        assert r.json()["configured"] is False


def test_sgctl_cp_status_helper():
    from tests.test_sgctl import _client
    c = _client({
        ("GET", "/admin/cp"): (200, {
            "configured": True, "gate_id": "g-9", "enrolled": True,
        }),
    })
    assert api.cp_status(c)["gate_id"] == "g-9"
