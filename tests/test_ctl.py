"""Epic N / N1: read-only local control surface (HTTP over UDS app)."""

from __future__ import annotations

import os

import pytest
from starlette.testclient import TestClient

import ctl


@pytest.fixture
def ctl_client():
    with TestClient(ctl.build_ctl_app()) as client:
        yield client


def test_ping(ctl_client):
    r = ctl_client.get("/ctl/ping")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["read_only"] is True


def test_profiles_list_without_admin_token(ctl_client):
    # Trusted UDS path — no Authorization header, and no admin token configured.
    assert not os.environ.get("STRATIGATE_ADMIN_TOKEN")
    r = ctl_client.get("/admin/profiles")
    assert r.status_code == 200
    assert "profiles" in r.json()
    assert r.json()["profiles"][0]["name"] == "root"


def test_rejects_post(ctl_client):
    r = ctl_client.post("/admin/policy/reload", content=b"")
    assert r.status_code == 405
    assert r.json()["error"] == "METHOD_NOT_ALLOWED"


def test_rejects_post_even_on_get_route(ctl_client):
    r = ctl_client.post("/ctl/ping")
    assert r.status_code == 405


def test_socket_path_off_by_default(monkeypatch):
    monkeypatch.delenv("STRATIGATE_CTL_SOCKET", raising=False)
    assert ctl.socket_path() is None
    monkeypatch.setenv("STRATIGATE_CTL_SOCKET", "  ")
    assert ctl.socket_path() is None
    monkeypatch.setenv("STRATIGATE_CTL_SOCKET", "/tmp/sg-ctl-test.sock")
    assert ctl.socket_path() == "/tmp/sg-ctl-test.sock"


def _left_behind(path):
    import socket
    old = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old.bind(str(path))
    old.close()


def test_prepare_socket_clears_a_socket_a_previous_run_left(tmp_path):
    sock = tmp_path / "run" / "ctl.sock"
    sock.parent.mkdir()
    _left_behind(sock)
    out = ctl.prepare_socket(str(sock))
    assert out == sock
    assert not sock.exists()
    assert sock.parent.is_dir()


def test_prepare_socket_leaves_a_file_that_is_not_its_socket(tmp_path):
    sock = tmp_path / "ctl.sock"
    sock.write_text("somebody's file")
    with pytest.raises(PermissionError, match="not a socket"):
        ctl.prepare_socket(str(sock))
    assert sock.read_text() == "somebody's file"


def test_a_folder_it_creates_is_private_and_one_it_finds_is_not_touched(tmp_path):
    made = tmp_path / "new" / "run"
    ctl.prepare_socket(str(made / "ctl.sock"))
    assert made.stat().st_mode & 0o777 == 0o700

    found = tmp_path / "found"
    found.mkdir(mode=0o755)
    found.chmod(0o755)
    ctl.prepare_socket(str(found / "ctl.sock"))
    assert found.stat().st_mode & 0o777 == 0o755      # not this process's to change


def test_a_folder_others_can_write_to_is_refused_unless_it_is_sticky(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    with pytest.raises(PermissionError, match="written by other users"):
        ctl.prepare_socket(str(shared / "ctl.sock"))
    shared.chmod(0o1777)                               # as /tmp is
    assert ctl.prepare_socket(str(shared / "ctl.sock")) == shared / "ctl.sock"


def test_the_socket_is_private_before_anyone_can_connect(tmp_path):
    """Finding 5: the server left to itself makes the socket 0666."""
    sock = tmp_path / "ctl.sock"
    bound = ctl.bind_socket(sock)
    try:
        assert sock.stat().st_mode & 0o777 == 0o600
    finally:
        bound.close()


def test_a_socket_that_cannot_be_made_safe_is_not_started(tmp_path, monkeypatch, capsys):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    monkeypatch.setenv("STRATIGATE_CTL_SOCKET", str(shared / "ctl.sock"))
    ctl._server_thread = None
    assert ctl.start_ctl_server() is None
    assert not (shared / "ctl.sock").exists()
    assert "NOT started" in capsys.readouterr().err


def test_start_ctl_server_noop_when_unset(monkeypatch):
    monkeypatch.delenv("STRATIGATE_CTL_SOCKET", raising=False)
    assert ctl.start_ctl_server() is None


def test_real_uds_roundtrip(tmp_path, monkeypatch):
    """N5: bind a real Unix socket and hit /ctl/ping over UDS."""
    import time

    import httpx

    sock = tmp_path / "ctl.sock"
    monkeypatch.setenv("STRATIGATE_CTL_SOCKET", str(sock))
    ctl._server_thread = None
    thread = ctl.start_ctl_server()
    assert thread is not None
    for _ in range(100):
        if sock.exists():
            break
        time.sleep(0.02)
    assert sock.exists(), "ctl socket was not created"
    assert sock.stat().st_mode & 0o777 == 0o600       # only this user
    transport = httpx.HTTPTransport(uds=str(sock))
    with httpx.Client(transport=transport, base_url="http://ctl",
                      timeout=2.0) as client:
        r = client.get("/ctl/ping")
        assert r.status_code == 200
        assert r.json()["ok"] is True
        denied = client.post("/ctl/ping")
        assert denied.status_code == 405


def test_root_status_without_subgateways(ctl_client):
    """N2: single-gate root status must not 404 (was missing from profile routes)."""
    r = ctl_client.get("/admin/profiles/root/status")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["name"] == "root"
    assert body["path"] == "/"
    assert "healthy" in body
    assert "state" in body


def test_root_policy_and_versions(ctl_client):
    """N2: policy + versions via ctl for root."""
    pol = ctl_client.get("/admin/profiles/root/policy")
    assert pol.status_code == 200, pol.text
    # Gated or plain-proxy — either is a valid read.
    body = pol.json()
    assert "gated" in body

    vers = ctl_client.get("/admin/profiles/root/policy/versions")
    # Plain proxy → 409 NOT_GATED; gated → 200 with current/versions.
    assert vers.status_code in (200, 409), vers.text


def test_root_upstreams_via_ctl(ctl_client):
    """N3: per-profile upstreams for single-gate root."""
    r = ctl_client.get("/admin/profiles/root/upstreams")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["profile"] == "root"
    assert "narrowed" in body
    assert isinstance(body["upstreams"], list)
