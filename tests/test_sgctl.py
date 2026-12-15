"""sgctl client + CLI tests (mocked HTTP; no gateway process)."""

from __future__ import annotations

import json

import httpx
import pytest

from sgctl import client as api
from sgctl.cli import main
from sgctl.format import render


class _FakeTransport(httpx.BaseTransport):
    """Map method+path → (status, body)."""

    def __init__(self, routes: dict[tuple[str, str], tuple[int, object]]):
        self.routes = routes
        self.calls: list[tuple[str, str]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        key = (request.method, path)
        self.calls.append(key)
        if key not in self.routes:
            return httpx.Response(404, json={"error": "NOT_FOUND",
                                             "message": path})
        status, body = self.routes[key]
        if isinstance(body, (dict, list)):
            return httpx.Response(status, json=body)
        return httpx.Response(status, text=str(body))


def _client(routes, **kwargs) -> api.CtlClient:
    return api.CtlClient(
        base_url="http://localhost",
        token="t",
        transport=_FakeTransport(routes),
        **kwargs,
    )


def test_profiles_list():
    ctl = _client({
        ("GET", "/admin/profiles"): (200, {"profiles": [
            {"name": "root", "healthy": True, "policy_version": "pv-aaa"},
            {"name": "ops", "healthy": True, "policy_version": "pv-bbb"},
        ]}),
    })
    rows = api.profiles_list(ctl)
    assert [r["name"] for r in rows] == ["root", "ops"]


def test_profile_status_and_policy_meta():
    ctl = _client({
        ("GET", "/admin/profiles/ops/status"): (200, {
            "name": "ops",
            "healthy": True,
            "policy_version": "pv-bbb",
            "source_sha256": "abc",
        }),
        ("GET", "/admin/profiles/ops/policy/versions"): (200, {
            "current": "pv-bbb",
            "versions": [
                {"version_id": "pv-bbb"},
                {"version_id": "pv-aaa"},
            ],
        }),
    })
    meta = api.profile_policy_meta(ctl, "ops")
    assert meta["policy_version"] == "pv-bbb"
    assert meta["source_sha256"] == "abc"
    assert meta["current"] == "pv-bbb"
    assert meta["versions_count"] == 2
    assert meta["versions_head"][0]["version_id"] == "pv-bbb"


def test_profile_upstreams():
    ctl = _client({
        ("GET", "/admin/profiles/ops/upstreams"): (200, {
            "profile": "ops",
            "narrowed": True,
            "select": ["toy"],
            "upstreams": [
                {"name": "toy", "mode": "passthrough", "tools": 2},
            ],
        }),
    })
    data = api.profile_upstreams(ctl, "ops")
    assert data["narrowed"] is True
    assert data["upstreams"][0]["name"] == "toy"


def test_cp_status_ok():
    ctl = _client({
        ("GET", "/admin/cp"): (200, {
            "configured": True,
            "gate_id": "g-1",
            "last_heartbeat_at": "2026-09-13T18:00:00Z",
        }),
    })
    assert api.cp_status(ctl)["gate_id"] == "g-1"


def test_get_error_surfaces_message():
    ctl = _client({
        ("GET", "/admin/profiles/nope/status"): (
            404, {"error": "UNKNOWN_SUBGATEWAY",
                  "message": "no such profile on this gateway"}),
    })
    with pytest.raises(api.CtlError, match="no such profile") as ei:
        api.profile_status(ctl, "nope")
    assert ei.value.status == 404


def test_cli_profiles_list_json(capsys, monkeypatch):
    transport = _FakeTransport({
        ("GET", "/admin/profiles"): (200, {"profiles": [
            {"name": "root", "healthy": True},
        ]}),
    })

    def fake_from_env(**kwargs):
        return api.CtlClient(
            base_url="http://localhost", token="t", transport=transport)

    import sgctl.cli as cli_mod
    monkeypatch.setattr(cli_mod.api.CtlClient, "from_env",
                        staticmethod(fake_from_env))

    rc = main(["--url", "http://test", "--token", "t",
               "--json", "profiles", "list"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out[0]["name"] == "root"


def test_cli_rejects_socket_and_url():
    with pytest.raises(SystemExit):
        main(["--socket", "/tmp/x.sock", "--url", "http://x",
              "profiles", "list"])


def test_render_table_for_profiles():
    text = render([
        {"name": "root", "healthy": True, "policy_version": "pv-1"},
        {"name": "ops", "healthy": False, "policy_version": "pv-2"},
    ])
    assert "root" in text and "ops" in text
    assert "yes" in text and "no" in text


def test_render_policy_as_yaml():
    text = render({
        "gated": True,
        "version_id": "pv-abc",
        "source": "/tmp/policy.yaml",
        "policy": {"version": 2, "description": "demo"},
    })
    assert "version_id: pv-abc" in text
    assert "version: 2" in text
    assert "description: demo" in text


def test_client_requires_exactly_one_transport():
    with pytest.raises(ValueError):
        api.CtlClient()
    with pytest.raises(ValueError):
        api.CtlClient(socket="/tmp/a", base_url="http://x")


# ---- where the admin token goes (security review 2026-12-08, finding 27d) -----

class _Seen(httpx.BaseTransport):
    """Answers anything and keeps the Authorization header it was sent."""

    def __init__(self):
        self.auth: list[str | None] = []

    def handle_request(self, request):
        self.auth.append(request.headers.get("authorization"))
        return httpx.Response(200, json={"ok": True})


def test_the_token_is_never_sent_over_the_socket(monkeypatch, tmp_path):
    """The socket needs none, and whoever holds the other end would be handed
    a token that is good for changes over TCP."""
    monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN", "from-env")
    secret = tmp_path / "token"
    secret.write_text("from-file")
    monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN_FILE", str(secret))
    monkeypatch.delenv("STRATIGATE_CTL_URL", raising=False)
    seen = _Seen()
    for ctl in (
        api.CtlClient.from_env(socket="/tmp/x.sock", transport=seen),
        api.CtlClient.from_env(socket="/tmp/x.sock", token="given", transport=seen),
        api.CtlClient.from_env(transport=seen),               # the default socket
        api.CtlClient(socket="/tmp/x.sock", token="given", transport=seen),
    ):
        assert ctl.socket and ctl.token is None
        ctl.get("/admin/status")
    assert seen.auth == [None] * 4


def test_the_token_file_is_not_even_read_in_socket_mode(monkeypatch):
    monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN_FILE", "/nonexistent/token")
    monkeypatch.delenv("STRATIGATE_CTL_URL", raising=False)
    assert api.CtlClient.from_env(socket="/tmp/x.sock").token is None


@pytest.mark.parametrize("url", [
    "https://gate.example.com", "https://10.0.0.5:8443",
    "http://localhost:8080", "http://127.0.0.1:8080", "http://127.0.0.9",
    "http://[::1]:8080"])
def test_the_token_is_sent_over_https_and_to_this_machine(url, capsys):
    seen = _Seen()
    api.CtlClient(base_url=url, token="tok", transport=seen).get("/admin/status")
    assert seen.auth == ["Bearer tok"]
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("url", [
    "http://gate.internal:8080", "http://10.0.0.5:8080", "http://0.0.0.0:8080",
    "http://localhost.evil.test", "http://127.0.0.1.evil.test",
    "http://[2001:db8::1]:8080"])
def test_plain_http_to_another_machine_is_refused_when_a_token_would_go(url):
    with pytest.raises(ValueError, match="plain http to another machine"):
        api.CtlClient(base_url=url, token="tok", transport=_Seen())


def test_an_address_that_is_neither_http_nor_https_is_refused():
    with pytest.raises(ValueError, match="not an http or https address"):
        api.CtlClient(base_url="ftp://gate.internal", token="tok")


def test_without_a_token_any_address_may_be_used():
    seen = _Seen()
    api.CtlClient(base_url="http://gate.internal:8080", transport=seen).get("/x")
    assert seen.auth == [None]


def test_insecure_sends_it_anyway_and_says_so(monkeypatch, capsys):
    seen = _Seen()
    api.CtlClient(base_url="http://gate.internal:8080", token="tok",
                  transport=seen, insecure=True).get("/admin/status")
    assert seen.auth == ["Bearer tok"]
    assert "WARNING: sending the admin token over plain http" in capsys.readouterr().err

    monkeypatch.setenv("STRATIGATE_CTL_INSECURE", "1")
    ctl = api.CtlClient.from_env(base_url="http://gate.internal:8080", token="tok")
    assert ctl.insecure and ctl.token == "tok"
    for value in ("0", "false", "", "off"):
        monkeypatch.setenv("STRATIGATE_CTL_INSECURE", value)
        with pytest.raises(ValueError, match="plain http"):
            api.CtlClient.from_env(base_url="http://gate.internal:8080", token="tok")


def test_the_command_line_refuses_and_takes_the_override(monkeypatch, capsys):
    monkeypatch.delenv("STRATIGATE_CTL_INSECURE", raising=False)
    with pytest.raises(SystemExit):
        main(["--url", "http://gate.internal:8080", "--token", "t", "ping"])
    assert "plain http to another machine" in capsys.readouterr().err
    # to this machine no override is needed: the client is built, and the
    # command fails later, at connecting (nothing listens there)
    assert main(["--url", "http://127.0.0.1:9", "--token", "t", "ping"]) == 1
    # --insecure reaches the client
    from sgctl.cli import build_parser
    args = build_parser().parse_args(["--insecure", "--url", "http://g:1", "ping"])
    ctl = api.CtlClient.from_env(base_url=args.url, token="t", insecure=args.insecure)
    assert ctl.insecure and ctl.token == "t"
    assert build_parser().parse_args(["ping"]).insecure is None

