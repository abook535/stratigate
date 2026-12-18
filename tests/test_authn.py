"""M0 (ROADMAP Epic A): per-gate bearer auth (A2) + health probes (A1).

Auth is enforced by fastmcp's RequireAuthMiddleware AT THE HTTP LAYER, wrapping
only the MCP route — so these tests exercise the real Starlette app over an
in-process httpx transport, not the in-process FastMCP client (which would
bypass HTTP entirely and prove nothing about the endpoint).
"""

import httpx
import pytest

from authn import GateTokenVerifier, build_verifier_from_env
from app import mcp as app_mcp
from fastmcp import FastMCP

import health  # noqa: F401 — registers /healthz + /readyz on app_mcp


# --------------------------------------------------------------------------- #
# GateTokenVerifier
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_verifier_accepts_only_configured_token():
    v = GateTokenVerifier(["tok-a"])
    ok = await v.verify_token("tok-a")
    assert ok is not None and ok.client_id == "gate"
    assert await v.verify_token("tok-b") is None
    assert await v.verify_token("") is None
    assert await v.verify_token("tok-a ") is None   # no normalization at verify time


@pytest.mark.asyncio
async def test_verifier_rotation_accepts_all_active_tokens():
    v = GateTokenVerifier(["old-cred", "new-cred"])
    assert await v.verify_token("old-cred") is not None
    assert await v.verify_token("new-cred") is not None
    assert await v.verify_token("other") is None


def test_verifier_requires_at_least_one_token():
    with pytest.raises(ValueError):
        GateTokenVerifier([])


# --------------------------------------------------------------------------- #
# build_verifier_from_env
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_env_unset_means_open_gate(monkeypatch):
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN_FILE", raising=False)
    assert build_verifier_from_env() is None


@pytest.mark.asyncio
async def test_env_inline_token_list(monkeypatch):
    monkeypatch.setenv("STRATIGATE_AUTH_TOKEN", "one, two")
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN_FILE", raising=False)
    v = build_verifier_from_env()
    assert await v.verify_token("one") is not None
    assert await v.verify_token("two") is not None
    assert await v.verify_token("one, two") is None


@pytest.mark.asyncio
async def test_env_file_wins_over_inline(monkeypatch, tmp_path):
    secret = tmp_path / "token"
    secret.write_text("from-file\n\n")
    monkeypatch.setenv("STRATIGATE_AUTH_TOKEN", "from-env")
    monkeypatch.setenv("STRATIGATE_AUTH_TOKEN_FILE", str(secret))
    v = build_verifier_from_env()
    assert await v.verify_token("from-file") is not None
    assert await v.verify_token("from-env") is None


def test_env_empty_file_fails_closed(monkeypatch, tmp_path):
    secret = tmp_path / "token"
    secret.write_text("\n")
    monkeypatch.setenv("STRATIGATE_AUTH_TOKEN_FILE", str(secret))
    with pytest.raises(ValueError):
        build_verifier_from_env()


# --------------------------------------------------------------------------- #
# HTTP layer: the MCP endpoint requires the credential; probes stay open
# --------------------------------------------------------------------------- #

INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def build_authed_app():
    gate = FastMCP("authed-gate", auth=GateTokenVerifier(["sekrit"]))

    # A probe route on the SAME server proves probes bypass the credential
    # (kubelet cannot send Authorization headers).
    @gate.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def healthz(request):
        from starlette.responses import JSONResponse
        return JSONResponse({"status": "ok"})

    return gate.http_app(path="/mcp", transport="http")


@pytest.mark.asyncio
async def test_mcp_endpoint_rejects_without_credential():
    app = build_authed_app()
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport,
                                     base_url="http://gate") as hc:
            r = await hc.post("/mcp", json=INITIALIZE, headers=MCP_HEADERS)
            assert r.status_code == 401
            r = await hc.post("/mcp", json=INITIALIZE,
                              headers={**MCP_HEADERS,
                                       "Authorization": "Bearer wrong"})
            assert r.status_code == 401


@pytest.mark.asyncio
async def test_mcp_endpoint_accepts_credential_and_probe_stays_open():
    app = build_authed_app()
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport,
                                     base_url="http://gate") as hc:
            r = await hc.post("/mcp", json=INITIALIZE,
                              headers={**MCP_HEADERS,
                                       "Authorization": "Bearer sekrit"})
            assert r.status_code == 200
            r = await hc.get("/healthz")           # no Authorization header
            assert r.status_code == 200


@pytest.mark.asyncio
async def test_two_gates_have_independent_credentials():
    """A2 exit criterion: one gate's credential does not open another gate."""
    gate_a = FastMCP("gate-a", auth=GateTokenVerifier(["cred-a"]))
    gate_b = FastMCP("gate-b", auth=GateTokenVerifier(["cred-b"]))
    for gate, good, bad in ((gate_a, "cred-a", "cred-b"),
                            (gate_b, "cred-b", "cred-a")):
        app = gate.http_app(path="/mcp", transport="http")
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport,
                                         base_url="http://gate") as hc:
                r = await hc.post("/mcp", json=INITIALIZE,
                                  headers={**MCP_HEADERS,
                                           "Authorization": f"Bearer {good}"})
                assert r.status_code == 200
                r = await hc.post("/mcp", json=INITIALIZE,
                                  headers={**MCP_HEADERS,
                                           "Authorization": f"Bearer {bad}"})
                assert r.status_code == 401


# --------------------------------------------------------------------------- #
# /healthz + /readyz on the real stratigate app
# --------------------------------------------------------------------------- #

async def _get(app, path):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport,
                                 base_url="http://gate") as hc:
        return await hc.get(path)


@pytest.mark.asyncio
async def test_healthz_and_readyz_plain_proxy_mode():
    # No engine installed (no `engine` fixture) => plain-proxy readiness.
    app = app_mcp.http_app(path="/mcp", transport="http")
    r = await _get(app, "/healthz")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
    r = await _get(app, "/readyz")
    assert r.status_code == 200 and r.json() == {"status": "ok", "gated": False}


@pytest.mark.asyncio
async def test_readyz_gated_mode(engine):
    app = app_mcp.http_app(path="/mcp", transport="http")
    r = await _get(app, "/readyz")
    assert r.status_code == 200 and r.json() == {"status": "ok", "gated": True}


@pytest.mark.asyncio
async def test_readyz_unready_when_pull_mode_has_no_policy_yet(monkeypatch):
    """I4's fail-open hole: a gate configured to pull from the control plane
    but with nothing applied yet (no file, no cache) must NOT read as healthy
    plain-proxy-by-choice — it is waiting, not open by design."""
    monkeypatch.setenv("STRATIGATE_CP_URL", "https://cp.test")
    monkeypatch.setenv("STRATIGATE_GATE_ID", "gt-abc")
    app = app_mcp.http_app(path="/mcp", transport="http")
    r = await _get(app, "/readyz")
    assert r.status_code == 503
    assert r.json()["status"] == "unready"
    # Liveness must still be fine — this is a readiness signal, not a crash.
    r = await _get(app, "/healthz")
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_readyz_unready_when_store_fails(engine, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("store gone")
    monkeypatch.setattr(engine.store, "probe", boom)
    app = app_mcp.http_app(path="/mcp", transport="http")
    r = await _get(app, "/readyz")
    assert r.status_code == 503
    assert r.json()["status"] == "unready"
    # Liveness must NOT fail with the store down — that would kill the pod.
    r = await _get(app, "/healthz")
    assert r.status_code == 200


# --------------------------------------------------------------------------- #
# Named keys, hashed keys, live reload (dev-note 0015, phase 1)
# --------------------------------------------------------------------------- #

import hashlib
import os

import authn


def _sha(key: str) -> str:
    return "sha256:" + hashlib.sha256(key.encode()).hexdigest()


@pytest.mark.asyncio
async def test_the_name_beside_a_key_is_who_the_caller_is():
    v = GateTokenVerifier(["alice: key-a", "ci-agent: " + _sha("key-c"), "key-plain",
                           _sha("key-hashed")])
    assert (await v.verify_token("key-a")).client_id == "alice"
    assert (await v.verify_token("key-c")).client_id == "ci-agent"
    assert (await v.verify_token("key-plain")).client_id == "gate"
    assert (await v.verify_token("key-hashed")).client_id == "gate"
    # the hash is not the key, and a name is not a key
    assert await v.verify_token(_sha("key-c")) is None
    assert await v.verify_token(_sha("key-c")[len("sha256:"):]) is None
    assert await v.verify_token("alice") is None
    assert await v.verify_token("alice: key-a") is None


@pytest.mark.asyncio
async def test_one_name_may_have_several_keys_and_one_key_one_name():
    v = GateTokenVerifier(["alice: old", "alice: " + _sha("new")])
    assert (await v.verify_token("old")).client_id == "alice"
    assert (await v.verify_token("new")).client_id == "alice"
    with pytest.raises(ValueError, match="listed under two names, 'alice' and 'bob'"):
        GateTokenVerifier(["alice: same", "bob: " + _sha("same")])
    with pytest.raises(ValueError, match="two names, 'gate' and 'bob'"):
        GateTokenVerifier(["same", "bob: same"])
    assert len(authn.parse_keys("k\nk\n" + _sha("k"))) == 1       # written thrice, one key


def test_only_the_hash_of_a_key_is_kept():
    v = GateTokenVerifier(["alice: very-secret-key"])
    assert "very-secret-key" not in repr(vars(v)) and "very-secret-key" not in repr(v.keys)


@pytest.mark.parametrize("line,message", [
    ("sha256:abc", "64 hex digits"),
    ("alice: sha256:zz", "64 hex digits \\(the key named 'alice'\\)"),
    ("alice: two words", "a key holds no spaces \\(the key named 'alice'\\)"),
    ("two words", "a key holds no spaces"),
])
def test_a_line_that_is_not_a_key_is_refused_without_repeating_it(line, message):
    with pytest.raises(ValueError, match=message) as caught:
        authn.parse_keys(line)
    assert "two words" not in str(caught.value) and "zz" not in str(caught.value)


def test_what_is_not_a_name():
    """A key that holds a colon is still a key; comments and blank lines are
    skipped; a name is followed by a colon AND a space."""
    [key] = authn.parse_keys("# rotated 2026-12\n\nabc:def\n")
    assert key.name is None and key.matches("abc:def")
    [key] = authn.parse_keys("alice:key")
    assert key.name is None and key.matches("alice:key")
    [key] = authn.parse_keys("alice:   key")
    assert key.name == "alice" and key.matches("key")
    [one, two] = authn.parse_keys("alice: a, bob: b")          # the environment form
    assert (one.name, two.name) == ("alice", "bob")


def _rewrite(path, text):
    """Replace a file the way a mounted Secret is replaced: a new file."""
    fresh = path.with_suffix(".new")
    fresh.write_text(text)
    os.replace(fresh, path)


@pytest.mark.asyncio
async def test_a_key_file_is_reread_when_it_changes(tmp_path):
    path = tmp_path / "keys"
    path.write_text("alice: key-a\n")
    v = GateTokenVerifier.from_file(path)
    assert (await v.verify_token("key-a")).client_id == "alice"
    assert await v.verify_token("key-b") is None
    _rewrite(path, "bob: key-b\n")                     # alice revoked, bob added
    assert await v.verify_token("key-a") is None
    assert (await v.verify_token("key-b")).client_id == "bob"


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["", "\n# nothing\n", "alice: two words\n",
                                 "alice: k\nbob: k\n", None])
async def test_a_bad_edit_keeps_the_last_good_list(tmp_path, bad):
    path = tmp_path / "keys"
    path.write_text("alice: key-a\n")
    v = GateTokenVerifier.from_file(path)
    if bad is None:
        path.unlink()                                  # the file is gone
    else:
        _rewrite(path, bad)
    assert (await v.verify_token("key-a")).client_id == "alice"     # not locked out
    assert await v.verify_token("k") is None                        # and not let in
    assert await v.verify_token("") is None
    _rewrite(path, "carol: key-c\n")                   # a good edit is taken again
    assert await v.verify_token("key-a") is None
    assert (await v.verify_token("key-c")).client_id == "carol"


@pytest.mark.asyncio
async def test_the_environment_takes_named_and_hashed_keys(monkeypatch, tmp_path):
    monkeypatch.delenv("STRATIGATE_AUTH_TOKEN_FILE", raising=False)
    monkeypatch.setenv("STRATIGATE_AUTH_TOKEN", "alice: one, " + _sha("two"))
    v = build_verifier_from_env()
    assert (await v.verify_token("one")).client_id == "alice"
    assert (await v.verify_token("two")).client_id == "gate"
    path = tmp_path / "keys"
    path.write_text("bob: three\n")
    monkeypatch.setenv("STRATIGATE_AUTH_TOKEN_FILE", str(path))
    v = build_verifier_from_env()
    assert (await v.verify_token("three")).client_id == "bob"
    _rewrite(path, "bob: four\n")
    assert await v.verify_token("three") is None and await v.verify_token("four")
