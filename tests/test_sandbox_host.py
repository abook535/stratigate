"""F2 (ROADMAP Epic F): the sandbox host — lifecycle, TTL, caps, MCP mounts."""

import json

import httpx
import pytest

# The sandbox worker is commented out (see the top of sandbox_host.py), so
# there is nothing here to test until it is switched back on.
pytest.skip("sandbox_host is disabled", allow_module_level=True)

import sandbox_host
from sandbox_host import app

pytestmark = pytest.mark.asyncio

HOST = {"Authorization": "Bearer sbx-host-token"}

POLICY = """
version: 1
classification:
  default: gated
patterns:
  - name: look-then-fix
    steps:
      - name: look
        tools: [mock__status]
      - name: fix
        tools: [mock__fix]
        min_calls: 0
"""


import pytest_asyncio


@pytest_asyncio.fixture(autouse=True)
async def host_env(monkeypatch):
    monkeypatch.setenv("STRATIGATE_SANDBOX_TOKEN", "sbx-host-token")
    yield
    for sid in list(sandbox_host._sandboxes):
        await sandbox_host._evict(sid)


async def client():
    transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(transport=transport, base_url="http://sbx")


async def test_auth_required():
    async with await client() as hc:
        assert (await hc.get("/sandboxes")).status_code == 401
        assert (await hc.post("/sandboxes", json={})).status_code == 401
        assert (await hc.get("/healthz")).status_code == 200   # probes open


async def test_create_call_ledger_delete():
    async with await client() as hc:
        r = await hc.post("/sandboxes", headers=HOST,
                          json={"policy_yaml": POLICY, "ttl_seconds": 300})
        assert r.status_code == 201
        sb = r.json()
        assert sb["credential"] and sb["mcp_path"].endswith("/mcp")
        assert sb["policy_version"].startswith("pv-")
        sid = sb["id"]

        # Drive the loop through the in-process call helper.
        async def call(tool, args=None):
            r = await hc.post(f"/sandboxes/{sid}/call", headers=HOST,
                              json={"tool": tool, "args": args or {}})
            assert r.status_code == 200
            return r.json()

        policy = json.loads((await call("get_policy"))["content"][0]["text"])
        assert policy["policy_version"] == sb["policy_version"]
        opened = await call("open_session", {
            "goal": "g", "reason": "r",
            "policy_version": policy["policy_version"]})
        session_id = json.loads(opened["content"][0]["text"])["gate_session_id"]
        started = await call("execute_pattern", {
            "gate_session_id": session_id, "pattern": "look-then-fix",
            "intent": "t", "reason": "r"})
        eid = json.loads(started["content"][0]["text"])["execution_id"]
        looked = await call("mock__status", {"execution_id": eid, "reason": "look"})
        assert looked["ok"]

        # A refusal comes back structured, not as an HTTP error.
        refused = await call("mock__fix", {"reason": "no execution id"})
        assert refused["ok"] is False and "gated" in refused["refusal"].lower() \
            or "NO_EXECUTION" in refused["refusal"]

        r = await hc.get(f"/sandboxes/{sid}/ledger", headers=HOST)
        tools = [c["tool"] for c in r.json()["calls"]]
        assert "mock__status" in tools

        r = await hc.delete(f"/sandboxes/{sid}", headers=HOST)
        assert r.status_code == 200
        assert (await hc.get(f"/sandboxes/{sid}/ledger",
                             headers=HOST)).status_code == 404


async def test_mcp_endpoint_mounted_and_authenticated():
    async with await client() as hc:
        r = await hc.post("/sandboxes", headers=HOST,
                          json={"policy_yaml": POLICY})
        sb = r.json()
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "0"}}}
        headers = {"Accept": "application/json, text/event-stream",
                   "Content-Type": "application/json"}
        r = await hc.post(f"{sb['mcp_path']}", json=init, headers=headers)
        assert r.status_code == 401                     # its own credential
        r = await hc.post(f"{sb['mcp_path']}", json=init,
                          headers={**headers,
                                   "Authorization": f"Bearer {sb['credential']}"})
        assert r.status_code == 200


async def test_invalid_policy_and_cap_and_ttl(monkeypatch):
    async with await client() as hc:
        r = await hc.post("/sandboxes", headers=HOST,
                          json={"policy_yaml": ": not yaml ["})
        assert r.status_code == 422

        monkeypatch.setattr(sandbox_host, "MAX_SANDBOXES", 1)
        r = await hc.post("/sandboxes", headers=HOST,
                          json={"policy_yaml": POLICY})
        assert r.status_code == 201
        sid = r.json()["id"]
        r = await hc.post("/sandboxes", headers=HOST,
                          json={"policy_yaml": POLICY})
        assert r.status_code == 429

        # TTL: force expiry and sweep.
        sandbox_host._sandboxes[sid]["expires_at"] = 0
        assert await sandbox_host._sweep_expired() == [sid]
        assert not sandbox_host._sandboxes
        r = await hc.get("/sandboxes", headers=HOST)
        assert r.json()["sandboxes"] == []


# A sandbox host process loads `sandbox_host` and nothing else — never
# server.py or app.py — so the gate it builds must not depend on what some
# other module happened to import. This suite's process imports `app` (and with
# it every surface-declaring module) long before here, which is how sandboxes
# shipped with no gate and no loop tools while every test passed. Hence a
# fresh interpreter.
_FRESH_HOST = r'''
import asyncio, json, os, sys
sys.path.insert(0, os.getcwd())
import httpx
import sandbox_host

POLICY = sys.argv[1]
HOST = {"Authorization": "Bearer t"}

async def main():
    transport = httpx.ASGITransport(app=sandbox_host.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://sbx") as hc:
        sb = (await hc.post("/sandboxes", headers=HOST,
                            json={"policy_yaml": POLICY})).json()
        out = {"modules": sorted(m for m in ("app", "server") if m in sys.modules)}
        for tool in ("get_policy", "mock__status"):
            r = await hc.post(f"/sandboxes/{sb['id']}/call", headers=HOST,
                              json={"tool": tool, "args": {}})
            out[tool] = r.json()
        print(json.dumps(out))

asyncio.run(main())
'''


async def test_a_bare_sandbox_host_builds_complete_gates(tmp_path):
    import os
    import subprocess
    import sys
    from pathlib import Path

    gateway_dir = Path(sandbox_host.__file__).resolve().parent
    env = {**os.environ, "STRATIGATE_SANDBOX_TOKEN": "t",
           "STRATIGATE_UPSTREAMS": "[]", "STRATIGATE_POLICY": "",
           "STRATIGATE_DB": str(tmp_path / "host.db")}
    done = subprocess.run([sys.executable, "-c", _FRESH_HOST, POLICY],
                          cwd=gateway_dir, env=env, capture_output=True,
                          text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout.strip().splitlines()[-1])
    assert out["modules"] == []                  # really a bare host process
    assert out["get_policy"]["ok"], out          # the loop tools are there
    assert "pv-" in json.dumps(out["get_policy"])
    assert out["mock__status"]["ok"] is False     # and mocks are gated
    assert "execution" in out["mock__status"]["refusal"].lower()
