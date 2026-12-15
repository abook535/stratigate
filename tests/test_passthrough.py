"""The gate on the ADVERTISED (mounted-proxy) path: GateTransform decorates
schemas, GateMiddleware enforces and records; blocked tools stay advertised
by default (refused + ledgered at call time) and vanish with hide_blocked."""

import pytest
import pytest_asyncio
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server import create_proxy

from conftest import unwrap
from gate import GateMiddleware, GateTransform


@pytest_asyncio.fixture
async def pass_client(engine, toy_mcp, toy_handle):
    """A separate gateway that mounts toy as a passthrough proxy. (`toy_handle`
    puts toy in the upstream pool, which is where the gate learns its tools.)"""
    engine.sync_tools()
    gw = FastMCP("gw-passthrough")
    gw.mount(create_proxy(Client(toy_mcp), name="toy"), namespace="toy_")
    gw.add_transform(GateTransform())
    gw.add_middleware(GateMiddleware())
    async with Client(gw) as c:
        yield c


async def test_advertised_schema_is_gate_decorated(pass_client, engine):
    tools = {t.name: t for t in await pass_client.list_tools()}
    # default: blocked tools stay advertised, undecorated (honeypot + provenance)
    assert "toy__delete_volume" in tools
    assert "execution_id" not in \
        (tools["toy__delete_volume"].inputSchema or {}).get("properties", {})
    status = tools["toy__get_status"]
    props = (status.inputSchema or {}).get("properties", {})
    assert "execution_id" in props and "reason" in props
    assert {"execution_id", "reason"} <= set(status.inputSchema.get("required", []))
    assert "GATED" in (status.description or "")
    # vault-managed params are concealed from the advertised schema
    check = tools["toy__check_approval"]
    assert "approval_id" not in (check.inputSchema or {}).get("properties", {})
    assert "ticket" in (check.inputSchema or {}).get("properties", {})


async def test_blocked_hidden_from_advertised_list_when_configured(pass_client, engine):
    engine.policy.classification.hide_blocked = True
    tools = {t.name for t in await pass_client.list_tools()}
    assert "toy__delete_volume" not in tools
    assert "toy__get_status" in tools


async def test_advertised_call_requires_execution(pass_client):
    with pytest.raises(ToolError, match="NO_EXECUTION"):
        await pass_client.call_tool("toy__get_status", {"service": "db"})


async def test_blocked_tool_refused_and_ledgered(pass_client, engine):
    with pytest.raises(ToolError, match="TOOL_BLOCKED"):
        await pass_client.call_tool("toy__delete_volume", {"name": "vol1"})
    rows, total = engine.store.fetch_calls(tool="toy__delete_volume")
    assert total == 1 and rows[0]["verdict"] == "blocked"


async def test_advertised_gated_call_strips_and_records(pass_client, engine):
    session = engine.gate.open_session("passthrough test", "reason", engine.policy_version_id)
    sid = session["gate_session_id"]
    execution = engine.gate.start_pattern(sid, "diagnose-then-fix", "test",
                                          "intent")
    eid = execution["execution_id"]

    # ordering enforced on this path: remediation before any triage is refused
    with pytest.raises(ToolError, match="STEP_UNMET"):
        await pass_client.call_tool("toy__restart_service", {
            "service": "db", "execution_id": eid, "reason": "too soon"})

    result = await pass_client.call_tool("toy__get_status", {
        "service": "db", "execution_id": eid, "reason": "triage via mount"})
    assert unwrap(result)["health"] == "degraded"
    # the gate status block is appended to the content
    texts = [getattr(b, "text", "") or "" for b in result.content]
    assert any("[stratigate]" in t for t in texts)

    # ledger row exists under the CANONICAL name, gate args stripped
    ledger = engine.gate.ledger(sid)
    gated = [e for e in ledger["entries"] if e["kind"] == "gated"]
    assert gated and gated[-1]["tool"] == "toy__get_status"
    assert "execution_id" not in (gated[-1]["args"] or "")
    assert gated[-1]["reason"] == "triage via mount"
