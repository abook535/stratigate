"""F1 (ROADMAP Epic F): ephemeral in-memory sandbox gates.

Exit criterion: a pytest harness creates an engine instance, runs gated MCP
traffic through it, asserts on ledger state, and destroys the instance in
sub-second teardown with zero files left behind.
"""

import json
import time

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from conftest import policy_version
from current import current_engine
from policy import PolicyError
from sandbox import create_sandbox, parse_policy

pytestmark = pytest.mark.asyncio

POLICY = """
version: 1
description: sandbox test policy
classification:
  default: gated
  blocked: ["mock__fail"]
patterns:
  - name: look-then-fix
    steps:
      - name: look
        tools: [mock__status]
      - name: fix
        tools: [mock__fix]
        min_calls: 0
        requires:
          - required_call: mock__status
            result_checks:
              - {required_call_result_path: health, equals: degraded}
"""


def j(result):
    return json.loads(result.content[0].text)


async def run_loop(sb) -> tuple[str, str]:
    async with Client(sb.mcp) as c:
        sid = j(await c.call_tool("open_session", {"policy_version": await policy_version(c), 
            "goal": "sandbox run", "reason": "test"}))["gate_session_id"]
        eid = j(await c.call_tool("execute_pattern", {
            "gate_session_id": sid, "pattern": "look-then-fix",
            "intent": "t", "reason": "r"}))["execution_id"]
        await c.call_tool("mock__status", {"target": "db",
                                          "execution_id": eid, "reason": "look"})
        await c.call_tool("mock__fix", {"target": "db",
                                       "execution_id": eid, "reason": "fix"})
        j(await c.call_tool("recount", {
            "execution_id": eid, "summary": "fixed", "decision": "close",
            "reason": "done"}))
        await c.call_tool("close_session", {"gate_session_id": sid, "reason": "done"})
    return sid, eid


async def test_full_gated_loop_and_ledger(tmp_path):
    sb = create_sandbox(POLICY)
    sid, eid = await run_loop(sb)

    rows, total = sb.store.fetch_calls(session_id=sid)
    tools = [r["tool"] for r in rows]
    assert "mock__status" in tools and "mock__fix" in tools
    assert "stratigate.open_session" in tools
    assert total >= 5

    sb.close()
    assert not list(tmp_path.iterdir())        # zero files anywhere near us
    assert sb.store.path == ":memory:"


async def test_gating_is_real_in_a_sandbox():
    sb = create_sandbox(POLICY)
    try:
        async with Client(sb.mcp) as c:
            # No execution -> a gated mock tool is refused.
            with pytest.raises(ToolError, match="NO_EXECUTION|gated"):
                await c.call_tool("mock__fix", {"target": "db"})
            sid = j(await c.call_tool("open_session", {"policy_version": await policy_version(c), 
                "goal": "g", "reason": "r"}))["gate_session_id"]
            eid = j(await c.call_tool("execute_pattern", {
                "gate_session_id": sid, "pattern": "look-then-fix",
                "intent": "t", "reason": "r"}))["execution_id"]
            # fix before status: the requires clause refuses it.
            with pytest.raises(ToolError):
                await c.call_tool("mock__fix", {"target": "db",
                                               "execution_id": eid,
                                               "reason": "too early"})
            # Blocked tool is refused outright.
            with pytest.raises(ToolError, match="blocked"):
                await c.call_tool("mock__fail", {"execution_id": eid,
                                                "reason": "no"})
    finally:
        sb.close()


async def test_sandboxes_coexist_and_do_not_touch_the_global_engine():
    other_policy = POLICY.replace("look-then-fix", "different-pattern")
    a, b = create_sandbox(POLICY), create_sandbox(other_policy)
    try:
        assert current_engine() is None          # process-global untouched
        async with Client(a.mcp) as ca, Client(b.mcp) as cb:
            pa = j(await ca.call_tool("get_policy", {}))
            pb = j(await cb.call_tool("get_policy", {}))
            assert [p["name"] for p in pa["patterns"]] == ["look-then-fix"]
            assert [p["name"] for p in pb["patterns"]] == ["different-pattern"]
            # Sessions are per-sandbox: a's session id means nothing to b.
            sid = j(await ca.call_tool("open_session", {"policy_version": await policy_version(ca), 
                "goal": "g", "reason": "r"}))["gate_session_id"]
            with pytest.raises(ToolError, match="UNKNOWN_SESSION"):
                await cb.call_tool("get_session", {"gate_session_id": sid})
        assert current_engine() is None
    finally:
        a.close()
        b.close()


async def test_teardown_is_subsecond():
    started = time.perf_counter()
    sb = create_sandbox(POLICY)
    await run_loop(sb)
    teardown_start = time.perf_counter()
    sb.close()
    assert time.perf_counter() - teardown_start < 1.0
    assert time.perf_counter() - started < 10.0


async def test_sandbox_credential_gate():
    sb = create_sandbox(POLICY, with_credential=True)
    try:
        assert sb.credential
        # In-process client bypasses HTTP auth; the HTTP layer enforces it —
        # covered by the authn suite. Here: the verifier is actually wired.
        assert sb.mcp.auth is not None
    finally:
        sb.close()


async def test_incoherent_policy_refused():
    bad = """
version: 1
classification:
  default: gated
  blocked: ["mock__fix"]
patterns:
  - name: p
    steps:
      - name: s
        tools: [mock__fix]
"""
    with pytest.raises(PolicyError):
        parse_policy(bad)
    with pytest.raises(PolicyError):
        create_sandbox(bad)


async def test_extra_upstreams():
    def canned(payload: str = "{}") -> dict:
        return {"canned": payload}

    policy = POLICY + """
adhoc_plans:
  enabled: true
"""
    sb = create_sandbox(policy, extra_upstreams={"fix": [canned]})
    try:
        async with Client(sb.mcp) as c:
            tools = [t.name for t in await c.list_tools()]
            assert "fix__canned" in tools
    finally:
        sb.close()
