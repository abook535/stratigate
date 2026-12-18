"""The caller's name on the session and the ledger, and whose a session is
(dev-note 0015, phase 2).

The name is the label beside the key a connection came in on. These tests
set it directly, in place of the HTTP layer that test_authn.py covers."""

import json

import pytest
from fastmcp.exceptions import ToolError
from fastmcp.server.auth.auth import AccessToken

import callers
from conftest import gated_call, policy_version, unwrap


@pytest.fixture
def as_caller(monkeypatch):
    """Make the calls that follow come in under a name (None: an open gate)."""
    def become(name):
        monkeypatch.setattr(callers, "get_access_token", lambda: AccessToken(
            token="k", client_id=name, scopes=[]) if name else None)
    become(None)
    return become


async def _open(client) -> str:
    out = unwrap(await client.call_tool("open_session", {
        "goal": "g", "reason": "r", "policy_version": await policy_version(client)}))
    return out["gate_session_id"]


async def _start(client, sid) -> str:
    out = unwrap(await client.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "diagnose-then-fix", "reason": "r"}))
    return out["execution_id"]


def _refusal(caught) -> dict:
    return json.loads(str(caught.value))


async def test_the_name_is_on_the_session_and_on_every_ledger_entry(client, engine, as_caller):
    as_caller("alice")
    sid = await _open(client)
    eid = await _start(client, sid)
    await gated_call(client, eid, "toy__get_status", service="api")
    assert engine.owners == {sid: "alice"}
    [session] = [s for s in engine.store.fetch_sessions() if s["id"] == sid]
    assert session["caller"] == "alice"
    calls, total = engine.store.fetch_calls(session_id=sid)
    assert calls and total == len(calls) and all(c["caller"] == "alice" for c in calls)
    assert any(c["tool"] == "toy__get_status" for c in calls)


SESSION_TOOLS = [
    ("get_session", {}), ("get_ledger", {}), ("plan_schema", {}),
    ("execute_pattern", {"pattern": "diagnose-then-fix", "reason": "r"}),
    ("declare_superflow", {"superflow": "x", "reason": "r"}),
    ("submit_plan", {"steps": [{"tools": ["toy__get_status"]}], "reason": "r"}),
    ("finalize_session", {"reason": "r"}),
    ("close_session", {"reason": "r"}),
]
EXECUTION_TOOLS = [
    ("recount", {"summary": "s", "decision": "close", "reason": "r"}),
    ("resume_execution", {"reason": "r"}),
    ("declare_actions", {"actions": [{"tool": "toy__get_status", "args": {}}], "reason": "r"}),
    ("wait", {"reason": "r"}),
]


async def _refused_for(client, tool, args) -> dict:
    with pytest.raises(ToolError) as caught:
        await client.call_tool(tool, args)
    return _refusal(caught)


@pytest.mark.parametrize("tool,args", SESSION_TOOLS, ids=[t for t, _ in SESSION_TOOLS])
async def test_a_session_id_under_another_name_is_refused(client, engine, as_caller, tool, args):
    as_caller("alice")
    sid = await _open(client)
    as_caller("bob")
    refusal = await _refused_for(client, tool, {"gate_session_id": sid, **args})
    assert refusal["stratigate_refusal"] == "NOT_YOUR_SESSION"
    assert "alice" not in json.dumps(refusal)              # who owns it is not said
    as_caller("alice")                                     # and it is untouched
    assert unwrap(await client.call_tool("get_session", {"gate_session_id": sid}))


@pytest.mark.parametrize("tool,args", EXECUTION_TOOLS, ids=[t for t, _ in EXECUTION_TOOLS])
async def test_an_execution_id_under_another_name_is_refused(client, engine, as_caller, tool, args):
    as_caller("alice")
    eid = await _start(client, await _open(client))
    as_caller("bob")
    refusal = await _refused_for(client, tool, {"execution_id": eid, **args})
    assert refusal["stratigate_refusal"] == "NOT_YOUR_SESSION"


async def test_a_tool_call_in_another_caller_s_execution_is_refused_and_leaves_no_mark(
        client, engine, as_caller):
    as_caller("alice")
    sid = await _open(client)
    eid = await _start(client, sid)
    before = engine.store.fetch_calls(session_id=sid)[1]
    as_caller("bob")
    with pytest.raises(ToolError) as caught:
        await gated_call(client, eid, "toy__get_status", service="api")
    assert "NOT_YOUR_SESSION" in str(caught.value)
    assert engine.store.fetch_calls(session_id=sid)[1] == before
    as_caller("alice")
    await gated_call(client, eid, "toy__get_status", service="api")


async def test_each_caller_has_its_own_sessions(client, engine, as_caller):
    as_caller("alice")
    hers = await _open(client)
    as_caller("bob")
    his = await _open(client)
    assert engine.owners == {hers: "alice", his: "bob"}
    await _start(client, his)                              # his own is his to use
    saved = {s["id"]: s["caller"] for s in engine.store.fetch_sessions()}
    assert saved == {hers: "alice", his: "bob"}


async def test_keys_with_no_name_are_one_caller_and_an_open_gate_has_none(
        client, engine, as_caller):
    as_caller("gate")                                      # what an unnamed key is
    sid = await _open(client)
    eid = await _start(client, sid)
    as_caller("gate")                                      # another unnamed key
    await gated_call(client, eid, "toy__get_status", service="api")
    as_caller("alice")
    assert (await _refused_for(client, "get_session", {"gate_session_id": sid}))[
        "stratigate_refusal"] == "NOT_YOUR_SESSION"
    as_caller(None)                                        # an open gate
    open_sid = await _open(client)
    assert open_sid not in engine.owners
    [session] = [s for s in engine.store.fetch_sessions() if s["id"] == open_sid]
    assert "caller" not in session
    as_caller("alice")                                     # nobody's: the engine judges
    assert unwrap(await client.call_tool("get_session", {"gate_session_id": open_sid}))


async def test_an_id_the_gateway_does_not_know_is_left_to_the_engine(client, as_caller):
    as_caller("bob")
    refusal = await _refused_for(client, "get_session", {"gate_session_id": "sess-nope"})
    assert refusal["stratigate_refusal"] != "NOT_YOUR_SESSION"
    refusal = await _refused_for(client, "recount", {
        "execution_id": "exec-nope", "summary": "s", "decision": "close", "reason": "r"})
    assert refusal["stratigate_refusal"] != "NOT_YOUR_SESSION"


async def test_the_record_keeps_the_opener_whoever_causes_a_later_save(
        client, engine, as_caller):
    """A session is saved again each time it changes. What the gateway does
    itself, outside any caller's request (an operator closing a session,
    say), must not take the opener's name off the record."""
    as_caller("alice")
    sid = await _open(client)
    as_caller(None)
    assert engine.gate.close_session(sid, "closed by an operator", True).ok
    [session] = [s for s in engine.store.fetch_sessions() if s["id"] == sid]
    assert session["caller"] == "alice" and session["status"] != "open"
    assert engine.owners[sid] == "alice"
