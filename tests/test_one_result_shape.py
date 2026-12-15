"""One answer for one tool, however the model reached it.

The gateway does not re-wrap an upstream's result. A listed tool called by
name and the same tool called through `call_tool` both hand the model what
the upstream gave: the same content blocks, the same structured content. For
a gated call ONE text block is added after the tool's own, carrying the
progress status. The only time the result itself is changed is when the
policy hides part of it.
"""

import pytest_asyncio
from fastmcp import Client, FastMCP
from fastmcp.server import create_proxy

from conftest import policy_version, status_of, unwrap
from gate import GateMiddleware, GateTransform


@pytest_asyncio.fixture
async def listed(engine, toy_mcp, toy_handle):
    """A gateway that lists toy's tools by name (a passthrough upstream)."""
    gw = FastMCP("gw-listed")
    gw.mount(create_proxy(Client(toy_mcp), name="toy"), namespace="toy_")
    gw.add_transform(GateTransform())
    gw.add_middleware(GateMiddleware())
    async with Client(gw) as c:
        yield c


def _execution(engine) -> str:
    engine.sync_tools()
    gate = engine.gate
    sid = gate.open_session("g", "r", engine.policy_version_id)["gate_session_id"]
    return gate.start_pattern(sid, "diagnose-then-fix", "r")["execution_id"]


def _texts(result) -> list[str]:
    return [getattr(b, "text", None) for b in result.content]


async def test_both_entries_hand_on_what_the_upstream_gave(engine, toy_mcp,
                                                          listed, client):
    async with Client(toy_mcp) as direct:
        upstream = await direct.call_tool("get_status", {"service": "db"})

    by_name = await listed.call_tool("toy__get_status", {
        "service": "db", "execution_id": _execution(engine), "reason": "r"})
    through = await client.call_tool("call_tool", {
        "name": "toy__get_status",
        "args": {"service": "db", "execution_id": _execution(engine),
                 "reason": "r"}})

    for got in (by_name, through):
        # the upstream's structure, untouched
        assert got.structured_content == upstream.structured_content
        # its own content blocks first, then exactly one added block
        assert _texts(got)[:-1] == _texts(upstream)
        assert _texts(got)[-1].startswith("[stratigate] ")
        assert status_of(got)["calls_in_step"] == 1
    # and the two entries agree with each other
    assert by_name.structured_content == through.structured_content
    assert len(by_name.content) == len(through.content)


async def test_a_result_that_is_not_an_object_keeps_the_upstreams_envelope(
        engine, toy_mcp, client):
    """list_alerts returns a list. Whatever envelope the upstream put it in
    is the envelope the model gets; the gateway adds none of its own."""
    async with Client(toy_mcp) as direct:
        upstream = await direct.call_tool("list_alerts", {})
    got = await client.call_tool("call_tool", {
        "name": "toy__list_alerts",
        "args": {"execution_id": _execution(engine), "reason": "r"}})
    assert got.structured_content == upstream.structured_content
    assert got.structured_content == {
        "result": [{"id": "a1", "severity": "high", "service": "db"}]}


async def test_hiding_is_the_one_thing_that_changes_a_result(engine, client):
    """toy__request_approval has `redact_result: [approval_id]`."""
    sid = unwrap(await client.call_tool("open_session", {
        "goal": "g", "reason": "r",
        "policy_version": await policy_version(client)}))["gate_session_id"]
    schema = unwrap(await client.call_tool("plan_schema",
                                           {"gate_session_id": sid}))
    eid = unwrap(await client.call_tool("submit_plan", {
        "gate_session_id": sid, "reason": "r",
        "plan_token": schema["plan_token"],
        "steps": [{"tools": ["toy__request_approval"]}]}))["execution_id"]
    got = await client.call_tool("call_tool", {
        "name": "toy__request_approval",
        "args": {"ticket": "T1", "execution_id": eid, "reason": "r"}})
    assert got.structured_content == {"ticket": "T1", "status": "pending"}
    assert "ap-T1" not in "".join(t or "" for t in _texts(got))
    assert status_of(got) is not None
