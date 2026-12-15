"""The gate knows which real tools exist, and is kept up to date.

The policy engine refuses a name that is not a real tool (TOOL_NOT_REGISTERED)
and a tool whose upstream cannot be reached (TOOLS_UNAVAILABLE). It can only
do that if its host tells it what exists. The gateway does, from its upstream
pool, when a host is built and again before every call (`GateHost.sync_tools`),
so an upstream that arrives late, goes down or comes back is seen on the next
call.
"""

import pytest
import pytest_asyncio
import yaml
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server import create_proxy
from tmspl.model import Policy

import upstreams
from conftest import TEST_POLICY_YAML, gated_call, policy_version, unwrap
from gate import GateMiddleware, GateTransform
from host import GateHost


@pytest.fixture
def toy_health():
    """Let a test mark toy down, and put its health back afterwards."""
    yield
    upstreams.HEALTH.pop("toy", None)


@pytest_asyncio.fixture
async def listed(engine, toy_mcp, toy_handle):
    gw = FastMCP("gw-listed")
    gw.mount(create_proxy(Client(toy_mcp), name="toy"), namespace="toy_")
    gw.add_transform(GateTransform())
    gw.add_middleware(GateMiddleware())
    async with Client(gw) as c:
        yield c


async def _started(client) -> str:
    sid = unwrap(await client.call_tool("open_session", {
        "goal": "g", "reason": "r",
        "policy_version": await policy_version(client)}))["gate_session_id"]
    return unwrap(await client.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "diagnose-then-fix",
        "reason": "r"}))["execution_id"]


# ---- what is registered ------------------------------------------------------

def test_an_upstreams_tools_are_registered_under_its_name(engine, toy_handle):
    status, tools = upstreams.tool_sources()["toy"]
    assert status == "complete"
    assert "toy__get_status" in tools and "toy__delete_volume" in tools
    engine.sync_tools()
    assert engine.gate.describe_tool("toy__get_status").classification == "gated"


def test_a_host_starts_knowing_no_tool_it_was_not_told_of(test_policy):
    """Nothing in the pool: the gate has no tools, so none can be called."""
    host = GateHost(test_policy)
    begun = host.gate.begin_call("toy__get_status", {})
    assert begun.refusal.code == "TOOL_NOT_REGISTERED"


def test_a_view_registers_only_its_own_upstreams(test_policy, toy_handle):
    """A profile's gate is told of the upstreams in its view and no others."""
    elsewhere = GateHost(test_policy, view=upstreams.UpstreamView(select=["other"]))
    assert elsewhere.gate.begin_call("toy__get_status", {}).refusal.code \
        == "TOOL_NOT_REGISTERED"
    here = GateHost(test_policy, view=upstreams.UpstreamView(select=["toy"]))
    # known here: refused for want of a session, not for not existing
    assert here.gate.begin_call("toy__get_status", {}).refusal.code \
        != "TOOL_NOT_REGISTERED"


def test_in_process_tools_are_registered_by_namespace(test_policy):
    host = GateHost(test_policy, extra_tools={"mock": ["status", "fix"]})
    assert host.gate.begin_call("mock__status", {}).refusal.code \
        != "TOOL_NOT_REGISTERED"
    assert host.gate.begin_call("mock__nope", {}).refusal.code \
        == "TOOL_NOT_REGISTERED"


# ---- a name that is not a real tool -------------------------------------------

async def test_a_name_the_upstream_does_not_have_is_refused_and_recorded(
        listed, engine):
    with pytest.raises(ToolError, match="TOOL_NOT_REGISTERED"):
        await listed.call_tool("toy__no_such_tool", {})
    rows, total = engine.store.fetch_calls(tool="toy__no_such_tool")
    assert total == 1 and rows[0]["verdict"] == "blocked"


def test_the_report_names_policy_tools_that_do_not_exist(engine, toy_handle):
    raw = yaml.safe_load(TEST_POLICY_YAML)
    raw["rules"]["toy__not_a_tool"] = {"max_calls_per_session": 1}
    engine.set_policy(Policy.model_validate(raw))
    report = engine.tool_report()
    assert "toy__not_a_tool" in report["missing"] and not report["ok"]


# ---- an upstream that arrives, goes away, comes back ---------------------------

async def test_an_upstream_admitted_after_the_host_was_built_is_usable(
        engine, client):
    """`engine` is built before `client` puts toy in the pool. No restart, no
    explicit refresh: the next call sees it."""
    eid = await _started(client)
    out = await gated_call(client, eid, "toy__get_status", service="db")
    assert out["result"]["health"] == "degraded"


async def test_a_down_upstream_is_refused_without_being_charged(
        engine, client, monkeypatch, toy_health):
    """Down, and the re-probe is running, so it will be noticed when it
    returns: calls are refused meanwhile and nothing is counted."""
    eid = await _started(client)
    monkeypatch.setattr(upstreams, "probing", lambda: True)
    upstreams.record_failure("toy", ConnectionError("refused"), probe=True)
    assert upstreams.tool_sources()["toy"][0] == "unavailable"

    with pytest.raises(ToolError, match="TOOLS_UNAVAILABLE"):
        await gated_call(client, eid, "toy__get_status", service="db")

    upstreams.record_ok("toy", probe=True)              # it came back
    out = await gated_call(client, eid, "toy__get_status", service="db")
    assert out["stratigate"]["calls_in_step"] == 1      # the refusal cost nothing


async def test_a_pattern_cannot_start_while_its_upstream_is_down(
        engine, client, monkeypatch, toy_health):
    sid = unwrap(await client.call_tool("open_session", {
        "goal": "g", "reason": "r",
        "policy_version": await policy_version(client)}))["gate_session_id"]
    monkeypatch.setattr(upstreams, "probing", lambda: True)
    upstreams.record_failure("toy", ConnectionError("refused"), probe=True)
    with pytest.raises(ToolError, match="TOOLS_UNAVAILABLE"):
        await client.call_tool("execute_pattern", {
            "gate_session_id": sid, "pattern": "diagnose-then-fix",
            "reason": "r"})


def test_down_with_no_reprobe_still_lets_calls_try(engine, toy_handle,
                                                   monkeypatch, toy_health):
    """With the re-probe off, a call is the only thing that can find the
    upstream back, so it must not be refused before it is tried."""
    monkeypatch.setattr(upstreams, "probing", lambda: False)
    upstreams.record_failure("toy", ConnectionError("refused"), probe=True)
    assert upstreams.tool_sources()["toy"][0] == "complete"
