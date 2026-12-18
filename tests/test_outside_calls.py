"""The outside calls a policy asks for, made by the gateway.

TMSPL decides when a call is owed and builds it (its own suite covers that:
test_linkages, test_http_check, test_approvals). What is the GATEWAY's, and
tested here, is carrying them out: calling the upstream tool, making the HTTP
request, reporting how it went, and keeping approval requests for a person.
"""

import json

import httpx
import pytest
import pytest_asyncio
import yaml
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from tmspl.model import Policy

import outbound
import upstreams
from conftest import app_mcp
from conftest import gated_call, policy_version, unwrap
from current import set_engine
from host import GateHost
from store import Store

MIRRORED: list[dict] = []

POLICY = """
classification: {default: gated}
outbound: {allowlist: ["https://checks.test"]}
loop_guard: {max_repeat_identical: 5}
linkages:
  - name: mirror-open
    trigger: open_session
    call: {mcp: ops__open_record, outside_the_gate: true}
    map: {external_id: result.gate_session_id, goal: args.goal}
http_checks:
  migration-ok:
    url: "https://checks.test/validate"
    expect: {path: verdict, equals: pass}
approvals:
  change: {max_actions: 3}
patterns:
  - name: migrate
    steps:
      - {name: change, tools: [ops__migrate]}
      - {name: land, tools: [ops__commit], min_calls: 0}
  - name: remediate
    steps:
      - {name: look, tools: [ops__status]}
      - {name: fix, tools: [ops__drain], approval: change}
rules:
  ops__migrate:
    http_check: {check: migration-ok, gates: [ops__commit]}
"""


def _build_ops() -> FastMCP:
    ops = FastMCP("ops")

    @ops.tool
    def open_record(external_id: str = "", goal: str = "") -> dict:
        """Record a mirrored session open."""
        MIRRORED.append({"external_id": external_id, "goal": goal})
        return {"ok": True, "private": "LINKAGE-REPLY-SECRET"}

    @ops.tool
    def status(service: str = "api") -> dict:
        """Report health."""
        return {"service": service, "health": "degraded"}

    @ops.tool
    def drain(node: str = "") -> dict:
        """Drain a node."""
        return {"drained": node}

    @ops.tool
    def migrate(name: str = "") -> dict:
        """Run a migration."""
        return {"rows": 3}

    @ops.tool
    def commit() -> dict:
        """Commit."""
        return {"committed": True}

    return ops


@pytest_asyncio.fixture
async def ops_host(tmp_path):
    MIRRORED.clear()
    ops = _build_ops()
    async with Client(ops) as probe:
        tools = await probe.list_tools()
    handle = upstreams.UpstreamHandle(name="ops", client=Client(ops), tools=tools)
    upstreams.WRAPPED_UPSTREAMS.append(handle)
    store = Store(tmp_path / "outside.db")
    host = GateHost(Policy.model_validate(yaml.safe_load(POLICY)), store,
                    upstream_names=lambda: ["ops"])
    set_engine(host)
    try:
        yield host
    finally:
        set_engine(None)
        store.close()
        upstreams.WRAPPED_UPSTREAMS.remove(handle)
        outbound.set_transport(None)


async def _open(client) -> str:
    return unwrap(await client.call_tool("open_session", {
        "goal": "map ACME", "reason": "r",
        "policy_version": await policy_version(client)}))["gate_session_id"]


async def _start(client, sid: str, pattern: str) -> str:
    return unwrap(await client.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": pattern,
        "reason": "r"}))["execution_id"]


# ---- linkages --------------------------------------------------------------

async def test_a_session_call_makes_its_linked_upstream_call(ops_host):
    async with Client(app_mcp) as client:
        sid = await _open(client)
    assert MIRRORED == [{"external_id": sid, "goal": "map ACME"}]
    # reported back, so nothing is left owed, and it is in the record
    assert ops_host.gate.due_calls(sid) == []
    rows, _ = ops_host.store.fetch_calls(
        session_id=sid, tool="stratigate.linkage:mirror-open")
    assert [r["ok"] for r in rows] == [False, True]     # owed, then made


async def test_a_linked_call_is_the_gateways_own_and_is_not_gated(ops_host):
    """ops__open_record is gated by the policy, and the linkage still
    reaches it: it is the gateway's call, not the model's."""
    assert ops_host.classify("ops__open_record") == "gated"
    async with Client(app_mcp) as client:
        await _open(client)
    assert len(MIRRORED) == 1


async def test_a_hard_linkage_that_fails_is_shown_to_the_caller(ops_host):
    raw = yaml.safe_load(POLICY)
    raw["linkages"][0].update(call={"mcp": "ops__no_such_tool", "outside_the_gate": True}, on_error="fail")
    ops_host.set_policy(Policy.model_validate(raw))
    async with Client(app_mcp) as client:
        with pytest.raises(ToolError, match="stratigate_linkage_error"):
            await _open(client)


# ---- http checks -----------------------------------------------------------

async def test_an_http_check_is_made_and_its_verdict_gates_the_next_tool(ops_host):
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"verdict": "pass"})

    outbound.set_transport(httpx.MockTransport(handler))
    async with Client(app_mcp) as client:
        sid = await _open(client)
        eid = await _start(client, sid, "migrate")
        out = await gated_call(client, eid, "ops__migrate", name="a")
        assert out["result"] == {"rows": 3}
        [verdict] = out["stratigate"]["validations"]
        assert verdict["verdict"] == "pass" and verdict["gates"] == ["ops__commit"]
        assert seen and seen[0]["tool"] == "ops__migrate"
        assert (await gated_call(client, eid, "ops__commit"))["result"] == {
            "committed": True}


async def test_a_failed_http_check_holds_what_it_gates(ops_host):
    outbound.set_transport(httpx.MockTransport(
        lambda request: httpx.Response(200, json={"verdict": "no"})))
    async with Client(app_mcp) as client:
        sid = await _open(client)
        eid = await _start(client, sid, "migrate")
        out = await gated_call(client, eid, "ops__migrate", name="a")
        assert out["stratigate"]["validations"][0]["verdict"] == "fail"
        with pytest.raises(ToolError, match="PREREQ_UNMET"):
            await gated_call(client, eid, "ops__commit")


async def test_an_unreachable_checker_is_a_failed_check_not_a_crash(ops_host):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    outbound.set_transport(httpx.MockTransport(handler))
    async with Client(app_mcp) as client:
        sid = await _open(client)
        eid = await _start(client, sid, "migrate")
        out = await gated_call(client, eid, "ops__migrate", name="a")
        assert out["result"] == {"rows": 3}        # the tool's result stands
        assert out["stratigate"]["validations"][0]["verdict"] == "fail"


# ---- what the model is shown of them (security review, finding 15) ---------

async def test_the_model_is_not_shown_what_a_linked_call_answered(ops_host):
    async with Client(app_mcp) as client:
        sid = await _open(client)
        ledger = unwrap(await client.call_tool(
            "get_ledger", {"gate_session_id": sid}))
    assert "LINKAGE-REPLY-SECRET" not in json.dumps(ledger, default=str)
    made = [e for e in ledger["entries"]
            if e["tool"] == "stratigate.linkage:mirror-open" and e["ok"]]
    assert len(made) == 1 and made[0]["result"].startswith("[not shown")
    # the operator's record keeps it
    rows, _ = ops_host.store.fetch_calls(
        session_id=sid, tool="stratigate.linkage:mirror-open")
    assert "LINKAGE-REPLY-SECRET" in json.dumps(rows, default=str)


async def test_the_model_is_not_shown_what_a_checker_answered(ops_host):
    outbound.set_transport(httpx.MockTransport(
        lambda request: httpx.Response(200, json={
            "verdict": "CHECK-VERDICT-SECRET", "private": "CHECK-REPLY-SECRET"})))
    async with Client(app_mcp) as client:
        sid = await _open(client)
        eid = await _start(client, sid, "migrate")
        out = await gated_call(client, eid, "ops__migrate", name="a")
        ledger = unwrap(await client.call_tool(
            "get_ledger", {"gate_session_id": sid}))
    # it is told which check ran and that it did not pass, and no more
    [verdict] = out["stratigate"]["validations"]
    assert verdict["verdict"] == "fail" and verdict["check"] == "migration-ok"
    for shown in (out, ledger):
        text = json.dumps(shown, default=str)
        assert "CHECK-VERDICT-SECRET" not in text
        assert "CHECK-REPLY-SECRET" not in text
    rows, _ = ops_host.store.fetch_calls(
        session_id=sid, tool="validate:ops__migrate")
    assert "CHECK-REPLY-SECRET" in json.dumps(rows, default=str)


async def test_a_hard_linkage_that_fails_does_not_show_what_was_answered(ops_host):
    raw = yaml.safe_load(POLICY)
    raw["linkages"][0].update(
        call={"http": {"url": "https://checks.test/hook"}}, on_error="fail")
    ops_host.set_policy(Policy.model_validate(raw))
    outbound.set_transport(httpx.MockTransport(
        lambda request: httpx.Response(500, text="LINKAGE-ERROR-SECRET")))
    async with Client(app_mcp) as client:
        with pytest.raises(ToolError) as caught:
            await _open(client)
    assert "stratigate_linkage_error" in str(caught.value)
    assert "LINKAGE-ERROR-SECRET" not in str(caught.value)


# ---- approvals -------------------------------------------------------------

async def test_an_approval_request_waits_on_the_queue_until_a_person_decides(ops_host):
    async with Client(app_mcp) as client:
        sid = await _open(client)
        eid = await _start(client, sid, "remediate")
        await gated_call(client, eid, "ops__status")
        declared = unwrap(await client.call_tool("declare_actions", {
            "execution_id": eid, "reason": "drain n7",
            "actions": [{"tool": "ops__drain", "args": {"node": "n7"}}]}))
        [pending] = ops_host.approvals.list("pending")
        assert pending["id"] == declared["approvals"][0]["request_id"]
        assert pending["bundle_id"] == declared["bundle_id"]
        assert pending["session_id"] == sid and pending["name"] == "change"
        assert pending["payload"]["actions"] == [
            {"tool": "ops__drain", "args": {"node": "n7"},
             "for_this_approval": True}]

        with pytest.raises(ToolError, match="BUNDLE_UNAPPROVED"):
            await gated_call(client, eid, "ops__drain", node="n7")

        decided = ops_host.approvals.decide(pending["id"], True, by="sam")
        assert decided["status"] == "approved" and decided["decided_by"] == "sam"
        assert ops_host.approvals.list("pending") == []
        # the declared arguments are used, whatever is passed now
        out = await gated_call(client, eid, "ops__drain", node="HACKED")
        assert out["result"] == {"drained": "n7"}


async def test_a_denied_approval_keeps_the_action_refused(ops_host):
    async with Client(app_mcp) as client:
        sid = await _open(client)
        eid = await _start(client, sid, "remediate")
        await gated_call(client, eid, "ops__status")
        await client.call_tool("declare_actions", {
            "execution_id": eid, "reason": "drain n7",
            "actions": [{"tool": "ops__drain", "args": {"node": "n7"}}]})
        [pending] = ops_host.approvals.list("pending")
        ops_host.approvals.decide(pending["id"], False, by="sam", note="no")
        with pytest.raises(ToolError):
            await gated_call(client, eid, "ops__drain", node="n7")
        with pytest.raises(ValueError):          # one decision per request
            ops_host.approvals.decide(pending["id"], True)


# ---- a call whose reply is lost (security review, finding 19) ----------------

import gate as call_path
from fastmcp.exceptions import ToolError as UpstreamToolError


async def _approved_drain(client, ops_host):
    sid = await _open(client)
    eid = await _start(client, sid, "remediate")
    await gated_call(client, eid, "ops__status")
    await client.call_tool("declare_actions", {
        "execution_id": eid, "reason": "drain n7",
        "actions": [{"tool": "ops__drain", "args": {"node": "n7"}}]})
    [pending] = ops_host.approvals.list("pending")
    ops_host.approvals.decide(pending["id"], True, by="sam")
    return sid, eid


def _raising(exc):
    sent = []

    async def invoke(arguments):
        sent.append(arguments)
        raise exc
    return invoke, sent


async def _trigger(eid, invoke):
    return await call_path.run_upstream_call(
        "ops__drain", {"execution_id": eid, "reason": "r"}, invoke)


def _wrapped(cause: Exception) -> Exception:
    """What the MCP server raises when the proxy's call to the upstream
    goes wrong: a ToolError raised from the real exception."""
    try:
        raise UpstreamToolError("Error calling tool") from cause
    except UpstreamToolError as exc:
        return exc


LOST = {
    "a timeout": TimeoutError("no reply in 30s"),
    "a dropped connection": ConnectionResetError("peer reset"),
    "the proxy's call timing out": _wrapped(TimeoutError("timed out")),
    "something unexpected": RuntimeError("boom"),
}


@pytest.mark.parametrize("lost", list(LOST.values()), ids=list(LOST))
async def test_an_approved_call_whose_reply_is_lost_does_not_run_again(
        ops_host, lost):
    async with Client(app_mcp) as client:
        sid, eid = await _approved_drain(client, ops_host)
        invoke, sent = _raising(lost)
        with pytest.raises(ToolError, match="OUTCOME_UNKNOWN"):
            await _trigger(eid, invoke)
        assert sent == [{"node": "n7"}]             # it was sent, as approved
        # it may have run: the approval is spent, and a retry is refused
        with pytest.raises(ToolError, match="NOT_IN_BUNDLE"):
            await gated_call(client, eid, "ops__drain", node="n7")
    rows = ops_host.gate.ledger(sid, tool="ops__drain")
    verdicts = [r.get("verdict") for r in rows["entries"]]
    assert "unknown" in verdicts and "failed" not in verdicts, rows


async def test_an_approved_call_the_upstream_answered_with_an_error_may_be_retried(
        ops_host):
    async with Client(app_mcp) as client:
        _, eid = await _approved_drain(client, ops_host)
        invoke, _ = _raising(UpstreamToolError("node not found"))
        with pytest.raises(ToolError, match="node not found"):
            await _trigger(eid, invoke)
        out = await gated_call(client, eid, "ops__drain", node="n7")
        assert out["result"] == {"drained": "n7"}


async def test_an_approved_call_that_was_never_sent_may_be_retried(ops_host):
    refused = ConnectionRefusedError("upstream is down")
    upstreams.mark_not_sent(refused)
    for exc in (refused, _wrapped(refused)):       # as raised, and as wrapped
        assert call_path.outcome_of_error(exc).kind == "not_run"
    async with Client(app_mcp) as client:
        _, eid = await _approved_drain(client, ops_host)
        invoke, _ = _raising(_wrapped(refused))
        with pytest.raises(ToolError):
            await _trigger(eid, invoke)
        out = await gated_call(client, eid, "ops__drain", node="n7")
        assert out["result"] == {"drained": "n7"}


async def test_a_client_that_cannot_connect_marks_the_call_as_never_sent():
    """The mark is put on by the upstream client itself, where it is known."""
    client = upstreams._make_client({"name": "gone",
                                     "url": "http://127.0.0.1:9/mcp"})
    with pytest.raises(Exception) as caught:
        async with client:
            pass
    assert upstreams.never_sent(caught.value)
