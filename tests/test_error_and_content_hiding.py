"""An upstream's error text and its extra content blocks (security review
2026-12-08, finding 7).

Hiding was applied to a successful result's data and to nothing else. An
upstream that repeated an injected argument in an error handed it to the
model, and a text block beside the data was passed on unread.
"""

import json

import pytest
import yaml
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.tools.tool import ToolResult
from mcp.types import TextContent
from tmspl.model import Policy

from conftest import gated_call, policy_version, unwrap

KEY = "sk-live-SECRET99"
SSN = "123-45-6789"

POLICY = """
classification: {default: gated}
loop_guard: {max_repeat_identical: 9}
patterns:
  - name: work
    steps:
      - {tools: ["toy__*"], max_calls: 30}
rules:
  toy__vault_get: {redact_result: [key]}
  toy__charge:
    inject_args: {api_key: {tools: [toy__vault_get], path: key}}
  toy__person: {redact_result: [ssn]}
  toy__lookup:
    redact_result: [{path: ssn, alias: person, redeem_at: [toy__check.who]}]
  toy__strict: {hide_errors: true}
"""


@pytest.fixture
def test_policy() -> Policy:
    return Policy.model_validate(yaml.safe_load(POLICY))


@pytest.fixture
def toy_mcp() -> FastMCP:
    toy = FastMCP("toy")

    @toy.tool
    def vault_get() -> dict:
        return {"key": KEY, "kind": "api"}

    @toy.tool
    def charge(amount: int, api_key: str = "") -> dict:
        raise ToolError(f"invalid request: api_key={api_key} not permitted "
                        f"for amount {amount}")

    @toy.tool
    def person(chatty: bool = True) -> ToolResult:
        """Structured data without the number; a text block that has it."""
        return ToolResult(
            content=[TextContent(type="text", text=f"Ann Lee, SSN {SSN}")],
            structured_content={"name": "ann"})

    @toy.tool
    def lookup() -> dict:
        return {"name": "ann", "ssn": SSN}

    @toy.tool
    def check(who: str) -> dict:
        raise ToolError(f"no record for {who} in region 7")

    @toy.tool
    def strict(x: int = 0) -> dict:
        raise ToolError("backend at /etc/internal/db.conf refused: token=abc")

    @toy.tool
    def plain(thing: str) -> dict:
        raise ToolError(f"no such thing: {thing}")

    @toy.tool
    def notes() -> ToolResult:
        """No hiding rule: its blocks are the upstream's to send."""
        return ToolResult(
            content=[TextContent(type="text", text="first"),
                     TextContent(type="text", text="second")],
            structured_content={"n": 2})

    return toy


async def _started(client) -> tuple[str, str]:
    sid = unwrap(await client.call_tool("open_session", {
        "goal": "g", "reason": "r",
        "policy_version": await policy_version(client)}))["gate_session_id"]
    eid = unwrap(await client.call_tool("execute_pattern", {
        "gate_session_id": sid, "pattern": "work", "reason": "r"}))["execution_id"]
    return sid, eid


async def _error(client, eid, tool, **args) -> str:
    with pytest.raises(ToolError) as caught:
        await gated_call(client, eid, tool, **args)
    return str(caught.value)


async def _ledger(client, sid) -> str:
    return json.dumps(unwrap(await client.call_tool(
        "get_ledger", {"gate_session_id": sid, "page_size": 50})))


# ---- leak 1: error text ------------------------------------------------------------

async def test_an_injected_argument_is_cut_out_of_the_error(client, engine):
    sid, eid = await _started(client)
    await gated_call(client, eid, "toy__vault_get")
    said = await _error(client, eid, "toy__charge", amount=40)
    assert KEY not in said
    # the rest of the upstream's words are still there for the model
    assert "api_key=[hidden] not permitted for amount 40" in said
    assert KEY not in await _ledger(client, sid)
    # the operator's record keeps what the upstream said
    rows, _ = engine.store.fetch_calls(tool="toy__charge")
    assert KEY in json.dumps(rows)


async def test_a_value_known_by_a_stand_in_comes_back_as_the_stand_in(client, engine):
    sid, eid = await _started(client)
    token = (await gated_call(client, eid, "toy__lookup"))["result"]["ssn"]
    assert token.startswith("person-")
    said = await _error(client, eid, "toy__check", who=token)
    assert SSN not in said
    assert f"no record for {token} in region 7" in said
    assert SSN not in await _ledger(client, sid)


async def test_hide_errors_withholds_the_whole_text(client, engine):
    sid, eid = await _started(client)
    said = await _error(client, eid, "toy__strict")
    assert "the tool reported an error" in said and "not shown" in said
    for piece in ("/etc/internal", "token=abc", "refused"):
        assert piece not in said
    assert "/etc/internal" not in await _ledger(client, sid)
    rows, _ = engine.store.fetch_calls(tool="toy__strict")
    assert "/etc/internal" in json.dumps(rows)          # the operator's


async def test_an_error_with_nothing_hidden_is_the_upstream_s_own(client, engine):
    sid, eid = await _started(client)
    said = await _error(client, eid, "toy__plain", thing="widget")
    assert "no such thing: widget" in said
    assert "no such thing: widget" in await _ledger(client, sid)


async def test_the_failed_call_is_still_recorded_as_failed(client, engine):
    sid, eid = await _started(client)
    await gated_call(client, eid, "toy__vault_get")
    await _error(client, eid, "toy__charge", amount=1)
    rows, _ = engine.store.fetch_calls(tool="toy__charge")
    assert [r["ok"] for r in rows] == [False]


# ---- leak 2: content blocks beside the data ---------------------------------------

async def _raw_call(client, eid, tool, **args):
    return await client.call_tool("call_tool", {
        "name": tool, "args": {**args, "execution_id": eid, "reason": "r"}})


async def test_a_text_block_beside_the_data_is_not_passed_on(client, engine):
    """The data has no `ssn` to hide, so hiding changes nothing in it; the
    text block the upstream sent beside it used to go to the model as it was."""
    _, eid = await _started(client)
    result = await _raw_call(client, eid, "toy__person")
    texts = [b.text for b in result.content if getattr(b, "text", None)]
    assert all(SSN not in t and "Ann Lee" not in t for t in texts)
    assert SSN not in json.dumps(result.structured_content)
    assert unwrap(result) == {"name": "ann"}
    assert any(t.startswith("[stratigate] ") for t in texts)   # status still added


async def test_a_tool_with_nothing_hidden_keeps_its_own_blocks(client, engine):
    _, eid = await _started(client)
    result = await _raw_call(client, eid, "toy__notes")
    texts = [b.text for b in result.content if getattr(b, "text", None)]
    assert texts[:2] == ["first", "second"]
