"""What a policy asks of a tool's arguments is shown in the schema the model
is given, and enforced when the call is made (dev-note 0020, phases 2 and 3).
The schema is advice: a client that ignores it is refused all the same."""

import json

import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from tmspl.load import parse_policy_text

import adminlog
import build
import upstreams
from store import Store

POLICY = """
version: 1
classification: {default: gated}
patterns:
  - name: work
    steps: [{tools: ["toy__*"], max_calls: 9}]
rules:
  toy__scale:
    hide_params: [token]
    args:
      namespace: {one_of: [dev, staging], required: true}
      replicas: {at_most: 10, note: more than ten needs a change request}
      service: {like: "api-*"}
      colour: {equals: blue}
"""


def _upstream() -> FastMCP:
    up = FastMCP("up")

    @up.tool
    def scale(service: str, namespace: str = "prod", replicas: int = 1,
              token: str = "") -> dict:
        """Scale a service."""
        return {"scaled": service, "namespace": namespace, "replicas": replicas}
    return up


@pytest.fixture
def gate_over(monkeypatch):
    up = _upstream()
    cfg = {"name": "toy", "transport": "streamable-http", "url": "http://toy"}
    monkeypatch.setattr(upstreams, "_make_client", lambda cfg, observed=True: Client(up))
    monkeypatch.setattr(upstreams, "PASSTHROUGH_CONFIGS", [cfg])
    monkeypatch.setattr(upstreams, "UPSTREAM_STATUS", [
        {"name": "toy", "transport": "streamable-http", "url": "http://toy",
         "already_lazy": False, "mode": "passthrough", "tool_count": 1, "error": None}])
    monkeypatch.setitem(upstreams.UPSTREAM_TOOLS, "toy", ["scale"])

    def make(policy_text=POLICY):
        return build.build_gate(policy=parse_policy_text(policy_text)[0],
                                store=Store(":memory:"),
                                upstreams=upstreams.UpstreamView(), name="stratigate")
    return make


@pytest.fixture
def logged(monkeypatch):
    seen = []
    monkeypatch.setattr(adminlog, "record", lambda event, **f: seen.append((event, f)))
    return seen


async def _schema(gate, name="toy__scale"):
    async with Client(gate.mcp) as client:
        [tool] = [t for t in await client.list_tools() if t.name == name]
    return tool.inputSchema


async def test_the_listed_tool_shows_what_the_policy_allows(gate_over, logged):
    schema = await _schema(gate_over())
    props = schema["properties"]
    assert props["namespace"]["enum"] == ["dev", "staging"]
    assert props["replicas"]["maximum"] == 10
    assert "[policy] more than ten needs a change request." in props["replicas"]["description"]
    assert "[policy] must be like 'api-*'." in props["service"]["description"]
    assert "token" not in props                                  # hidden, as before
    assert {"service", "namespace"} <= set(schema["required"])
    assert {"execution_id", "reason"} <= set(props)               # the gate's own, still added


async def test_describe_tool_shows_the_same(gate_over, logged):
    gate = gate_over()
    listed = await _schema(gate)
    async with Client(gate.mcp) as client:
        names = {t.name for t in await client.list_tools()}
        if "describe_tool" not in names:
            pytest.skip("this gate advertises its tools directly")
        out = await client.call_tool("describe_tool", {"name": "toy__scale"})
    described = json.loads(out.content[0].text)["input_schema"]
    assert described["properties"]["namespace"] == listed["properties"]["namespace"]


async def test_a_call_that_ignores_the_schema_is_refused_all_the_same(gate_over, logged):
    gate = gate_over()
    sid = gate.engine.gate.open_session("g", "r", gate.engine.policy_version_id)["gate_session_id"]
    eid = gate.engine.gate.start_pattern(sid, "work", "r", "i")["execution_id"]
    async with Client(gate.mcp) as client:
        async def call(**args):
            return await client.call_tool("toy__scale", {
                **args, "execution_id": eid, "reason": "r"})
        with pytest.raises(ToolError, match="ARG_CONDITION_UNMET.*replicas.*at most 10.*sent 50"):
            await call(service="api-a", namespace="dev", replicas=50)
        with pytest.raises(ToolError, match="ARG_CONDITION_UNMET.*no `namespace` argument"):
            await call(service="api-a", replicas=2)               # the tool's default would be prod
        with pytest.raises(ToolError, match="ARG_CONDITION_UNMET.*service"):
            await call(service="db", namespace="dev")
        out = await call(service="api-a", namespace="dev", replicas=2)
        assert "api-a" in str(out)
    rows, _ = gate.store.fetch_calls(tool="toy__scale")
    assert sorted(r["verdict"] for r in rows) == ["allowed", "blocked", "blocked", "blocked"]


async def test_what_the_tool_s_schema_says_about_the_policy_is_logged_once(gate_over, logged):
    gate = gate_over()
    await _schema(gate)
    await _schema(gate)
    warned = [(f["code"], f["tool"]) for event, f in logged
              if event == "policy.arg_condition_warning"]
    # `colour` is not an argument of the tool; `replicas` is optional and not
    # marked required, so its limit is skipped when it is left out
    assert sorted(warned) == [("ARG_CONDITION_SKIPPABLE", "toy__scale"),
                              ("ARG_NOT_IN_SCHEMA", "toy__scale")]
    [skippable] = [f["message"] for e, f in logged if f.get("code") == "ARG_CONDITION_SKIPPABLE"]
    assert "'replicas'" in skippable and "required: true" in skippable


async def test_a_tool_with_no_conditions_is_shown_as_before(gate_over, logged):
    plain = POLICY.split("rules:")[0]
    schema = await _schema(gate_over(plain))
    assert "enum" not in schema["properties"]["namespace"]
    assert "token" in schema["properties"]
    assert logged == [] or all(e != "policy.arg_condition_warning" for e, _ in logged)


WIDER = """
version: 1
classification: {default: gated}
patterns:
  - name: work
    steps:
      - tools: [toy__scale]
        args: {toy__scale: {replicas: {at_most: 50}}}
rules:
  toy__scale:
    args: {replicas: {at_most: 10, required: true}}
"""


async def test_a_step_that_reaches_outside_a_rule_is_reported_when_the_policy_is_put_in_force(
        gate_over, logged):
    gate = gate_over()
    out = gate.engine.set_policy(parse_policy_text(WIDER)[0], source="test")
    [warning] = out["warnings"]
    assert "only `replicas` at most 10 can pass" in warning
    assert [f["message"] for event, f in logged if event == "policy.warning"] == [warning]
    # and the model is shown the rule's limit, not the step's
    assert (await _schema(gate))["properties"]["replicas"]["maximum"] == 10
