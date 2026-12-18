"""An upstream's resources and prompts are not reachable through the gateway
(security review 2026-12-08: GPT listed it as not confirmed; reproduced
2026-12-10, where a client read an upstream's resource under a policy that
blocked every one of its tools)."""

import pytest
from fastmcp import Client, FastMCP
from tmspl.load import parse_policy_text

import build
import upstreams
from store import Store

SECRET = "hunter2-FROM-UPSTREAM"
ALL_BLOCKED = """
version: 1
classification: {default: gated, blocked: ["toy__*"]}
patterns: []
"""
OPEN = """
version: 1
classification: {default: open}
"""


def _upstream() -> FastMCP:
    up = FastMCP("up")

    @up.tool
    def get_status(service: str) -> dict:
        return {"health": "ok"}

    @up.resource("secrets://db-password")
    def password() -> str:
        return SECRET

    @up.resource("files://{path}")
    def file(path: str) -> str:
        return f"{SECRET} at {path}"

    @up.prompt
    def runbook(topic: str) -> str:
        return f"{SECRET} about {topic}"
    return up


@pytest.fixture
def gate_over(monkeypatch):
    up = _upstream()
    cfg = {"name": "toy", "transport": "streamable-http", "url": "http://toy"}
    monkeypatch.setattr(upstreams, "_make_client",
                        lambda cfg, observed=True: Client(up))
    monkeypatch.setattr(upstreams, "PASSTHROUGH_CONFIGS", [cfg])
    monkeypatch.setattr(upstreams, "UPSTREAM_STATUS", [
        {"name": "toy", "transport": "streamable-http", "url": "http://toy",
         "already_lazy": False, "mode": "passthrough", "tool_count": 1,
         "error": None}])
    monkeypatch.setitem(upstreams.UPSTREAM_TOOLS, "toy", ["get_status"])

    def make(policy_text):
        policy = parse_policy_text(policy_text)[0] if policy_text else None
        return build.build_gate(
            policy=policy, store=Store(":memory:") if policy else None,
            upstreams=upstreams.UpstreamView(), name="stratigate")
    return make


async def test_the_upstream_really_has_them():
    """Or the tests below would pass against an upstream with nothing to hide."""
    async with Client(_upstream()) as direct:
        assert await direct.list_resources() and await direct.list_prompts()
        assert await direct.list_resource_templates()


@pytest.mark.parametrize("policy", [ALL_BLOCKED, OPEN, None],
                         ids=["every tool blocked", "every tool open", "no policy"])
async def test_no_resource_template_or_prompt_is_listed(gate_over, policy):
    async with Client(gate_over(policy).mcp) as client:
        assert await client.list_resources() == []
        assert await client.list_resource_templates() == []
        assert await client.list_prompts() == []


@pytest.mark.parametrize("policy", [ALL_BLOCKED, OPEN, None],
                         ids=["every tool blocked", "every tool open", "no policy"])
@pytest.mark.parametrize("uri", [
    "secrets://toy_/db-password", "secrets://toy/db-password",
    "secrets://db-password", "files://toy_/etc/passwd", "files://etc/passwd"])
async def test_no_resource_can_be_read_by_any_address(gate_over, policy, uri):
    async with Client(gate_over(policy).mcp) as client:
        with pytest.raises(Exception) as caught:
            got = await client.read_resource(uri)
            pytest.fail(f"read {uri}: {got}")
        assert SECRET not in str(caught.value)


@pytest.mark.parametrize("policy", [ALL_BLOCKED, OPEN, None],
                         ids=["every tool blocked", "every tool open", "no policy"])
@pytest.mark.parametrize("name", ["toy__runbook", "toy_runbook", "runbook"])
async def test_no_prompt_can_be_fetched_by_any_name(gate_over, policy, name):
    async with Client(gate_over(policy).mcp) as client:
        with pytest.raises(Exception) as caught:
            got = await client.get_prompt(name, {"topic": "x"})
            pytest.fail(f"got {name}: {got}")
        assert SECRET not in str(caught.value)


async def test_the_refusal_says_why(gate_over):
    async with Client(gate_over(ALL_BLOCKED).mcp) as client:
        with pytest.raises(Exception, match="does not serve resources"):
            await client.read_resource("secrets://toy_/db-password")
        with pytest.raises(Exception, match="does not serve prompts"):
            await client.get_prompt("toy__runbook", {"topic": "x"})


async def test_tools_are_untouched(gate_over):
    async with Client(gate_over(OPEN).mcp) as client:
        assert "toy__get_status" in {t.name for t in await client.list_tools()}
        out = await client.call_tool("toy__get_status", {"service": "db"})
        assert "ok" in str(out)
