"""The lazy dispatcher (find_tools/describe_tool/call_tool) is advertised only
when at least one upstream is lazy-wrapped. With purely passthrough upstreams
it would just lure clients into routing direct-call tools through call_tool,
so it is hidden."""

import pytest
import pytest_asyncio
import upstreams
from fastmcp import Client
from fastmcp.exceptions import ToolError

from conftest import app_mcp
from conftest import unwrap

DISPATCHER = {"find_tools", "describe_tool", "call_tool"}


async def _tool_names() -> set[str]:
    async with Client(app_mcp) as c:
        return {t.name for t in await c.list_tools()}


async def test_dispatcher_hidden_without_wrapped_upstreams():
    assert not upstreams.WRAPPED_UPSTREAMS  # clean default state
    assert DISPATCHER.isdisjoint(await _tool_names())


async def test_dispatcher_shown_with_a_wrapped_upstream(toy_handle):
    assert DISPATCHER <= await _tool_names()


@pytest_asyncio.fixture
async def passthrough_toy(toy_mcp):
    """Register the toy upstream as PASSTHROUGH (mounted-style handle)."""
    async with Client(toy_mcp) as probe:
        tools = await probe.list_tools()
    handle = upstreams.UpstreamHandle(name="pt", client=Client(toy_mcp),
                                      tools=tools, mode="passthrough")
    upstreams.PASSTHROUGH_HANDLES.append(handle)
    yield handle
    upstreams.PASSTHROUGH_HANDLES.remove(handle)


async def test_call_tool_reaches_passthrough_as_a_fallback(passthrough_toy):
    """With no policy (ungated), call_tool is hidden from the list but still
    reaches a passthrough tool, by its name or by a bare tool name only one
    upstream has. The old "{upstream}_{tool}" spelling is not a name any more."""
    async with Client(app_mcp) as c:
        assert "call_tool" not in {t.name for t in await c.list_tools()}
        for name in ("pt__get_status", "get_status"):
            r = unwrap(await c.call_tool(
                "call_tool", {"name": name, "args": {"service": "db"}}))
            assert r["health"] == "degraded", name
        with pytest.raises(ToolError, match="Unknown tool 'pt_get_status'"):
            await c.call_tool("call_tool", {"name": "pt_get_status",
                                            "args": {"service": "db"}})


async def test_call_tool_unknown_name_enumerates_real_names(passthrough_toy):
    async with Client(app_mcp) as c:
        with pytest.raises(ToolError, match="pt__get_status"):
            await c.call_tool("call_tool", {"name": "numbers_groups_status"})
