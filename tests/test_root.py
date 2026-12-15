"""Root is the gateway's own address, and nothing else.

Decided 2026-12-08 (ROADMAP M8): root serves no upstream tools and holds no
policy. It lists the gateway's own tools, which are the session-loop tools
and `ping`. Upstream tools and the policy that governs them exist only under
a profile. A gateway with no profile configured therefore has no upstream
tools at all.
"""

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import router
import upstreams
from app import ROOT
from conftest import unwrap
from test_router import _close, configure, policies  # noqa: F401 (fixture)
from test_security_review import passthrough_toy  # noqa: F401 (fixture)

LOOP_TOOLS = {"get_policy", "open_session", "execute_pattern", "submit_plan",
              "recount", "close_session"}


async def test_root_lists_only_the_gateways_own_tools(toy_handle,
                                                      passthrough_toy):
    """`toy` is in the process's pool twice over here: lazy-wrapped (the
    fixture's handle) and as a passthrough upstream. Neither reaches root."""
    async with Client(ROOT.mcp) as c:
        names = {t.name for t in await c.list_tools()}
    assert "ping" in names and LOOP_TOOLS <= names
    assert not {n for n in names if n.startswith("toy")}
    # The dispatcher is not advertised where there is nothing to dispatch to.
    assert not names & {"find_tools", "describe_tool", "call_tool"}


async def test_root_cannot_reach_an_upstream_tool(toy_handle, passthrough_toy):
    async with Client(ROOT.mcp) as c:
        # `call_tool` stays registered on every gate; here it finds nothing.
        with pytest.raises(ToolError, match="Unknown tool"):
            await c.call_tool("call_tool", {"name": "toy__get_status",
                                            "args": {"service": "db"}})
        # The listed-tool spelling names a tool of an upstream root does not
        # have: refused as outside this address's surface.
        with pytest.raises(ToolError, match="TOOL_NOT_IN_PROFILE"):
            await c.call_tool("toy__get_status", {"service": "db"})
        with pytest.raises(ToolError, match="Unknown tool"):
            await c.call_tool("list_upstreams", {})


async def test_a_session_call_at_root_points_at_a_profile(engine):
    """Even with an engine installed process-wide (which the server no longer
    does), root answers for itself: it has no policy."""
    async with Client(ROOT.mcp) as c:
        for tool, args in (("get_policy", {}),
                           ("open_session", {"goal": "g", "reason": "r",
                                             "policy_version": "pv-x"})):
            with pytest.raises(ToolError, match="root address") as exc:
                await c.call_tool(tool, args)
            assert "profile" in str(exc.value)


async def test_ping_answers_at_root():
    async with Client(ROOT.mcp) as c:
        await c.call_tool("ping", {})


async def test_a_profile_is_where_upstream_tools_are(monkeypatch, policies,
                                                     toy_handle):
    """The same pool, reached through a profile: there the tools exist."""
    configure(monkeypatch, {"ops": {"upstreams": ["toy"],
                                    "policy": str(policies / "open.yaml")}})
    subs = router.build_all(ROOT)
    try:
        assert subs["root"].source is None and subs["root"].engine is None
        async with Client(subs["ops"].gate.mcp) as c:
            out = await c.call_tool("call_tool", {"name": "toy__get_status",
                                                  "args": {"service": "db"}})
            assert unwrap(out)["service"] == "db"
        async with Client(ROOT.mcp) as c:
            with pytest.raises(ToolError, match="Unknown tool"):
                await c.call_tool("call_tool", {"name": "toy__get_status",
                                                "args": {"service": "db"}})
    finally:
        _close(subs)


def test_a_gateway_with_no_profile_is_ready_and_serves_only_root(monkeypatch):
    from starlette.testclient import TestClient
    import profiles
    monkeypatch.setattr(profiles, "PROFILES", {})
    subs = router.build_all(ROOT)
    try:
        assert list(subs) == ["root"]
        with TestClient(router.build_router(subs, "streamable-http")) as c:
            assert c.get("/readyz").json() == {"status": "ok", "gated": False}
            assert c.get("/anything/mcp").status_code == 404
    finally:
        router.SUBGATEWAYS.clear()
