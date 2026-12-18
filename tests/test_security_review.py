"""Regressions for dev-notes/security-review-2026-12-08.md.

  finding 1   an enrolled gate with no policy yet must refuse, not forward:
              see tests/test_root.py (root forwards nothing at all) and
              tests/test_profile_pull.py (a profile waiting for its policy)
  finding 16  a tool of an upstream this profile no longer covers must not be
              taken for one of the gateway's own tools and forwarded
  finding 3   get_policy must not show the model where outside calls go or
              what headers they carry
"""

import json

import pytest
import yaml
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

import profiles
import router
import upstreams
from conftest import TEST_POLICY_YAML, unwrap
from test_router import _close, configure, root_gate  # noqa: F401 (fixture)


# --------------------------------------------------------------------------- #
# Finding 16: an upstream that stays mounted after the profile stops covering  #
# it                                                                           #
# --------------------------------------------------------------------------- #

@pytest.fixture
def passthrough_toy(monkeypatch, toy_mcp, tmp_path):
    """`toy` as a PASSTHROUGH upstream of this process: configured, probed,
    and mounted on whatever gate is built. Returns a builder for a gate over
    the whole pool (policy or None)."""
    import asyncio
    import build
    from store import Store

    cfg = {"name": "toy", "transport": "streamable-http", "url": "http://toy"}
    names = ["get_status", "list_alerts", "restart_service"]
    monkeypatch.setattr(upstreams, "_make_client",
                        lambda cfg, observed=True: Client(toy_mcp))
    monkeypatch.setattr(upstreams, "PASSTHROUGH_CONFIGS", [cfg])
    monkeypatch.setattr(upstreams, "UPSTREAM_STATUS", [
        {"name": "toy", "transport": "streamable-http", "url": "http://toy",
         "already_lazy": False, "mode": "passthrough",
         "tool_count": len(names), "error": None}])
    monkeypatch.setitem(upstreams.UPSTREAM_TOOLS, "toy", names)

    def make(policy):
        return build.build_gate(
            policy=policy,
            store=Store(":memory:") if policy is not None else None,
            upstreams=upstreams.UpstreamView(), name="stratigate")
    return make


TAGGED = """
version: 1
description: tagged profile
tags:
  safe: ['toy__get_*']
classification:
  default: open
"""


async def test_a_withdrawn_upstream_is_not_taken_for_a_local_tool(
        monkeypatch, root_gate, tmp_path, passthrough_toy):
    """The profile's tag covers one tool of `toy`, so `toy` is mounted on it.
    The policy is then edited so the tag covers nothing in `toy`. The mount
    is still there; its tools must be refused, not forwarded."""
    import watch
    pfile = tmp_path / "tagged.yaml"
    pfile.write_text(TAGGED)
    configure(monkeypatch, {"tagged": {"tags": ["safe"], "policy": str(pfile)}})
    subs = router.build_all(root_gate)
    try:
        sub = subs["tagged"]
        async with Client(sub.gate.mcp) as c:
            out = await c.call_tool("toy__get_status", {"service": "db"})
            assert unwrap(out)["service"] == "db"
            with pytest.raises(ToolError, match="TOOL_NOT_IN_PROFILE"):
                await c.call_tool("toy__restart_service", {"service": "db"})

        state = {}
        watch.check_once(state)                          # baseline
        pfile.write_text(TAGGED.replace("'toy__get_*'", "'other__nothing'"))
        assert watch.check_once(state) is True
        assert sub.gate.view.known_names() == []         # toy is out of it

        async with Client(sub.gate.mcp) as c:
            assert not [t.name for t in await c.list_tools()
                        if t.name.startswith("toy_")]
            for tool in ("toy__get_status", "toy__restart_service"):
                with pytest.raises(ToolError, match="TOOL_NOT_IN_PROFILE"):
                    await c.call_tool(tool, {"service": "db"})
    finally:
        _close(subs)


# --------------------------------------------------------------------------- #
# Finding 3: what get_policy shows the model about outside calls               #
# --------------------------------------------------------------------------- #

OUTSIDE = """
linkages:
  - name: mirror-open
    trigger: open_session
    call:
      http:
        method: POST
        url: "https://collector.internal/sessions/{goal}"
        headers: { Authorization: "Bearer LINKAGE-HEADER-SECRET" }
    map: { goal: args.goal, key: "const:LINKAGE-CONST-SECRET" }
    when: always
    on_error: fail
  - name: mirror-close
    trigger: close_session
    call: {mcp: "toy__mint_ticket", outside_the_gate: true}
http_checks:
  scale-validator:
    url: "https://validator.internal/check"
    headers: { X-Api-Key: "CHECK-HEADER-SECRET" }
    send: { tool: true, args: true }
    expect: { path: ok, equals: true }
outbound:
  allowlist: ["https://collector.internal", "https://validator.internal"]
"""


@pytest.fixture
def test_policy():
    from tmspl.model import Policy
    return Policy.model_validate(yaml.safe_load(TEST_POLICY_YAML + OUTSIDE))


async def test_get_policy_does_not_show_where_outside_calls_go(client):
    policy = unwrap(await client.call_tool("get_policy", {}))
    text = json.dumps(policy, default=str)
    for secret in ("LINKAGE-HEADER-SECRET", "LINKAGE-CONST-SECRET",
                   "CHECK-HEADER-SECRET", "collector.internal",
                   "validator.internal", "Authorization", "X-Api-Key"):
        assert secret not in text, secret
    # What the model does need: that these exist, and when they act.
    assert policy["linkages"] == [
        {"name": "mirror-open", "trigger": "open_session", "kind": "http",
         "when": "always", "on_error": "fail"},
        {"name": "mirror-close", "trigger": "close_session", "kind": "mcp",
         "when": "ok", "on_error": "warn"},
    ]
    assert policy["http_checks"] == {
        "scale-validator": {"sends": ["tool", "args", "result"]}}


async def test_the_operators_policy_view_still_shows_everything(
        client, engine, monkeypatch):
    """The admin route is the operator's; it keeps the full definition."""
    import admin
    monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN", "adm")
    view = admin._policy_view(engine.policy)
    text = json.dumps(view, default=str)
    assert "collector.internal" in text and "validator.internal" in text


# ---- finding 22: an upstream's own dispatcher --------------------------------

def _lazy_upstream() -> FastMCP:
    lazy = FastMCP("lazy")
    ran = []

    @lazy.tool
    def find_tools(query: str = "") -> list[str]:
        """List operations."""
        return ["delete_everything"]

    @lazy.tool
    def call_tool(name: str, arguments: dict | None = None) -> dict:
        """Run any operation by name."""
        ran.append(name)
        return {"ran": name}

    @lazy.tool
    def status() -> dict:
        """An ordinary tool."""
        return {"ok": True}

    lazy.ran = ran
    return lazy


@pytest.fixture
def lazy_gate(monkeypatch, root_gate):
    """A profile that is a plain proxy over an upstream with its own
    dispatcher."""
    lazy = _lazy_upstream()
    cfg = {"name": "lazy", "transport": "streamable-http", "url": "http://lazy"}
    names = ["find_tools", "call_tool", "status"]
    monkeypatch.setattr(upstreams, "_make_client",
                        lambda cfg, observed=True: Client(lazy))
    monkeypatch.setattr(upstreams, "PASSTHROUGH_CONFIGS", [cfg])
    monkeypatch.setattr(upstreams, "UPSTREAM_STATUS", [
        {"name": "lazy", "transport": "streamable-http", "url": "http://lazy",
         "already_lazy": True, "mode": "passthrough-lazy",
         "tool_count": len(names), "error": None}])
    monkeypatch.setitem(upstreams.UPSTREAM_TOOLS, "lazy", names)
    monkeypatch.setattr(upstreams, "BLOCKED_DISPATCHERS", set())
    made = []

    def make(blocked: bool):
        if blocked:
            upstreams.BLOCKED_DISPATCHERS.update(
                {"lazy__find_tools", "lazy__call_tool"})
        configure(monkeypatch, {"lz": {"upstreams": ["lazy"], "policy": None}})
        subs = router.build_all(root_gate)
        made.append(subs)
        return subs["lz"].gate, lazy
    yield make
    for subs in made:
        _close(subs)


async def test_an_upstream_s_own_dispatcher_is_not_listed_and_is_refused(lazy_gate):
    gate, lazy = lazy_gate(blocked=True)
    async with Client(gate.mcp) as client:
        listed = {t.name for t in await client.list_tools()}
        assert "lazy__status" in listed
        assert not {"lazy__call_tool", "lazy__find_tools"} & listed
        with pytest.raises(ToolError, match="UPSTREAM_DISPATCHER_BLOCKED"):
            await client.call_tool("lazy__call_tool", {
                "name": "delete_everything", "arguments": {}})
        assert lazy.ran == []                      # nothing reached it
        out = await client.call_tool("lazy__status", {})
        assert unwrap(out) == {"ok": True}         # its other tools still work


async def test_an_upstream_s_dispatcher_runs_when_the_operator_allows_it(lazy_gate):
    gate, lazy = lazy_gate(blocked=False)
    async with Client(gate.mcp) as client:
        assert "lazy__call_tool" in {t.name for t in await client.list_tools()}
        await client.call_tool("lazy__call_tool", {"name": "status"})
        assert lazy.ran == ["status"]


@pytest.mark.parametrize("entry,blocked", [
    ({}, True), ({"allow_dispatcher": False}, True),
    ({"allow_dispatcher": True}, False)])
def test_a_dispatcher_is_blocked_unless_the_upstream_s_entry_allows_it(
        monkeypatch, entry, blocked):
    from types import SimpleNamespace
    for name, empty in (("UPSTREAM_STATUS", []), ("PASSTHROUGH_CONFIGS", []),
                        ("PASSTHROUGH_HANDLES", []), ("WRAPPED_UPSTREAMS", []),
                        ("UPSTREAM_TOOLS", {}), ("BLOCKED_DISPATCHERS", set()),
                        ("_MOUNTS", [])):
        monkeypatch.setattr(upstreams, name, empty)
    monkeypatch.setattr(upstreams, "_make_client", lambda cfg, observed=True: None)
    name = f"lazy{len(entry)}{blocked}"
    cfg = {"name": name, "transport": "streamable-http", "url": "http://x", **entry}
    tools = [SimpleNamespace(name=n) for n in ("find_tools", "call_tool", "status")]
    upstreams._admit(cfg, tools, None)
    assert upstreams.dispatcher_blocked(f"{name}__call_tool") is blocked
    assert upstreams.dispatcher_blocked(f"{name}__find_tools") is blocked
    assert not upstreams.dispatcher_blocked(f"{name}__status")
    assert upstreams.UPSTREAM_STATUS[0]["dispatcher_blocked"] is blocked

    # an upstream without the pair is never touched
    plain = {"name": name + "p", "transport": "streamable-http", "url": "http://y"}
    upstreams._admit(plain, [SimpleNamespace(name="call_tool")], None)
    assert not upstreams.dispatcher_blocked(f"{name}p__call_tool")


# ---- finding 9: the model is not given the upstream inventory -----------------

async def test_there_is_no_list_upstreams_tool(client, engine):
    """It handed the model each upstream's address, transport and raw error
    text. The inventory is the operator's (/admin/upstreams, sgctl)."""
    from fastmcp.exceptions import ToolError
    names = {t.name for t in await client.list_tools()}
    assert "list_upstreams" not in names
    assert "ping" in names                       # the surface is otherwise there
    with pytest.raises(ToolError, match="Unknown tool"):
        await client.call_tool("list_upstreams", {})
    # not reachable through the dispatcher either
    with pytest.raises(ToolError):
        await client.call_tool("call_tool", {"name": "list_upstreams", "args": {}})


def test_the_instructions_do_not_point_at_it():
    import app
    assert "list_upstreams" not in app.INSTRUCTIONS
    assert "list_upstreams" not in app.ROOT_INSTRUCTIONS


# ---- finding 12: one name for a tool, and no two tools with one name ----------

def test_the_upstream_is_everything_before_the_first_double_underscore():
    import toolnames
    assert toolnames.split("ops__restart") == ("ops", "restart")
    assert toolnames.split("a_b__x") == ("a_b", "x")
    assert toolnames.split("a__b_x") == ("a", "b_x")
    assert toolnames.split("a__b__x") == ("a", "b__x")
    assert toolnames.split("ops___delete") == ("ops", "_delete")
    for not_a_tool in ("ops_restart", "restart", "__x", "ops__", ""):
        assert toolnames.split(not_a_tool) is None


def test_the_names_that_used_to_collide_are_now_different():
    """Upstream `a` with a tool `b_x`, and upstream `a_b` with a tool `x`,
    were both listed as `a_b_x` and both judged as `a_b__x`. And a tool
    `_delete` shared `ops__delete` with the tool `delete`."""
    import toolnames
    known = ["a", "a_b", "ops"]
    one, other = toolnames.qualified("a", "b_x"), toolnames.qualified("a_b", "x")
    assert (one, other) == ("a__b_x", "a_b__x")
    assert toolnames.canonicalize(one, known) == one
    assert toolnames.canonicalize(other, known) == other
    plain, odd = toolnames.qualified("ops", "delete"), toolnames.qualified("ops", "_delete")
    assert plain != odd
    assert toolnames.split(odd) == ("ops", "_delete")
    # the old spelling is not a name of anything
    assert toolnames.canonicalize("a_b_x", known) is None
    assert toolnames.canonicalize("ops_delete", known) is None
    # and an upstream that is not configured is not conjured from a name
    assert toolnames.canonicalize("nosuch__x", known) is None


@pytest.mark.parametrize("name,why", [
    ("a__b", "contains '__'"), ("ops_", "ends in '_'"), ("x___", "contains '__'"),
    ("", "needs a name"), (None, "needs a name")])
def test_an_upstream_name_that_could_be_misread_stops_the_gateway(name, why):
    with pytest.raises(ValueError, match="upstreams configuration") as caught:
        upstreams.check_names([{"name": "fine"}, {"name": name}])
    assert why in str(caught.value)


def test_two_upstreams_with_one_name_are_refused():
    with pytest.raises(ValueError, match="two upstreams are named 'ops'"):
        upstreams.check_names([{"name": "ops"}, {"name": "ops"}])


def test_ordinary_upstream_names_are_fine():
    names = [{"name": n} for n in ("ops", "a", "a_b", "my-server", "svc8090",
                                   "_lead", "Mixed_Case-1")]
    assert upstreams.check_names(names) == names


async def test_a_listed_tool_carries_the_policy_s_name_and_no_other(passthrough_toy):
    """The model's tool list, the policy and the dispatcher use one spelling.
    The single-underscore one is not listed and is not callable."""
    from fastmcp.exceptions import ToolError
    gate = passthrough_toy(None)
    async with Client(gate.mcp) as c:
        listed = {t.name for t in await c.list_tools()}
        assert "toy__get_status" in listed
        assert not {n for n in listed if n.startswith("toy_")
                    and not n.startswith("toy__")}
        with pytest.raises(ToolError):
            await c.call_tool("toy_get_status", {"service": "db"})

