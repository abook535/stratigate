"""Epic K / K1: one factory builds every gate.

The refactor the rest of Epic K stands on. Nothing user-visible ships in it,
so these tests are the only place its properties are stated.

Before K1 a gate was assembled by IMPORT SIDE EFFECT — seven modules doing
`from app import mcp` and decorating onto one global — which is why exactly
one could exist per process. The Epic F sandbox, needing its own, rebuilt the
surface from a hand-maintained list of eleven function objects. That list had
**already drifted**: no dispatcher (`find_tools` / `describe_tool` /
`call_tool`), no `ping`, no `list_upstreams`. A sandbox was quietly not the
gate it claimed to be, so rehearsing a policy in one did not rehearse the
dispatcher path at all.

The acceptance test for the factory is therefore the sandbox: if
`build_gate` cannot express one, it is not the right factory. And the
regression test for the drift is `test_sandbox_advertises_what_a_real_gate_does`
— it compares surfaces rather than trusting a list, so the next tool that is
added cannot be added to only one of them.
"""

import asyncio

import pytest
import pytest_asyncio
import yaml
from fastmcp import Client, FastMCP

from conftest import policy_version
import build
import sandbox
import surface
import upstreams
from app import ROOT, mcp as root_mcp
from current import current_engine, set_engine
from host import GateHost as Engine
from policy import Policy
from store import Store

SANDBOX_POLICY = """
version: 1
description: k1 acceptance policy
classification:
  default: gated
patterns:
  - name: look
    description: just look
    steps:
      - name: peek
        tools: [mock__status]
        min_calls: 1
"""

# stratigate's OWN control surface — the tools a gate exposes whatever it
# fronts. Deliberately derived from the declaration rather than typed out
# again: a second hand-maintained list is the exact bug K1 removes.
def control_surface() -> set[str]:
    return set(surface.SURFACE.tool_names())


async def advertised(app: FastMCP) -> set[str]:
    async with Client(app) as c:
        return {t.name for t in await c.list_tools()}


# --------------------------------------------------------------------- #
# the factory produces a whole gate
# --------------------------------------------------------------------- #

def test_build_gate_returns_a_complete_instance(tmp_path, test_policy):
    gate = build.build_gate(policy=test_policy,
                            store=Store(tmp_path / "k1.db"),
                            name="k1")
    try:
        assert isinstance(gate.mcp, FastMCP)
        assert isinstance(gate.engine, Engine)
        assert gate.gated is True
        assert gate.policy_version == gate.engine.policy_version_id
        assert gate.name == "k1"
    finally:
        gate.close()


def test_an_ungated_gate_is_a_plain_proxy(tmp_path):
    gate = build.build_gate(policy=None, store=None, name="open")
    assert gate.engine is None
    assert gate.gated is False
    gate.close()


def test_a_gated_gate_without_a_store_is_refused(test_policy):
    """Fail loudly at construction rather than at the first session."""
    with pytest.raises(ValueError):
        build.build_gate(policy=test_policy, store=None, name="broken")


def test_two_gates_in_one_process_own_separate_state(tmp_path, test_policy):
    a = build.build_gate(policy=test_policy, store=Store(tmp_path / "a.db"),
                         name="a")
    b = build.build_gate(policy=test_policy, store=Store(tmp_path / "b.db"),
                         name="b")
    try:
        assert a.engine is not b.engine
        assert a.store is not b.store
        assert a.mcp is not b.mcp
    finally:
        a.close()
        b.close()


def test_closing_one_gate_leaves_the_other_serving(tmp_path, test_policy):
    a = build.build_gate(policy=test_policy, store=Store(tmp_path / "a.db"),
                         name="a")
    b = build.build_gate(policy=test_policy, store=Store(tmp_path / "b.db"),
                         name="b")
    a.close()
    assert a.closed and not b.closed
    # b's store still answers
    assert b.engine.policy_version_id
    b.close()


# --------------------------------------------------------------------- #
# the drift this refactor exists to end
# --------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_sandbox_advertises_what_a_real_gate_does():
    """THE acceptance test. Compare surfaces, never a list — so the next tool
    someone adds cannot land on one gate and not the other."""
    sb = sandbox.create_sandbox(SANDBOX_POLICY)
    try:
        root_tools = await advertised(root_mcp)
        sb_tools = await advertised(sb.mcp)
        # everything the root gate offers, the sandbox offers
        assert not (root_tools - sb_tools)
        # ...and the only extras are the sandbox's own mock upstream
        assert all(t.startswith("mock_") for t in sb_tools - root_tools)
    finally:
        sb.close()


@pytest.mark.asyncio
async def test_a_sandbox_has_the_dispatcher_tools_it_used_to_be_missing():
    """`find_tools` / `describe_tool` / `call_tool` were absent from
    `LOOP_TOOLS`, so the lazy path could not be rehearsed in a sandbox at
    all. They are hidden from the LISTING when nothing is wrapped — that is
    `_DispatcherVisibility` doing its job, on the root gate too — but they
    are registered and reachable."""
    sb = sandbox.create_sandbox(SANDBOX_POLICY)
    try:
        # `list_tools()` is post-transform — `_DispatcherVisibility` hides the
        # dispatcher trio whenever nothing is lazy-wrapped, on the root gate
        # exactly as here. So ask the REGISTRY whether the gate has them.
        for name in ("find_tools", "describe_tool", "call_tool",
                     "ping"):
            assert await sb.mcp.get_tool(name) is not None, name

        # ...and one is genuinely callable, which is what "the lazy path can
        # be rehearsed in a sandbox" actually means. Before K1 this raised
        # "Unknown tool".
        async with Client(sb.mcp) as c:
            found = await c.call_tool("find_tools", {"query": ""})
        assert found is not None
    finally:
        sb.close()


def test_loop_tools_is_gone():
    """The hand-maintained list is deleted, not merely unused — leaving it
    would invite the next contributor to keep it up to date."""
    assert not hasattr(sandbox, "LOOP_TOOLS")


def test_the_declared_surface_is_the_whole_control_surface():
    """A sanity net on the declaration itself: every tool a gate is supposed
    to expose is declared in exactly one place."""
    declared = control_surface()
    for expected in ("open_session", "execute_pattern", "submit_plan",
                     "recount", "close_session", "get_session", "get_ledger",
                     "get_policy", "resume_execution", "declare_actions",
                     "wait", "find_tools", "describe_tool", "call_tool",
                     "ping"):
        assert expected in declared, expected
    # Removed, and to stay removed: it showed the model each upstream's
    # address and error text (security review 2026-12-08, finding 9).
    assert "list_upstreams" not in declared


# --------------------------------------------------------------------- #
# the binder: which engine a request resolves
# --------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_each_instance_binds_its_own_engine(tmp_path, test_policy):
    """The property the whole epic rests on — one process, many engines,
    every shared function resolving the right one per request."""
    a = build.build_gate(policy=test_policy, store=Store(tmp_path / "a.db"),
                         name="a")
    b = build.build_gate(policy=test_policy, store=Store(tmp_path / "b.db"),
                         name="b")
    try:
        async with Client(a.mcp) as ca:
            sa = await ca.call_tool("open_session",
                                    {"policy_version": await policy_version(ca), "goal": "g", "reason": "r"})
        session_id = (sa.data or sa.structured_content or {}).get("gate_session_id")
        assert session_id

        # ...and that session is simply not a row in b's store. Capability
        # isolation by construction, not by a check anyone has to remember —
        # `_get_session` refuses an unknown id without disclosing anything,
        # which is exactly the behaviour a cross-subgateway probe must get.
        from fastmcp.exceptions import ToolError
        async with Client(b.mcp) as cb:
            with pytest.raises(ToolError):
                await cb.call_tool("get_session", {"gate_session_id": session_id})

        # the same id resolves perfectly well on the gate that owns it
        async with Client(a.mcp) as ca:
            mine = await ca.call_tool("get_session", {"gate_session_id": session_id})
        assert (mine.data or mine.structured_content or {}).get("goal") == "g"
    finally:
        a.close()
        b.close()


def test_no_policy_configured_falls_through_but_plain_proxy_does_not():
    """Two absent engines with opposite meanings, and conflating them fails
    open. A gate built with no policy because none is CONFIGURED must still
    see a process-global engine (that is the root gate, and every test in
    this suite). A gate built as an explicit plain proxy must not — under K2
    it would otherwise inherit a sibling subgateway's rules."""
    from build import _InstanceBinder
    assert _InstanceBinder(None, None, plain_proxy=False)._bind_engine is False
    assert _InstanceBinder(None, None, plain_proxy=True)._bind_engine is True


def test_binding_no_engine_means_no_engine(engine):
    """The contextvar sentinel. `engine` fixture has installed a global one;
    binding None must mean "this instance has no engine", not "fall back"."""
    from current import bind_context_engine, unbind_context_engine
    assert current_engine() is engine
    token = bind_context_engine(None)
    try:
        assert current_engine() is None
    finally:
        unbind_context_engine(token)
    assert current_engine() is engine


# --------------------------------------------------------------------- #
# upstream views over the shared pool
# --------------------------------------------------------------------- #

def test_a_view_selects_a_slice_of_the_pool():
    view = upstreams.UpstreamView(select=["toy"])
    assert view.select == ["toy"]
    # the root view is the whole pool
    assert upstreams.ROOT_VIEW.select is None


def test_a_view_hides_what_it_did_not_select(toy_mcp):
    handle = upstreams.UpstreamHandle(name="toy", client=None, tools=[])
    upstreams.WRAPPED_UPSTREAMS.append(handle)
    try:
        mine = upstreams.UpstreamView(select=["toy"])
        theirs = upstreams.UpstreamView(select=["other"])
        assert [h.name for h in mine.wrapped_handles()] == ["toy"]
        assert theirs.wrapped_handles() == []
        assert theirs.known_names() == []
    finally:
        upstreams.WRAPPED_UPSTREAMS.remove(handle)


def test_the_bound_view_is_what_the_helpers_answer(toy_handle):
    """The module-level helpers are a facade over `current_view()`, so no
    caller had to learn that views exist."""
    assert "toy" in [h.name for h in upstreams.dispatcher_handles()]
    token = upstreams.bind_context_view(upstreams.UpstreamView(select=[]))
    try:
        assert upstreams.dispatcher_handles() == []
        assert upstreams.known_names() == []
    finally:
        upstreams.unbind_context_view(token)
    assert "toy" in [h.name for h in upstreams.dispatcher_handles()]


# --------------------------------------------------------------------- #
# the root gate is one of these now
# --------------------------------------------------------------------- #

def test_the_root_gate_is_a_built_instance():
    assert isinstance(ROOT, build.Gate)
    assert ROOT.mcp is root_mcp
    # Root is the gateway's own address: no policy, and a view of the upstream
    # pool that contains nothing (tests/test_root.py says what that means).
    assert ROOT.engine is None and ROOT.store is None
    assert ROOT.view is not upstreams.ROOT_VIEW
    assert ROOT.view.known_names() == []
