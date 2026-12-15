"""stratigate's global lazy-load dispatcher.

For every upstream that stratigate has decided to LAZY-WRAP (see upstreams.py),
its tools are NOT advertised in the MCP tool list. Instead they are reachable
through this single, global trio of navigation tools — the same shape as the
samplemcp dispatcher so clients that already know the pattern work unchanged:

  find_tools(query, limit)  -> [{name, summary, tags, source, score}, ...]
  describe_tool(name)       -> {name, description, input_schema, source}
  call_tool(name, args)     -> the upstream tool's result

Tool names are namespaced as "{upstream}__{tool}" to avoid collisions across
wrapped upstreams; `source` reports which upstream each tool came from.

stratigate's injection (inject.py) is applied here too: describe_tool returns
the DECORATED schema (suffixed descriptions + injected args) and call_tool
STRIPS the injected args before forwarding upstream — so lazy-wrapped tools
behave exactly like advertised ones.

When a policy is configured (gate.py + engine.py), the gate applies on this
path as well: blocked tools disappear from find_tools and refuse
describe/call; gated tools are decorated with required execution_id/reason
args, and call_tool enforces the session/pattern gate before forwarding and
records the call in the provenance ledger.

Connection profiles (profiles.py) apply here too, and this path is the one
that MAKES them real: wrapped tools are absent from the advertised tool list,
so a profile filter applied only to that list would leave the entire lazy
surface enumerable through find_tools and callable through call_tool. Every
lookup here goes through _concealed(), which folds the profile in alongside
the policy's hidden tools.
"""

from typing import Any, Sequence

from fastmcp.server.transforms import Transform
from fastmcp.tools import Tool

import gate
import profiles
import surface
from current import current_engine
from inject import decorate_description, decorate_param_schema
from upstreams import UpstreamHandle, dispatcher_handles, wrapped_handles

_SEP = "__"


def _qualified(upstream: str, tool_name: str) -> str:
    return f"{upstream}{_SEP}{tool_name}"


def _summary(description: str | None) -> str:
    if not description:
        return ""
    return description.strip().splitlines()[0]


def _iter_tools(wrapped_only: bool = False):
    """Yield (handle, tool, qualified_name) for upstream tools the dispatcher
    can route to. wrapped_only=True restricts to lazy-wrapped upstreams (what
    find_tools advertises); otherwise passthrough upstreams are included too
    (callable via call_tool as a fallback)."""
    handles = wrapped_handles() if wrapped_only else dispatcher_handles()
    for handle in handles:
        for tool in handle.tools:
            yield handle, tool, _qualified(handle.name, tool.name)


def _resolve(name: str) -> tuple[UpstreamHandle, Any] | None:
    """Map a name to (handle, tool): "{up}__{tool}", or a bare "{tool}"
    that only one upstream has. ("{up}_{tool}" was once accepted as well; a
    tool has one name now. See toolnames.py.)"""
    for handle, tool, qname in _iter_tools():
        if qname == name:
            return handle, tool
    bare = [(h, t) for h, t, _ in _iter_tools() if t.name == name]
    if len(bare) == 1:
        return bare[0]
    return None


def _unknown_tool_error(name: str) -> ValueError:
    """A name the dispatcher can't resolve: list the real callable names so
    the caller can self-correct instead of guessing again."""
    available = sorted(q for _, _, q in _iter_tools() if not _concealed(q))
    if not available:
        return ValueError(
            f"Unknown tool {name!r}. No upstreams are configured/reachable.")
    return ValueError(
        f"Unknown tool {name!r}. Call one of these exact names: {available}")


def _score(query: str, tool: Any, qname: str) -> int:
    if not query:
        return 1
    haystack = f"{qname} {tool.name} {tool.description or ''}".lower()
    tokens = [t for t in query.lower().split() if t]
    score = sum(1 for tok in tokens if tok in haystack)
    if query.lower() in haystack:
        score += 1
    return score


def _classify(qname: str) -> str | None:
    """Gate classification for a lazy tool, or None when gating is disabled."""
    engine = current_engine()
    if engine is None:
        return None
    return engine.classify(qname)


def _hidden(qname: str) -> bool:
    """True when this tool is blocked AND the policy hides blocked tools."""
    engine = current_engine()
    return engine is not None and engine.hidden(qname)


def _concealed(qname: str) -> bool:
    """True when this tool must not be visible OR reachable on THIS connection
    — either the policy hides it, or it falls outside the profile the client
    connected on (profiles.py).

    The lazy path needs its own check: wrapped tools are deliberately absent
    from the advertised list, so the gate's list-transform never sees them and
    a profile filter applied there alone would leave the whole lazy surface
    enumerable via find_tools and callable via call_tool.

    Out-of-profile tools are treated exactly like hidden ones — they do not
    appear in listings and resolve as "unknown" rather than "forbidden", so a
    profile does not disclose what the other profiles hold.
    """
    return _hidden(qname) or not profiles.profile_allows(qname)


@surface.tool
async def find_tools(query: str = "", limit: int = 10) -> list[dict]:
    """Search the lazy-loaded tools from all wrapped upstream servers.

    These tools are NOT in your visible tool list (stratigate hid them to save
    context). Use this to discover them, then `describe_tool` for the schema
    and `call_tool` to invoke. Returns entries sorted by relevance:
    {name, summary, tags, source, score}. An empty query lists everything.
    Tools gated by stratigate policy carry a "gated" tag — they require an
    active execution (see get_policy).
    """
    results = []
    for handle, tool, qname in _iter_tools(wrapped_only=True):
        cls = _classify(qname)
        if _concealed(qname):
            continue
        score = _score(query, tool, qname)
        if score <= 0:
            continue
        # advertised blocked tools are deliberately unmarked: an attempt to
        # call one is refused and ledgered, which is useful provenance
        tags = [handle.name] + (
            [cls] if cls and cls not in ("open", "blocked") else [])
        results.append(
            {
                "name": qname,
                "summary": _summary(tool.description),
                "tags": tags,
                "source": handle.name,
                "score": score,
            }
        )
    results.sort(key=lambda r: r["score"], reverse=True)
    return results[: max(1, limit)]


@surface.tool
async def describe_tool(name: str = "") -> dict:
    """Return the full schema for one upstream tool reachable via call_tool.

    `name` is the qualified "{upstream}__{tool}" name (a bare tool name
    that only one upstream has is also accepted). The returned
    input_schema includes any args stratigate injects.
    """
    resolved = _resolve(name)
    if resolved is None:
        raise _unknown_tool_error(name)
    handle, tool = resolved
    qname = _qualified(handle.name, tool.name)
    if _concealed(qname):
        raise ValueError(f"Unknown tool {name!r}.")
    description = decorate_description(
        gate.apply_tool_instructions(qname, tool.description))
    input_schema = decorate_param_schema(getattr(tool, "inputSchema", None))
    if _classify(qname) == "gated":
        description, input_schema = gate.prepare_gated_schema(
            qname, description, input_schema)
    return {
        "name": qname,
        "source": handle.name,
        "description": description,
        "input_schema": input_schema,
    }


@surface.tool
async def call_tool(name: str = "", args: dict | None = None) -> Any:
    """Invoke an upstream tool by name: the qualified "{upstream}__{tool}"
    name, or a bare tool name that only one upstream has.

    Gated tools (see get_policy) must include execution_id and reason in
    `args`; stratigate strips its own args before forwarding to the upstream.
    """
    resolved = _resolve(name)
    if resolved is None:
        raise _unknown_tool_error(name)
    handle, tool = resolved
    qname = _qualified(handle.name, tool.name)
    if _concealed(qname):
        raise ValueError(f"Unknown tool {name!r}.")
    return await gate.gated_upstream_call(handle, tool, qname, args)


_DISPATCHER_TOOLS = {"find_tools", "describe_tool", "call_tool"}


class _DispatcherVisibility(Transform):
    """Advertise the dispatcher (find_tools/describe_tool/call_tool) only when
    at least one upstream is lazy-wrapped. With purely passthrough upstreams
    the tools are already in the visible list, so advertising the dispatcher
    would just clutter it and invite double-addressing. call_tool stays
    REGISTERED and functional either way — a forgiving fallback for clients
    that route everything through it — it's only hidden from the listing.
    Evaluated live, so it tracks the wrapped registry."""

    async def list_tools(self, tools: Sequence[Tool]) -> Sequence[Tool]:
        # Per INSTANCE, not per process (K1): a subgateway that fronts no
        # wrapped upstream must not advertise a dispatcher over a sibling's.
        if wrapped_handles():
            return tools
        return [t for t in tools if t.name not in _DISPATCHER_TOOLS]


surface.transform(lambda ctx: _DispatcherVisibility(),
                  order=surface.ORDER_DISPATCH, label="_DispatcherVisibility")
