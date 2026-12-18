"""One name for an upstream's tool: "<upstream>__<tool>".

That is the name the policy uses, the name the model is shown in its tool
list, and the name `find_tools` and `call_tool` use. The upstream is
everything before the FIRST double underscore:

    ops__restart        upstream "ops",  tool "restart"
    a_b__x              upstream "a_b",  tool "x"
    a__b_x              upstream "a",    tool "b_x"
    ops___delete        upstream "ops",  tool "_delete"

For that to have one reading, an upstream's name must not contain "__" and
must not end in "_" (`name_problem`). A tool's name can be anything.

There used to be a second spelling, "<upstream>_<tool>", shown in the tool
list and turned back by finding the longest upstream name it began with. Two
upstreams ("a" and "a_b") could then give two different tools one name, and
so one policy name (security review 2026-12-08, finding 12). It is gone, and
is not accepted.
"""

from __future__ import annotations

from collections.abc import Iterable

SEPARATOR = "__"


def split(name: str) -> tuple[str, str] | None:
    """(upstream, tool) for a name with a separator in it, else None."""
    upstream, found, tool = name.partition(SEPARATOR)
    return (upstream, tool) if found and upstream and tool else None


def qualified(upstream: str, tool: str) -> str:
    return f"{upstream}{SEPARATOR}{tool}"


def canonicalize(name: str, upstream_names: Iterable[str]) -> str | None:
    """`name` itself when it is a tool of a known upstream, or None when it
    is not (one of the gateway's own tools, or nothing at all)."""
    parts = split(name)
    if parts is None or parts[0] not in set(upstream_names):
        return None
    return name


def name_problem(upstream: str) -> str | None:
    """Why this cannot be an upstream's name, or None when it can."""
    if not isinstance(upstream, str) or not upstream:
        return "an upstream needs a name"
    if SEPARATOR in upstream:
        return (f"upstream name {upstream!r} contains '__'. That is what "
                "separates an upstream's name from a tool's, so the name "
                "would be read as ending at it")
    if upstream.endswith("_"):
        return (f"upstream name {upstream!r} ends in '_'. Its tools would be "
                f"named {upstream}__<tool>, which reads as upstream "
                f"{upstream[:-1]!r} with a tool whose name begins with '_'")
    return None


def mount_namespace(upstream: str) -> str:
    """What to mount an upstream under so its tools are listed as
    "<upstream>__<tool>": the MCP framework joins a namespace and a tool
    name with ONE underscore."""
    return upstream + "_"
