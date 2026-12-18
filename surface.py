"""What a stratigate gate exposes — declared once, replayed per instance.

ROADMAP Epic K / K1. Before this, a gate's surface was assembled by IMPORT
SIDE EFFECT: every module did `from app import mcp` and decorated onto that
one global. That works for exactly one gate per process, so `sandbox.py` —
which needs its own — could not reuse any of it and hand-maintained a
parallel list of eleven function objects instead. That list was **already
wrong**: it was missing the dispatcher (`find_tools` / `describe_tool` /
`call_tool`), `ping` and `list_upstreams`, so a sandbox was quietly not the
gate it claimed to be, and rehearsing a policy there did not rehearse the
dispatcher path at all.

This module is the fix, and the fix is structural rather than diligent: a
module DECLARES its tools, transforms and middleware here, and `build.py`
replays the whole declaration onto any number of FastMCP instances. There is
no second list to forget to update — **the only way to add a tool to the gate
is to add it here, which adds it everywhere**.

ORDERING is explicit rather than emergent. It used to be a property of the
import order in `server.py`, which is a fragile place for a security-relevant
sequence to live: the binder must wrap everything, injection decorates before
the gate reads a schema, and the dispatcher's visibility transform runs last
over whatever survived. Those are stated as numbers below and sorted at build
time.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

# Registration order. Lower runs first; the gaps are room to insert.
#
# ⚠️ BIND must stay lowest. The engine/view binder has to wrap every other
# transform and middleware, or a gate instance resolves the WRONG engine for
# part of its own request — which under Epic K means one subgateway's rules
# applied to another's traffic.
ORDER_BIND = 10
ORDER_INJECT = 20        # decorate schemas before anything reads them
ORDER_PROFILE = 30       # bind the connection's profile
ORDER_GATE = 40          # classify / enforce / ledger
ORDER_DISPATCH = 50      # hide what the dispatcher re-exposes
ORDER_TOOL = 100         # plain tools; relative order does not matter


@dataclass
class _Entry:
    order: int
    seq: int                       # declaration order, to make sorting total
    make: Callable[[Any], Any]     # (GateContext) -> Transform | Middleware
    label: str


@dataclass
class _Tool:
    fn: Callable
    name: str | None
    seq: int
    label: str


@dataclass
class Surface:
    tools: list[_Tool] = field(default_factory=list)
    transforms: list[_Entry] = field(default_factory=list)
    middleware: list[_Entry] = field(default_factory=list)

    def tool_names(self) -> list[str]:
        return sorted(t.name or t.fn.__name__ for t in self.tools)


SURFACE = Surface()
_seq = iter(range(1, 1_000_000))


def tool(fn: Callable | None = None, *, name: str | None = None,
         label: str = ""):
    """Declare a tool every gate instance advertises.

    Usable bare (`@surface.tool`) or with arguments
    (`@surface.tool(name="x")`). The function is NOT registered anywhere at
    import — `build.build_gate` registers it onto each instance it makes,
    which is what lets one function serve the root gate, a subgateway and a
    sandbox at once. The functions resolve their engine through
    `current_engine()`, so "which gate is this?" is answered per request.
    """
    def register(f: Callable) -> Callable:
        SURFACE.tools.append(_Tool(fn=f, name=name, seq=next(_seq),
                                   label=label or f.__name__))
        return f
    return register(fn) if fn is not None else register


def transform(make: Callable[[Any], Any], *, order: int, label: str = ""):
    """Declare a Transform factory. `make` takes the GateContext, so an
    instance-aware transform is possible without changing this API."""
    SURFACE.transforms.append(_Entry(order=order, seq=next(_seq), make=make,
                                     label=label or getattr(make, "__name__", "")))


def middleware(make: Callable[[Any], Any], *, order: int, label: str = ""):
    """Declare a Middleware factory. Same contract as `transform`."""
    SURFACE.middleware.append(_Entry(order=order, seq=next(_seq), make=make,
                                     label=label or getattr(make, "__name__", "")))


def apply(app, ctx) -> None:
    """Replay the whole declaration onto one FastMCP app."""
    for entry in sorted(SURFACE.transforms, key=lambda e: (e.order, e.seq)):
        app.add_transform(entry.make(ctx))
    for entry in sorted(SURFACE.middleware, key=lambda e: (e.order, e.seq)):
        app.add_middleware(entry.make(ctx))
    for t in sorted(SURFACE.tools, key=lambda t: t.seq):
        app.tool(t.fn, name=t.name) if t.name else app.tool(t.fn)


# --------------------------------------------------------------------------- #
# The one tool that belongs to the gate itself rather than to any subsystem.
# --------------------------------------------------------------------------- #

@tool
def ping() -> str:
    """Confirm stratigate is running."""
    return "Pong!"
