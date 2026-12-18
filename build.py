"""One factory that builds a complete stratigate gate (ROADMAP Epic K / K1).

A gate is a FastMCP app, an Engine, a Store, an upstream view, a verifier and
the whole transform/middleware stack. Until now exactly one of those existed
per process, assembled by import side effect, and the only other thing that
wanted one — the Epic F sandbox — had to rebuild it by hand from a
hand-maintained list.

`build_gate` is that construction, done once and used by everyone:

    root       = build_gate(policy=..., store=..., upstreams=ROOT_VIEW)
    sandbox    = build_gate(policy=..., store=Store(":memory:"),
                            extra_tools={"mock": [...]})
    subgateway = build_gate(policy=..., store=..., upstreams=view)   # K2

The acceptance test for the factory is the sandbox: if `build_gate` cannot
express one, it is not the right factory. It can, and `LOOP_TOOLS` is gone —
so sandboxes gained the dispatcher tools they should always have had.

WHAT IS DELIBERATELY NOT HERE: `/healthz`, `/readyz` and `/admin/*`. Those
belong to the PROCESS, not to a gate instance — under K2's router they are
the router's endpoints, and a subgateway that carried its own `/admin` would
shadow the operator API for the whole process. They stay registered on the
root app by `health.py` / `admin.py`.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Any, Callable

from fastmcp import FastMCP
from fastmcp.server.middleware import Middleware, MiddlewareContext

import policyfiles
import profiles as profiles_mod
import store as store_mod
import surface
import upstreams as upstreams_mod

# The modules that DECLARE the surface `build_gate` replays. `surface.apply`
# only sees what has been imported, so the factory imports them itself rather
# than trusting every caller to: the sandbox host never loads server.py, and
# without these its sandboxes were built with no gate (unclassified, unledgered
# mock calls), no injection, no dispatcher and none of the loop tools — while
# the tests passed, because they import `app`, which imports server's set.
import dispatcher  # noqa: F401,E402 — find_tools / describe_tool / call_tool
import gate        # noqa: F401,E402 — GateTransform + GateMiddleware
import gateway     # noqa: F401,E402 — the session loop tools
import inject      # noqa: F401,E402 — InjectionTransform + InjectionMiddleware
from tmspl.load import load_policy
from tmspl.model import Policy

from current import (bind_context_engine, set_engine,
                     unbind_context_engine)
from host import GateHost as Engine
from store import Store
from upstreams import UpstreamView


@dataclass
class GateContext:
    """What a transform/middleware factory is told about the instance it is
    being built for. Most factories ignore it — they resolve per request
    through `current_engine()` — but an instance-aware one is possible
    without changing `surface`'s API."""
    name: str
    engine: Engine | None
    store: Store | None
    view: UpstreamView | None
    plain_proxy: bool
    profile: str | None = None


@dataclass
class Gate:
    """A fully-formed gate instance."""
    name: str
    mcp: FastMCP
    engine: Engine | None
    store: Store | None
    view: UpstreamView | None
    profile: str | None = None
    policy_version: str = ""
    closed: bool = False

    @property
    def gated(self) -> bool:
        return self.engine is not None

    def close(self) -> None:
        """Release what this instance owns. The upstream CLIENTS are the
        process pool's and are deliberately not touched — closing a gate must
        not disconnect the upstreams another gate is still serving."""
        if not self.closed:
            if self.store is not None:
                self.store.close()
            self.closed = True


class _InstanceBinder(Middleware):
    """Bind THIS instance's engine and upstream view for each request.

    The whole design rests on this: every module already calls
    `current_engine()` / `current_view()`, so binding per request is what lets
    one set of shared functions serve many gates in one process without any
    of them learning that more than one exists.

    `plain_proxy` is the one case worth spelling out. A gate built with no
    policy because none is CONFIGURED must fall through to the process-global
    engine — that is how the root gate and every existing test behave. A gate
    built as an explicit plain proxy (K2's `policy: null`) must bind None, so
    it can never inherit a sibling's rules or reach a sibling's sessions.
    Same absent engine, opposite meanings; conflating them fails open.
    """

    def __init__(self, engine: Engine | None, view: UpstreamView | None,
                 plain_proxy: bool, profile: str | None = None):
        self._engine = engine
        self._view = view
        self._bind_engine = engine is not None or plain_proxy
        self._profile = profile

    async def on_message(self, context: MiddlewareContext, call_next):
        tokens = []
        if self._bind_engine:
            tokens.append((bind_context_engine(self._engine),
                           unbind_context_engine))
        if self._view is not None:
            tokens.append((upstreams_mod.bind_context_view(self._view),
                           upstreams_mod.unbind_context_view))
        if self._profile is not None:
            # K2: a subgateway KNOWS which profile it is, so it binds its own
            # profile instead of `ProfileBinder` re-deriving it from the URL.
            # Strictly better: an instance cannot be wrong about its own
            # identity, and the streamable-http/SSE path disagreement that
            # once silently served the full surface stops being reachable.
            tokens.append((profiles_mod.bind_profile(self._profile),
                           profiles_mod.unbind_profile))
        try:
            return await call_next(context)
        finally:
            for token, release in reversed(tokens):
                release(token)


def _register_extra_tools(app: FastMCP,
                          extra: dict[str, list[Callable[..., Any]]]) -> list[str]:
    """Register in-process "upstreams" (the sandbox mock pack) as tools named
    the way a PASSTHROUGH-mounted upstream's are — `{namespace}__{tool}` — so
    a policy written against `mock__status` names the tool exactly as one
    written against a real passthrough upstream."""
    names: list[str] = []
    for namespace, fns in (extra or {}).items():
        for fn in fns:
            app.tool(fn, name=f"{namespace}__{fn.__name__}")
        names.append(namespace)
    return names


def build_gate(*, policy: Policy | None = None,
               store: Store | None = None,
               upstreams: UpstreamView | None = None,
               name: str = "stratigate",
               instructions: str | None = None,
               auth: Any = None,
               extra_tools: dict[str, list[Callable[..., Any]]] | None = None,
               plain_proxy: bool = False,
               profile: str | None = None,
               install_global: bool = False) -> Gate:
    """Build one complete gate.

    policy / store    — None means ungated. See `plain_proxy` for the
                        difference between "none configured" and "none wanted".
    upstreams         — this instance's slice of the process upstream pool;
                        its passthrough proxies are mounted onto this app.
    extra_tools       — {namespace: [callables]} registered as in-process
                        upstream tools (the sandbox's mock pack).
    plain_proxy       — this gate is DELIBERATELY ungated; bind "no engine"
                        rather than falling through to the global one.
    profile           — the name of the profile this instance serves (K2). Bound
                        per request, so the surface filter resolves this
                        instance's profile without parsing a URL. None = the
                        root gate, i.e. the full surface.
    install_global    — also `set_engine(...)` process-wide. The root gate
                        does this so `watch.py`, `admin.py` and everything
                        else that reaches for the global engine outside a
                        request keeps working.
    """
    app = FastMCP(name, instructions=instructions, auth=auth)

    extra_names = _register_extra_tools(app, extra_tools or {})
    if upstreams is not None:
        upstreams.mount_onto(app)

    def upstream_names() -> list[str]:
        return ((upstreams.known_names() if upstreams is not None else [])
                + extra_names)

    engine = None
    if policy is not None:
        if store is None:
            raise ValueError("a gated gate needs a store")
        engine = Engine(
            policy, store, upstream_names=upstream_names, view=upstreams,
            extra_tools={ns: [fn.__name__ for fn in fns]
                         for ns, fns in (extra_tools or {}).items()})

    ctx = GateContext(name=name, engine=engine, store=store, view=upstreams,
                      plain_proxy=plain_proxy, profile=profile)

    # The binder is registered directly rather than through `surface` because
    # it is the one piece that is genuinely per-instance — everything else in
    # the stack is shared and resolves through it.
    app.add_middleware(_InstanceBinder(engine, upstreams, plain_proxy,
                                       profile))
    surface.apply(app, ctx)

    if install_global:
        set_engine(engine)

    return Gate(name=name, mcp=app, engine=engine, store=store,
                view=upstreams, profile=profile,
                policy_version=engine.policy_version_id if engine else "")
