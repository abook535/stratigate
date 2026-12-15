"""The engine this request is being served by.

A gateway process can hold many engines at once (a root gate, sandboxes,
subgateways). Every module asks `current_engine()`; a profile's middleware binds
its own for the duration of a request. Finding the engine through a
process-wide lookup is how Stratigate's modules are wired, so it lives here
and not in the policy language.
"""

from __future__ import annotations

from typing import Any

# --------------------------------------------------------------------------- #
# Singleton wiring                                                             #
# --------------------------------------------------------------------------- #

_ENGINE: Any = None

# Instance-scoped override (Epic F / F1): a sandbox's middleware binds ITS
# engine for the duration of a request, so many engines coexist in one
# process while every module keeps calling current_engine(). Contextvars are
# task-local, so concurrent sandbox requests cannot see each other's engine.
import contextvars as _contextvars

# "nothing bound" must be distinguishable from "bound to no engine at all".
# Epic K: a subgateway may be a deliberate PLAIN PROXY (`policy: null`) inside
# a process whose root IS gated. With None as the default, binding None fell
# through to the process-global engine — so the ungated profile would silently
# inherit the gated profile's rules, or worse, a gated profile's session state would
# be reachable from one that should have none. A sentinel makes
# `bind_context_engine(None)` mean exactly "this instance has no engine".
_UNBOUND = object()

_ENGINE_CTX: "_contextvars.ContextVar[Any]" = _contextvars.ContextVar(
    "stratigate_engine", default=_UNBOUND)


def bind_context_engine(engine: Any):
    """Bind an engine — or explicitly NO engine — for the CURRENT task
    context; returns the reset token."""
    return _ENGINE_CTX.set(engine)


def unbind_context_engine(token) -> None:
    _ENGINE_CTX.reset(token)


def set_engine(engine: Any) -> None:
    global _ENGINE
    _ENGINE = engine


def current_engine() -> Any:
    bound = _ENGINE_CTX.get()
    return _ENGINE if bound is _UNBOUND else bound
