"""Ephemeral in-memory sandbox gates (ROADMAP Epic F / F1).

A sandbox is a fully-functional stratigate gate that lives entirely in
memory: inline policy, `:memory:` SQLite, its own FastMCP app, its own
optional bearer credential — and NOTHING on disk. It reuses the REAL engine,
DSL, gating middleware, and session-loop tools, so what a policy does in a
sandbox is what it does in production. Explicitly not for production
traffic: graduating a tested policy always provisions a real gate (Epic A).

    sb = create_sandbox(policy_yaml)
    async with Client(sb.mcp) as c:
        await c.call_tool("open_session", {..., "policy_version": sb.policy_version})
    sb.close()          # sub-second, zero files left behind

Coexistence (many sandboxes, one process) works via the engine contextvar:
a middleware binds THIS sandbox's engine for each request's task context, so
`current_engine()` — which every module already calls — resolves per-request
without touching the process-global engine.

Since K1 this module builds NOTHING itself: `create_sandbox` is a thin caller
of `build.build_gate`, the same factory the root gate uses. That is the point
— the hand-maintained `LOOP_TOOLS` list this file used to carry had already
drifted, missing the dispatcher (`find_tools` / `describe_tool` / `call_tool`),
`ping` and `list_upstreams`, so a sandbox was quietly not the gate it claimed
to be. There is now no second list to forget.

Mock upstreams ("mock" namespace, per the Epic F fixture-pack decision):
  mock__status(target)  -> {"health": "degraded", "target": ...}
  mock__fix(target)     -> {"fixed": true, "target": ...}
  mock_echo(text)       -> {"echo": ...}
  mock_approve(subject) -> {"approved": true, "subject": ...}
  mock_fail()           -> always raises (exercise error paths)
Reference them in policies as mock__status, mock__fix, ... (canonical form).
"""

import secrets
from dataclasses import dataclass, field
from typing import Any, Callable

import yaml
from fastmcp import FastMCP

import build
from authn import GateTokenVerifier
from host import GateHost as Engine
from policy import Policy, PolicyError, resolve_raw
from store import Store

SANDBOX_INSTRUCTIONS = "Ephemeral stratigate sandbox — not for production."


# The mock pack, as plain functions. `build.build_gate` registers them as
# `mock_{name}` — the same shape a PASSTHROUGH-mounted upstream's tools take
# — so a policy written against `mock__status` canonicalizes exactly as one
# written against a real upstream.
def status(target: str = "") -> dict:
    """Mock upstream: report a (always degraded) status."""
    return {"health": "degraded", "target": target or "default"}


def fix(target: str = "") -> dict:
    """Mock upstream: pretend to fix something."""
    return {"fixed": True, "target": target or "default"}


def echo(text: str = "") -> dict:
    """Mock upstream: echo the input back."""
    return {"echo": text}


def approve(subject: str = "") -> dict:
    """Mock upstream: grant an approval."""
    return {"approved": True, "subject": subject or "anything"}


def fail() -> dict:
    """Mock upstream: always fails (exercise refusal/error paths)."""
    raise RuntimeError("mock_fail always fails")


MOCK_PACK: list[Callable[..., Any]] = [status, fix, echo, approve, fail]


@dataclass
class Sandbox:
    id: str
    mcp: FastMCP
    engine: Engine
    store: Store
    credential: str | None = None
    policy_version: str = ""
    closed: bool = field(default=False)
    # The built instance behind this sandbox. A sandbox IS a gate now (K1) —
    # this field is what says so, and it is how a caller reaches the upstream
    # view or the policy version without a second accessor.
    gate: "build.Gate | None" = None

    def close(self) -> None:
        """Tear down: close the in-memory store. Nothing else to clean —
        no files, no threads, no sockets are owned by a sandbox."""
        if not self.closed:
            self.store.close()
            self.closed = True


def parse_policy(policy_yaml: str) -> Policy:
    """Inline-policy parity with load_policy: parse, MIGRATE an older declared
    schema (D2), validate, LINT (fail closed) — a sandbox must accept and
    refuse exactly what a real gate would at boot, or dry-running a policy
    here proves nothing about deploying it."""
    raw = yaml.safe_load(policy_yaml)
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a YAML mapping")
    pol, _warnings = resolve_raw(raw)
    return pol


def create_sandbox(policy_yaml: str, *, name: str | None = None,
                   with_credential: bool = False,
                   extra_upstreams: dict[str, list[Callable[..., Any]]] | None = None,
                   ) -> Sandbox:
    """Build a self-contained, in-memory stratigate gate.

    extra_upstreams: optional {namespace: [callables]} registered as
    additional mock tools, advertised as f"{namespace}__{fn.__name__}".
    """
    sandbox_id = "sbx-" + secrets.token_hex(6)
    pol = parse_policy(policy_yaml)
    credential = secrets.token_hex(24) if with_credential else None

    gate = build.build_gate(
        policy=pol,
        store=Store(":memory:"),
        upstreams=None,                 # in-process mocks only, nothing real
        name=name or sandbox_id,
        instructions=SANDBOX_INSTRUCTIONS,
        auth=GateTokenVerifier([credential]) if credential else None,
        extra_tools={"mock": MOCK_PACK, **(extra_upstreams or {})},
    )
    return Sandbox(id=sandbox_id, mcp=gate.mcp, engine=gate.engine,
                   store=gate.store, credential=credential,
                   policy_version=gate.policy_version, gate=gate)
