"""Test wiring for stratigate.

Env vars are pinned BEFORE any stratigate module is imported so that:
  * no real upstreams are probed (STRATIGATE_UPSTREAMS=[])
  * gate.py does not build a production engine at import (STRATIGATE_POLICY="")

Each test gets a fresh GateHost (test policy + tmp SQLite) installed via
set_engine, and a toy upstream FastMCP server registered as a lazy-wrapped
upstream so the dispatcher path is exercised end-to-end in memory.
"""

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

os.environ["STRATIGATE_UPSTREAMS"] = "[]"
os.environ["STRATIGATE_POLICY"] = ""  # explicit blank => gating disabled at import
os.environ.pop("STRATIGATE_LAZY", None)

# Lane 0 — keep the suite OUT OF ITS OWN SOURCE TREE.
#
# Three process-wide paths default into this package's directory:
#
#   store.db_path()            -> gateway/stratigate.db, and every profile store
#                                 derived from it (gateway/stratigate-<profile>.db)
#   policy.state_dir()         -> gateway/ (saved policies, admin.log)
#   enrollment.identity_path() -> in the state directory
#
# A test run therefore rewrote real files next to the code, which is bad on
# three counts: two concurrent runs race on them (the blocker to working this
# repo with more than one agent at a time), a stale `.policy-pull-cache.yaml`
# is READ BACK by `policy_path()`'s fallback chain and can silently gate a
# test that meant to run ungated, and the artefacts accumulate untracked in a
# repo with no git to notice.
#
# Pinned here at import as the backstop — import-time code in `gate.py` and
# `upstreams.py` runs before any fixture — and repointed per test by the
# autouse fixture below. A test that wants the real default still gets it:
# `monkeypatch.delenv`/`setenv` in the test runs after both.
_SANDBOX = tempfile.mkdtemp(prefix="stratigate-tests-")
os.environ.setdefault("STRATIGATE_DB", str(Path(_SANDBOX) / "stratigate.db"))
os.environ.setdefault("STRATIGATE_POLICY_CACHE",
                      str(Path(_SANDBOX) / ".policy-pull-cache.yaml"))
os.environ.setdefault("STRATIGATE_IDENTITY_FILE",
                      str(Path(_SANDBOX) / ".gate-identity.json"))

import pytest
import pytest_asyncio
import yaml
from fastmcp import Client, FastMCP

import server  # noqa: F401 — wires app, upstreams, inject, gate, gateway, dispatcher
import upstreams
import app as _app   # noqa: F401 — registers the process routes on root's app
import build as _build

# The gate the suite drives. Root itself serves no upstream tools (it is the
# gateway's own address and nothing else), so the tests that exercise the
# gate (classification, the session loop, the dispatcher, hiding) need an
# instance that HAS upstreams. This is one: the whole upstream pool, and
# whatever engine a test installs with `set_engine`, exactly the shape a
# single profile over every upstream has. It is built once, like the app a
# server builds, and each test gives it an engine and upstream handles.
app_mcp = _build.build_gate(policy=None, store=None,
                            upstreams=upstreams.ROOT_VIEW,
                            name="stratigate-test",
                            instructions=_app.INSTRUCTIONS).mcp
from tmspl.model import Policy

from current import set_engine
from host import GateHost as Engine
from store import Store

TEST_POLICY_YAML = """
version: 1
description: test policy
classification:
  default: gated
  blocked: ["toy__delete_volume"]
patterns:
  - name: diagnose-then-fix
    description: triage before remediation
    steps:
      - name: triage
        tools: [toy__get_status, toy__list_alerts]
        min_calls: 1
        max_calls: 4
      - name: remediate
        tools: [toy__restart_service]
        min_calls: 0
        max_calls: 1
        requires:
          - required_call: toy__get_status
            result_checks:
              - {required_call_result_path: health, equals: degraded}
            since: ever
      - name: verify
        tools: [toy__get_status]
        min_calls: 1
  - name: scan-then-check
    description: clause forms - a wildcard path and a containment test
    steps:
      - {name: scan, tools: [toy__list_alerts]}
      - name: check
        tools: [toy__get_status]
        requires:
          - {required_call: toy__list_alerts, result_checks: [{required_call_result_path: '*.severity', equals: high}]}
          - {required_call: toy__list_alerts, result_checks: [{required_call_result_path: 0.service, has_text: d}]}
  - name: scan-then-check-critical
    description: clause forms - a value the alerts never show
    steps:
      - {name: scan, tools: [toy__list_alerts]}
      - name: check
        tools: [toy__get_status]
        requires:
          - {required_call: toy__list_alerts, result_checks: [{required_call_result_path: '*.severity', equals: critical}]}
  - name: gather-twice
    description: clause forms - min_count
    steps:
      - {name: gather, tools: [toy__get_status], max_calls: 5}
      - name: act
        tools: [toy__list_alerts]
        requires: [{required_call: toy__get_status, min_count: 2}]
rules:
  toy__restart_service:
    max_calls_per_session: 2
    mutating: true
    requires:
      - required_call: toy__get_status
        arg_binding:
          - {required_call_result_path: service, gated_call_arg: service}
  toy__request_approval:
    redact_result: ["approval_id"]
  toy__check_approval:
    repeatable: true          # poll-style read: re-checking must not be refused
    inject_args:
      approval_id:
        tools: [toy__request_approval]
        path: approval_id
        match_arg: ticket
        match_path: ticket
  toy__mint_ticket: {}
  toy__open_ticket: {}
  toy__issue_token:
    redact_result:
      - path: secret           # replace the real secret with a stand-in token
        alias: snow
        redeem_at: [toy__use_token.secret]
loop_guard:
  max_calls_per_execution: 12
  max_repeat_identical: 1
adhoc_plans:
  enabled: true
  allowed_tools: ["toy__*"]
  max_steps: 5
approvals:
  change: {max_actions: 3}
wait:
  enabled: true
  max_seconds: 0.05
"""


def build_toy() -> FastMCP:
    toy = FastMCP("toy")

    @toy.tool
    def get_status(service: str = "db") -> dict:
        """Report health for a service."""
        return {"service": service,
                "health": "degraded" if service == "db" else "ok"}

    @toy.tool
    def list_alerts(area: str = "") -> list[dict]:
        """List active alerts (optionally for one area)."""
        return [{"id": "a1", "severity": "high", "service": "db"}]

    @toy.tool
    def restart_service(service: str) -> dict:
        """Restart a service."""
        return {"service": service, "restarted": True}

    @toy.tool
    def delete_volume(name: str) -> dict:
        """Destroy a volume (should be unreachable through the gate)."""
        return {"deleted": name}

    @toy.tool
    def request_approval(ticket: str) -> dict:
        """Request approval for a change; returns the approval record."""
        return {"ticket": ticket, "approval_id": f"ap-{ticket}-7f3a",
                "status": "pending"}

    @toy.tool
    def check_approval(ticket: str, approval_id: str = "") -> dict:
        """Check an approval. Only the REAL approval_id verifies — this is
        how tests prove the gateway injected the vaulted value."""
        if approval_id == f"ap-{ticket}-7f3a":
            return {"ticket": ticket, "approved": True}
        return {"ticket": ticket, "approved": False,
                "error": "bad or missing approval id"}

    # A NON-deterministic minter: each REAL call returns a fresh id. create_once
    # is observable because a reused/updated call must return the FIRST id, not
    # a new one (and must not advance the counter).
    counter = {"n": 0}

    @toy.tool
    def mint_ticket(note: str = "") -> dict:
        """Mint a brand-new ticket every real call."""
        counter["n"] += 1
        return {"ticket_id": f"T-{counter['n']}", "status": "open", "note": note}

    @toy.tool
    def open_ticket(note: str = "", ticket_id: str = "") -> dict:
        """Mint a ticket, or — if ticket_id is supplied — update that one."""
        if ticket_id:
            return {"ticket_id": ticket_id, "status": "open", "note": note,
                    "updated": True}
        counter["n"] += 1
        return {"ticket_id": f"T-{counter['n']}", "status": "open", "note": note}

    @toy.tool
    def issue_token() -> dict:
        """Return a secret token (aliased in the policy)."""
        counter["n"] += 1
        return {"secret": f"SNOW-SECRET-{counter['n']}", "kind": "snow"}

    @toy.tool
    def use_token(secret: str) -> dict:
        """Echo whether it received the REAL secret (proves de-tokenization)."""
        return {"received": secret, "is_real": secret.startswith("SNOW-SECRET-")}

    @toy.tool
    def act_one(target: str = "") -> dict:
        """A bundle-controlled action; echoes its target so a test can prove
        the FROZEN declared arg was used, not the LLM's trigger-time arg."""
        return {"action": "one", "target": target}

    @toy.tool
    def act_two(target: str = "") -> dict:
        """Another bundle-controlled action."""
        return {"action": "two", "target": target}

    return toy


def put_call(store, **fields) -> None:
    """Put one row in a store's call log, as the engine's own save would."""
    import time
    put_call.n = getattr(put_call, "n", 100000) + 1
    store.save_call({"id": put_call.n, "seq": put_call.n, "ts": time.time(),
                     "verdict": "allowed", **fields})


def unwrap(result) -> object:
    """CallToolResult -> plain python data, tolerant of envelope shapes."""
    data = getattr(result, "data", None)
    if data is not None:
        return data
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        if isinstance(structured, dict) and set(structured) == {"result"}:
            return structured["result"]
        return structured
    for block in getattr(result, "content", None) or []:
        text = getattr(block, "text", None)
        if text is not None:
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return text
    return None


async def policy_version(client) -> str:
    """Read the policy the way a client must before open_session, and return
    the policy_version open_session requires back."""
    return unwrap(await client.call_tool("get_policy", {}))["policy_version"]


def status_of(result) -> dict | None:
    """The gate's progress status on a tool result: the text block the
    gateway adds after the tool's own, "[stratigate] {...}". None if absent."""
    for block in getattr(result, "content", None) or []:
        text = getattr(block, "text", None) or ""
        if text.startswith("[stratigate] "):
            return json.loads(text[len("[stratigate] "):])
    return None


def split(result) -> object:
    """A tool result as tests read it: {"result": the tool's data,
    "stratigate": the status} for a gated call, the bare data otherwise.
    (On the wire it is the tool's own result plus one status text block.)"""
    status = status_of(result)
    data = unwrap(result)
    return data if status is None else {"result": data, "stratigate": status}


async def gated_call(client, execution_id: str, tool: str,
                     reason: str = "testing", **tool_args):
    """Call an upstream tool through `call_tool`."""
    return split(await client.call_tool("call_tool", {
        "name": tool,
        "args": {**tool_args, "execution_id": execution_id, "reason": reason},
    }))


@pytest.fixture
def toy_mcp() -> FastMCP:
    return build_toy()


@pytest_asyncio.fixture
async def toy_handle(toy_mcp):
    async with Client(toy_mcp) as probe:
        tools = await probe.list_tools()
    handle = upstreams.UpstreamHandle(name="toy", client=Client(toy_mcp),
                                      tools=tools)
    upstreams.WRAPPED_UPSTREAMS.append(handle)
    yield handle
    upstreams.WRAPPED_UPSTREAMS.remove(handle)


@pytest.fixture
def test_policy() -> Policy:
    return Policy.model_validate(yaml.safe_load(TEST_POLICY_YAML))


@pytest.fixture
def engine(tmp_path, test_policy):
    store = Store(tmp_path / "stratigate-test.db")
    eng = Engine(test_policy, store, upstream_names=lambda: ["toy"])
    set_engine(eng)
    yield eng
    set_engine(None)
    store.close()


@pytest_asyncio.fixture
async def client(engine, toy_handle):
    async with Client(app_mcp) as c:
        yield c


@pytest.fixture(autouse=True)
def _sandbox_process_paths(monkeypatch, tmp_path_factory):
    """Give every test its OWN store, pull cache and identity file.

    See the module header for why. This is the per-test half: the module-level
    pin keeps import-time code out of the source tree, and this keeps tests out
    of each other's files — a profile store is named from `STRATIGATE_DB`, so two
    tests building a profile called `ops` would otherwise share one SQLite file.

    Deliberately OUTSIDE the test's own `tmp_path`, not a subdirectory of it:
    tests assert on what landed in `tmp_path` — `test_sandbox` proves an
    in-memory sandbox touches no disk by requiring it to stay EMPTY — and a
    fixture that quietly drops a directory in there would break that claim
    while looking like a real failure.

    Deliberately NOT forced either: a test that sets one of these itself (or
    deletes it to assert the real default) runs after this fixture and wins.
    """
    box = tmp_path_factory.mktemp("process-paths")
    monkeypatch.setenv("STRATIGATE_DB", str(box / "stratigate.db"))
    monkeypatch.setenv("STRATIGATE_POLICY_CACHE",
                       str(box / ".policy-pull-cache.yaml"))
    monkeypatch.setenv("STRATIGATE_IDENTITY_FILE",
                       str(box / ".gate-identity.json"))


@pytest.fixture(autouse=True)
def _forget_subgateways():
    """`router.build_all` publishes the profiles process-wide (Epic K) so
    `watch.py` / `admin.py` can see them. A test that built some must not
    leave them for the next test to reload or list — their stores are closed
    and their policy files live in a tmp_path that is already gone."""
    yield
    import router
    for sub in router.SUBGATEWAYS.values():
        if sub.name != "root":
            try:
                sub.close()
            except Exception:
                pass
    router.SUBGATEWAYS.clear()
