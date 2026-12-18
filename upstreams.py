"""Upstream MCP server loading, lazy-detection, and mounting.

Reads upstream config from (in priority order):
  1. STRATIGATE_UPSTREAMS env var — JSON array of upstream objects
  2. upstreams.json in the same directory as this file

Each upstream object schema:
  {
    "name": "myserver",              # used as the mount prefix
    "transport": "streamable-http",  # or "sse", "stdio"
    "url": "http://host:port/mcp",   # for http/sse transports
    # "command": ["python", "s.py"], # for stdio transport
    "lazy": true,                    # OPTIONAL per-upstream override (see below)
    "allow_dispatcher": true         # OPTIONAL, default false (see below)
  }

AN UPSTREAM WITH ITS OWN DISPATCHER
A policy judges a call by the tool's NAME. An upstream that offers one tool
which runs any of its operations (`call_tool(name, arguments)`) defeats that:
the policy sees `ops__call_tool`, and the upstream picks the real operation
from the arguments, so a rule on `ops__delete` never applies. Such an
upstream is recognised only by name (it lists both `find_tools` and
`call_tool`); nothing in MCP says a tool is a dispatcher. Its two dispatcher
tools are NOT listed and are refused, unless the upstream's entry sets
"allow_dispatcher": true. Set it only when every operation behind that
dispatcher may be run by anyone the policy lets call it.
(Security review 2026-12-08, finding 22. A dispatcher under another name is
not recognised: class such a tool `blocked` in the policy.)

LAZY LOADING (OPT-IN — DEFAULT OFF)
-----------------------------------
By default upstreams are PASSTHROUGH: their tools are advertised directly.
Lazy-wrapping is an explicit opt-in. At startup stratigate connects to each
upstream once and lists its tools, then decides the mode:

  * If the upstream already exposes its own dispatcher (advertises both
    `find_tools` and `call_tool`), it is treated as ALREADY-LAZY and is
    mounted/passed-through untouched — its dispatcher tools appear namespaced
    as `{name}__find_tools` etc. stratigate never re-wraps a lazy upstream.

  * Otherwise the upstream is "wrapped" iff:
        wrap = upstream["lazy"]   if the per-upstream "lazy" key is set
             else STRATIGATE_LAZY env truthy   (default: false)
    So with no "lazy" key and STRATIGATE_LAZY unset, the upstream is NOT
    wrapped. A per-upstream "lazy": false also overrides a global true.
    A wrapped upstream's tools are NOT advertised directly. They are cached
    and re-exposed through stratigate's single global dispatcher
    (find_tools / describe_tool / call_tool — see dispatcher.py). This keeps
    the client's tool list small.

  * A non-wrapped upstream (the default) is mounted as a proxy and its tools
    are advertised directly (with stratigate's injection decoration applied).

WRAPPED_UPSTREAMS is the registry the dispatcher reads.

UPSTREAM HEALTH (ROADMAP M2)
----------------------------
Until M2 the boot probe above was the ONLY question this process ever asked
an upstream. That had three consequences, all of them operator-visible:

  * an upstream DOWN AT BOOT got no handle, so it vanished from
    `/admin/upstreams` and the `/admin/status` counts. It did not read as
    *down*, it DISAPPEARED — its error survived only in `UPSTREAM_STATUS`,
    which was then exposed by a `list_upstreams` MCP tool to the GATED AGENT
    rather than to an operator. That asymmetry was itself the bug. (The
    tool has since been removed.)
  * there was no re-probe, no reconnect and no passive signal, so an
    upstream that went down while the gate ran looked identical to one that
    was fine, and `open`/passthrough failures were recorded nowhere.
  * an upstream that was down at boot could never come back without a pod
    roll.

So every upstream now carries an `UpstreamHealth` — `state`, `last_ok_at`,
`last_error`, `consecutive_failures`, `tool_count` — fed from BOTH ends:

  ACTIVE   a daemon re-probe thread (`STRATIGATE_UPSTREAM_PROBE` seconds,
           default 60; `0` disables) that lists each upstream's tools with a
           throwaway connection. It also RE-ADMITS: an upstream that answers
           having never been admitted is wired in place — handle, mount and
           all — with no restart.
  PASSIVE  every real call, because the pool's clients are `_ObservedClient`
           and report their own outcomes. This covers the passthrough/open
           path, which the ledger never sees.

The state vocabulary is M1's, reused deliberately (`SERVING`/`DEGRADED`/
`DOWN`); `router.py` imports it from here rather than defining a second one,
because router already imports this module and not the other way round.

A note on what counts as a FAILURE. `ToolError` from an upstream is the
upstream ANSWERING — with a tool-level error. That is a statement about the
tool, not about reachability, and recording it as a failure would let one
bad argument mark a perfectly healthy server `down`. Only transport-level
exceptions (connect, timeout, protocol) count against an upstream.
"""

import asyncio
import contextvars
import json
import os
import sys
import threading
import time
import weakref
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from fastmcp.client import Client
from fastmcp.client.transports import (SSETransport, StreamableHttpTransport,
                                       infer_transport)
from fastmcp.exceptions import ToolError
from fastmcp.server import create_proxy

import surface
import toolnames

_HERE = Path(__file__).parent

# Tool names whose presence on an upstream marks it as "already lazy".
_LAZY_MARKERS = {"find_tools", "call_tool"}

# The dispatcher tools of upstreams that have their own and were not opted
# in (`allow_dispatcher`), as "<upstream>__<tool>". Not listed, and refused.
BLOCKED_DISPATCHERS: set[str] = set()


def dispatcher_blocked(canonical: str | None) -> bool:
    return canonical in BLOCKED_DISPATCHERS


def _env_truthy(val: str | None) -> bool:
    return (val or "").strip().lower() in {"1", "true", "yes", "on"}


GLOBAL_LAZY = _env_truthy(os.environ.get("STRATIGATE_LAZY"))


# --------------------------------------------------------------------------- #
# M2 — per-upstream health
# --------------------------------------------------------------------------- #

# ROADMAP M1's health vocabulary, defined HERE and re-exported by `router.py`.
# It is one vocabulary for two kinds of component on purpose: an operator
# reading `down` next to a profile and `down` next to an upstream must not have
# to learn that they mean different things. The definition lives in this
# module only because `router` imports `upstreams` — the dependency runs one
# way, so the shared names have to sit at the bottom of it.
#
#   serving   the last thing we asked it, it answered
#   degraded  it has started failing, but not yet consistently enough to call
#             it down (a single flaky call is not an outage)
#   down      a dedicated probe could not reach it, or calls have failed
#             `STRATIGATE_UPSTREAM_DOWN_AFTER` times in a row
SERVING = "serving"
DEGRADED = "degraded"
DOWN = "down"

_PROBE_DEFAULT_SECONDS = 60.0
_DOWN_AFTER_DEFAULT = 2


def probe_interval() -> float:
    """Seconds between re-probes. Unset = 60; `0` disables the thread."""
    raw = os.environ.get("STRATIGATE_UPSTREAM_PROBE")
    if raw is None or not raw.strip():
        return _PROBE_DEFAULT_SECONDS
    try:
        return max(0.0, float(raw))
    except ValueError:
        return _PROBE_DEFAULT_SECONDS


def _down_after() -> int:
    """Consecutive CALL failures before an upstream is called down. A failed
    dedicated probe goes straight to `down` regardless — it has no other
    explanation."""
    try:
        return max(1, int(os.environ.get("STRATIGATE_UPSTREAM_DOWN_AFTER")
                          or _DOWN_AFTER_DEFAULT))
    except ValueError:
        return _DOWN_AFTER_DEFAULT


@dataclass
class UpstreamHealth:
    """What this process knows about one upstream's reachability."""
    name: str
    state: str = SERVING
    last_ok_at: float | None = None
    last_error: str = ""
    consecutive_failures: int = 0
    tool_count: int | None = None
    last_probe_at: float | None = None
    # False until a probe has succeeded and the upstream has been wired in
    # (handle and/or mount). A configured-but-never-admitted upstream is the
    # one that used to disappear; it is reported, loudly, as `down`.
    admitted: bool = False

    @property
    def reason(self) -> str:
        return "" if self.state == SERVING else (self.last_error or
                                                 "upstream unreachable")

    def report(self) -> dict:
        return {
            "name": self.name,
            "state": self.state,
            "reason": self.reason,
            "last_ok_at": self.last_ok_at,
            "last_error": self.last_error or None,
            "consecutive_failures": self.consecutive_failures,
            "tool_count": self.tool_count,
            "last_probe_at": self.last_probe_at,
            "admitted": self.admitted,
        }


# name -> UpstreamHealth. Written from the probe thread AND from request
# tasks, so every mutation goes through `_HEALTH_LOCK`.
HEALTH: dict[str, UpstreamHealth] = {}
_HEALTH_LOCK = threading.Lock()


def _mutable_health(name: str) -> UpstreamHealth:
    h = HEALTH.get(name)
    if h is None:
        h = HEALTH[name] = UpstreamHealth(name=name)
    return h


def health_of(name: str) -> UpstreamHealth:
    """This upstream's health record. NON-mutating: an upstream nothing has
    ever observed (a test handle, an in-memory mock pack) reads `serving`
    without acquiring a permanent entry in the registry."""
    with _HEALTH_LOCK:
        return HEALTH.get(name) or UpstreamHealth(name=name)


def record_ok(name: str, *, tool_count: int | None = None,
              probe: bool = False) -> None:
    """An upstream answered. Clears the failure streak outright: reachability
    is about the LAST outcome, not a decaying average, or a server that came
    back would keep reading `degraded` for no reason anybody could act on."""
    now = time.time()
    with _HEALTH_LOCK:
        h = _mutable_health(name)
        was = h.state
        h.state = SERVING
        h.last_ok_at = now
        h.last_error = ""
        h.consecutive_failures = 0
        if tool_count is not None:
            h.tool_count = tool_count
        if probe:
            h.last_probe_at = now
    if was != SERVING:
        print(f"stratigate: upstream {name!r} is SERVING again "
              f"(was {was})", file=sys.stderr)


def record_failure(name: str, exc: BaseException, *,
                   probe: bool = False) -> None:
    """An upstream could not be reached. `probe=True` means a DEDICATED
    connection attempt failed, which admits no other reading — straight to
    `down`. A failed call is softer: it goes `degraded` first and only turns
    `down` after `STRATIGATE_UPSTREAM_DOWN_AFTER` in a row, so one timeout
    under load does not evict a healthy server from an operator's view."""
    detail = f"{type(exc).__name__}: {exc}"
    now = time.time()
    with _HEALTH_LOCK:
        h = _mutable_health(name)
        was = h.state
        h.consecutive_failures += 1
        h.last_error = detail
        if probe:
            h.last_probe_at = now
        h.state = (DOWN if probe or h.consecutive_failures >= _down_after()
                   else DEGRADED)
        now_state = h.state
    if was != now_state and now_state == DOWN:
        print(f"stratigate: upstream {name!r} is DOWN — {detail}",
              file=sys.stderr)


def _row_health(st: dict) -> dict:
    """(state, reason) for one `UPSTREAM_STATUS` row, preferring the live
    health record and falling back to the boot probe's own error. The
    fallback matters for a row installed by something other than the probe
    loop (tests, `sandbox.py`'s mock pack), which has no health entry."""
    name = st["name"]
    with _HEALTH_LOCK:
        h = HEALTH.get(name)
    if h is not None:
        return {"state": h.state, "reason": h.reason,
                "last_ok_at": h.last_ok_at,
                "consecutive_failures": h.consecutive_failures}
    err = st.get("error")
    return {"state": DOWN if err else SERVING, "reason": err or "",
            "last_ok_at": None, "consecutive_failures": 1 if err else 0}


def inventory() -> list[dict]:
    """Every upstream this PROCESS fronts, as status-shaped rows.

    Two sources, unioned, and BOTH are load-bearing:

      * `UPSTREAM_STATUS` — one row per CONFIGURED upstream, present whether
        or not it ever answered. This is the half that fixes M2's bug: a
        down-at-boot upstream has no handle, and listing handles made it
        vanish rather than read `down`.
      * registered HANDLES with no config row — `sandbox.py`'s in-memory mock
        packs and the tests register handles directly, never through
        `_load_config`. Listing only config rows would make THOSE disappear,
        which is the same bug pointed the other way.
    """
    rows = list(UPSTREAM_STATUS)
    seen = {s["name"] for s in rows}
    for h in WRAPPED_UPSTREAMS + PASSTHROUGH_HANDLES:
        if h.name in seen:
            continue
        seen.add(h.name)
        rows.append({"name": h.name, "transport": None, "url": None,
                     "already_lazy": False, "mode": h.mode,
                     "tool_count": len(h.tools), "error": None,
                     "in_process": True})
    return rows


def health_summary(names: list[str] | None = None) -> dict:
    """Counts an operator can read at a glance — `configured` FIRST, because
    "3 configured / 2 serving" is the sentence that makes a missing upstream
    visible. A count of handles alone never could."""
    rows = [s for s in inventory() if names is None or s["name"] in names]
    out = {"configured": len(rows), SERVING: 0, DEGRADED: 0, DOWN: 0}
    for st in rows:
        out[_row_health(st)["state"]] += 1
    return out


def health_report(names: list[str] | None = None) -> list[dict]:
    """One health row per upstream this process fronts — including the ones
    with no handle, which is the whole point."""
    return [{**health_of(s["name"]).report(), **_row_health(s)}
            for s in inventory() if names is None or s["name"] in names]


def _load_config() -> list[dict]:
    raw = os.environ.get("STRATIGATE_UPSTREAMS")
    if raw:
        return check_names(json.loads(raw))
    cfg_file = _HERE / "upstreams.json"
    if cfg_file.exists():
        return check_names(json.loads(cfg_file.read_text()))
    return []


def check_names(configs: list[dict]) -> list[dict]:
    """Refuse a configuration whose upstream names could not be told apart
    from tool names, or from each other. The gateway does not start: a tool
    judged under another's policy name is not something to find out later."""
    seen: set[str] = set()
    for cfg in configs:
        name = cfg.get("name") if isinstance(cfg, dict) else None
        problem = toolnames.name_problem(name)
        if problem is None and name in seen:
            problem = f"two upstreams are named {name!r}"
        if problem:
            raise ValueError(f"upstreams configuration: {problem}. Rename "
                             "the upstream (and the policies that name its "
                             "tools)")
        seen.add(name)
    return configs


class _ObservedClient(Client):
    """A pool client that reports its OWN outcomes into `HEALTH` (M2).

    Instrumenting the client rather than the callers is deliberate. The gate
    reaches upstreams from four places (`gate.py` three times, `linkage.py`
    once) and the passthrough proxies reach them from fastmcp's own code,
    which no lane owns — a caller-side hook would therefore cover the gated
    path and miss the `open`/passthrough path, which is exactly the path
    whose failures were recorded nowhere. One wrapper here covers all of it,
    including the proxies, because `create_proxy` clones this client with
    `copy.copy` and the subclass (and `_sg_upstream`) survive the clone.
    """

    # Set immediately after construction by `_make_client`.
    _sg_upstream: str = ""

    async def __aenter__(self):
        try:
            return await super().__aenter__()
        except Exception as exc:          # cannot connect: that IS the signal
            record_failure(self._sg_upstream, exc)
            mark_not_sent(exc)
            raise

    async def list_tools(self, *args, **kwargs):
        try:
            out = await super().list_tools(*args, **kwargs)
        except Exception as exc:
            record_failure(self._sg_upstream, exc)
            raise
        record_ok(self._sg_upstream, tool_count=len(out))
        return out

    async def call_tool(self, *args, **kwargs):
        try:
            out = await super().call_tool(*args, **kwargs)
        except ToolError:
            # The upstream ANSWERED, with a tool-level error. Reachability is
            # not in question; a bad argument must not mark a server down.
            record_ok(self._sg_upstream)
            raise
        except Exception as exc:
            record_failure(self._sg_upstream, exc)
            raise
        record_ok(self._sg_upstream)
        return out


def mark_not_sent(exc: BaseException) -> None:
    """Note on an exception that it was raised BEFORE any call was sent to
    the upstream (the connection could not be made). The call path reads
    this to tell "never ran" from "may have run"."""
    try:
        exc._sg_not_sent = True
    except Exception:                     # an exception that takes no attributes
        pass


def never_sent(exc: BaseException) -> bool:
    """Whether the exception, or anything it was raised from, is marked as
    raised before the call was sent."""
    seen: set[int] = set()
    todo = [exc]
    while todo:
        each = todo.pop()
        if each is None or id(each) in seen:
            continue
        seen.add(id(each))
        if getattr(each, "_sg_not_sent", False):
            return True
        todo += [each.__cause__, each.__context__,
                 *getattr(each, "exceptions", ())]
    return False


class _KeepsCallerCredential:
    """An HTTP transport that never sends the caller's `Authorization`
    header on to the upstream.

    fastmcp's proxy turns that forwarding ON for any client it is given
    (`forward_incoming_headers = True`, set from its own code after the
    client is built), on the reasoning that a proxy passes its caller's
    credential through. This gateway is not that: what a caller presents
    opens THIS gateway and is nobody else's to see (dev-note 0014, rule 1).
    Found live on 2026-12-12: a mounted upstream received the caller's key or
    OAuth token on every call. The switch is made unsettable here, so the
    answer does not depend on which library code touches the transport.
    """

    @property
    def forward_incoming_headers(self) -> bool:
        return False

    @forward_incoming_headers.setter
    def forward_incoming_headers(self, _value: bool) -> None:
        pass


class _HttpTransport(_KeepsCallerCredential, StreamableHttpTransport):
    pass


class _SseTransport(_KeepsCallerCredential, SSETransport):
    pass


def _make_client(cfg: dict, *, observed: bool = True) -> Client:
    """A client for one upstream.

    `observed=False` returns a plain `Client` for the dedicated re-probe,
    which records its own outcome with `probe=True` (a failed probe is
    `down`, a failed call is only `degraded`) and must not double-count.
    """
    cls = _ObservedClient if observed else Client
    transport = cfg.get("transport", "streamable-http")
    if transport in ("streamable-http", "sse"):
        # which of the two the URL is, decided as the library decides it
        kind = _SseTransport if isinstance(infer_transport(cfg["url"]),
                                           SSETransport) else _HttpTransport
        client = cls(kind(cfg["url"]))
    elif transport == "stdio":
        cmd = cfg["command"]
        client = cls({"command": cmd[0], "args": cmd[1:]})
    else:
        raise ValueError(f"Unknown transport: {transport!r}")
    if observed:
        client._sg_upstream = cfg["name"]
    return client


@dataclass
class UpstreamHandle:
    """An upstream the dispatcher can route a call to (its own Client)."""
    name: str
    client: Client
    tools: list[Any] = field(default_factory=list)  # cached mcp.types.Tool
    mode: str = "wrapped"


# Populated below; read by dispatcher.py.
WRAPPED_UPSTREAMS: list[UpstreamHandle] = []
# Passthrough upstreams are mounted (advertised directly) AND given a handle
# here so the dispatcher's call_tool can still reach them — a forgiving
# fallback for clients that route everything through call_tool. They are NOT
# advertised via the dispatcher's tool list (see dispatcher visibility).
PASSTHROUGH_HANDLES: list[UpstreamHandle] = []
# Per-upstream startup status, read by the engine and the admin routes.
UPSTREAM_STATUS: list[dict] = []
# upstream name -> raw tool names discovered at startup (all modes). Lets the
# dispatcher give a helpful error when a passthrough tool is called the wrong
# way (it knows the real advertised names).
UPSTREAM_TOOLS: dict[str, list[str]] = {}


async def _list_upstream_tools(client: Client) -> list[Any]:
    async with client:
        return await client.list_tools()


def _probe(client: Client) -> list[Any]:
    """Connect once and return the upstream's advertised tools."""
    return asyncio.run(_list_upstream_tools(client))


def _should_wrap(cfg: dict) -> bool:
    if "lazy" in cfg:
        return bool(cfg["lazy"])
    return GLOBAL_LAZY


UPSTREAM_CONFIGS: list[dict] = _load_config()

# Epic K (K1): PASSTHROUGH upstreams are mounted as proxies onto a FastMCP
# app — but WHICH app is now a per-instance question, so the probe loop only
# records the config and each gate instance mounts what its own view selects.
# Config parsing and probing stay per-PROCESS (one probe cycle, one client
# per upstream server); only the mounting and the name lookups are per-view.
PASSTHROUGH_CONFIGS: list[dict] = []

# M2: every app a view has mounted onto — `(view_ref, app_ref, mounted_names)`
# — so a LATE-admitted passthrough upstream can be mounted into the apps that
# are already serving instead of waiting for a pod roll. Weak on both refs: a
# torn-down subgateway's app must not be kept alive by this list. The name set
# is what keeps a re-admission from mounting a second proxy over one that is
# already there (caught live: fastmcp then serves "Duplicate list_tools
# component" for every tool of that upstream).
_MOUNTS: "list[tuple[weakref.ref, weakref.ref, set]]" = []
_ADMIT_LOCK = threading.RLock()


def _status_for(name: str) -> dict | None:
    for st in UPSTREAM_STATUS:
        if st["name"] == name:
            return st
    return None


def _mount_live(cfg: dict) -> None:
    """Mount a just-admitted passthrough upstream onto every already-built app
    whose view wants it AND has not already got it.

    Both halves of that condition earn their keep:

      * `_wanted` is re-asked because it can CHANGE. A profile with a
        pattern-only selector cannot contain an upstream whose tool names are
        unknown, and an upstream that has never answered has none — so such a
        profile legitimately excluded it at boot and legitimately includes it
        now. Without this, that profile would still need a pod roll.
      * the name set is re-asked because the ordinary case is an upstream
        that WAS mounted while down (as a bare proxy, so the path exists) and
        has simply started answering. Mounting again there is a duplicate.

    Best-effort by design: a mount that fails leaves the upstream reachable
    through the dispatcher's `call_tool` fallback, which needs no mount at
    all — still better than the pre-M2 answer of "restart the pod".
    """
    name = cfg["name"]
    for entry in list(_MOUNTS):
        view_ref, app_ref, mounted = entry
        view, app = view_ref(), app_ref()
        if view is None or app is None:
            _MOUNTS.remove(entry)
            continue
        if name in mounted or not view._wanted(name):
            continue
        try:
            app.mount(create_proxy(_make_client(cfg), name=name),
                      namespace=toolnames.mount_namespace(name))
            mounted.add(name)
        except Exception as exc:
            print(f"stratigate: upstream {name!r} came back but could not be "
                  f"mounted live ({type(exc).__name__}: {exc}) — it is "
                  f"reachable via the dispatcher until the next restart",
                  file=sys.stderr)


def _admit(cfg: dict, tools: list | None, error: str | None) -> None:
    """(Re-)register one upstream from a probe outcome. Idempotent, and the
    single path both boot and the re-probe thread take, so a re-admitted
    upstream is wired EXACTLY the way a boot-reachable one would have been —
    same wrap decision, same handles, same mode string.

    The error branch deliberately does NOT unwire anything. An upstream that
    stops answering keeps its handle and its mount and reads `down`; dropping
    it is how it used to vanish from the operator's view, which is the
    asymmetry M2 exists to remove.
    """
    name = cfg["name"]
    with _ADMIT_LOCK:
        st = _status_for(name)
        if st is None:
            st = {"name": name,
                  "transport": cfg.get("transport", "streamable-http"),
                  "url": cfg.get("url"),
                  "already_lazy": False,
                  "mode": "passthrough",
                  "tool_count": None,
                  "error": None}
            UPSTREAM_STATUS.append(st)
        st["error"] = error

        if error is not None:
            if not health_of(name).admitted and cfg not in PASSTHROUGH_CONFIGS:
                # Never admitted: still mount it as a plain proxy so the path
                # exists and the failure surfaces on use — the pre-M2
                # behaviour, kept.
                PASSTHROUGH_CONFIGS.append(cfg)
                st["mode"] = "passthrough"
            return

        tools = tools or []
        already_lazy = _LAZY_MARKERS.issubset({t.name for t in tools})
        st["already_lazy"] = already_lazy
        st["tool_count"] = len(tools)
        mine = {f"{name}__{marker}" for marker in _LAZY_MARKERS}
        blocked = already_lazy and not cfg.get("allow_dispatcher")
        if blocked and not mine <= BLOCKED_DISPATCHERS:
            print(f"stratigate: upstream {name!r} has its own dispatcher "
                  "(find_tools/call_tool). Those two tools are blocked: a "
                  "policy cannot see which operation they run. Set "
                  '"allow_dispatcher": true on the upstream to allow them.',
                  file=sys.stderr)
        BLOCKED_DISPATCHERS.difference_update(mine)
        if blocked:
            BLOCKED_DISPATCHERS.update(mine)
        st["dispatcher_blocked"] = blocked
        UPSTREAM_TOOLS[name] = [t.name for t in tools]

        if health_of(name).admitted:
            # Already wired: refresh the cached tool lists in place. A view's
            # narrowed copies are keyed by handle identity, so mutating the
            # handle rather than replacing it would leave stale copies —
            # clear them.
            for h in WRAPPED_UPSTREAMS + PASSTHROUGH_HANDLES:
                if h.name == name:
                    h.tools = tools
            return

        if not already_lazy and _should_wrap(cfg):
            # Lazy-wrap: hide tools, route through stratigate's dispatcher.
            if cfg in PASSTHROUGH_CONFIGS:      # provisional mount from a
                PASSTHROUGH_CONFIGS.remove(cfg)  # failed earlier probe
            WRAPPED_UPSTREAMS.append(UpstreamHandle(
                name=name, client=_make_client(cfg), tools=tools,
                mode="wrapped"))
            st["mode"] = "wrapped"
        else:
            # Passthrough: mount as a proxy, advertise tools directly. This
            # covers already-lazy upstreams and opted-out upstreams.
            if cfg not in PASSTHROUGH_CONFIGS:
                PASSTHROUGH_CONFIGS.append(cfg)
            st["mode"] = ("passthrough-lazy" if already_lazy
                          else "passthrough")
            # Reachable, plain passthrough upstreams also get a dispatcher
            # handle (with their OWN fresh client, separate from the mounted
            # proxy's) so call_tool can reach them as a forgiving fallback.
            if not already_lazy:
                PASSTHROUGH_HANDLES.append(UpstreamHandle(
                    name=name, client=_make_client(cfg), tools=tools,
                    mode="passthrough"))
            # Apps built BEFORE this admission: `_mount_live` decides per app
            # whether they already have it (usually yes — it was mounted as a
            # bare proxy while down) or now want it for the first time.
            if _MOUNTS:
                _mount_live(cfg)
        with _HEALTH_LOCK:
            _mutable_health(name).admitted = True


def probe_upstream(cfg: dict) -> bool:
    """One dedicated probe of one upstream, recorded and admitted. Returns
    True when the upstream answered. Never raises: a probe is a question, and
    "no answer" is one of the answers."""
    name = cfg["name"]
    try:
        tools = _probe(_make_client(cfg, observed=False))
    except Exception as exc:
        record_failure(name, exc, probe=True)
        _admit(cfg, None, f"{type(exc).__name__}: {exc}")
        return False
    record_ok(name, tool_count=len(tools), probe=True)
    _admit(cfg, tools, None)
    return True


def probe_all() -> dict:
    """Probe every configured upstream once. Directly callable, which is how
    the re-admission path is tested without waiting on a thread."""
    return {cfg["name"]: probe_upstream(cfg) for cfg in UPSTREAM_CONFIGS}


def _probe_loop(interval: float, stop: threading.Event) -> None:
    while not stop.wait(interval):
        for cfg in list(UPSTREAM_CONFIGS):
            # A re-probe of an upstream that is ALREADY serving and already
            # admitted still runs: it is the only thing that notices an
            # upstream going away on an idle gate, where no call will.
            try:
                probe_upstream(cfg)
            except Exception as exc:            # belt and braces: this thread
                print(f"stratigate: upstream probe for {cfg.get('name')!r} "
                      f"raised {type(exc).__name__}: {exc}", file=sys.stderr)


_PROBE_THREAD: threading.Thread | None = None
_PROBE_STOP = threading.Event()


def start_probe_thread() -> threading.Thread | None:
    """Start the periodic re-probe. Idempotent; returns the thread, or None
    when there is nothing to probe or the interval is `0`.

    A DAEMON thread, like `watch.py`'s, and started AFTER the boot probe has
    already run: it must never delay the gate coming up, and it must never
    hold the process open at shutdown. It is also the reason the interval is
    the first tick's delay rather than the last — nothing is probed twice at
    boot.
    """
    global _PROBE_THREAD
    interval = probe_interval()
    if interval <= 0 or not UPSTREAM_CONFIGS:
        return None
    if _PROBE_THREAD is not None and _PROBE_THREAD.is_alive():
        return _PROBE_THREAD
    _PROBE_STOP.clear()
    _PROBE_THREAD = threading.Thread(
        target=_probe_loop, args=(interval, _PROBE_STOP), daemon=True,
        name="stratigate-upstream-probe")
    _PROBE_THREAD.start()
    return _PROBE_THREAD


def probing() -> bool:
    """Is the periodic re-probe running? If it is, an upstream that is down
    will be noticed when it comes back without any call being made to it."""
    return _PROBE_THREAD is not None and _PROBE_THREAD.is_alive()


def stop_probe_thread() -> None:
    """Ask the re-probe thread to stop (tests; an orderly shutdown)."""
    _PROBE_STOP.set()


for _cfg in UPSTREAM_CONFIGS:
    probe_upstream(_cfg)


@dataclass(frozen=True)
class Surface:
    """A profile's selector, COMPILED (Epic K / K3).

    `upstreams` are whole namespaces; `patterns` are fnmatch patterns over
    canonical "{upstream}__{tool}" names — the profile's `tools` plus whatever
    its `tags` expand to against ITS OWN policy. Compiled once when the profile
    is built, and again only when that profile's policy reloads (watch.py), so
    the per-call question "is this tool in my surface?" is a set lookup and a
    few fnmatches over precompiled strings — never a policy tag resolution.
    More to the point, a view built with a surface simply does not CONTAIN
    the tools outside it: they are absent from its handles, its advertised
    names and its mounts, rather than filtered out of them on every message.
    """
    upstreams: frozenset = frozenset()
    patterns: tuple = ()

    def allows(self, canonical: str) -> bool:
        namespace = canonical.split("__", 1)[0]
        if namespace in self.upstreams:
            return True
        return any(fnmatchcase(canonical, p) for p in self.patterns)

    def covers(self, upstream: str, tool_names: list[str]) -> bool:
        """Does ANY tool of this upstream fall inside the surface? An upstream
        with none is not in the view at all — not listed, not mounted, not
        routable."""
        if upstream in self.upstreams:
            return True
        return any(fnmatchcase(f"{upstream}__{t}", p)
                   for t in tool_names for p in self.patterns)


def _tool_names(name: str) -> list[str]:
    """Raw tool names of one upstream, from the boot probe or — for handles
    registered without one (tests, in-process mock packs) — the handles."""
    if name in UPSTREAM_TOOLS:
        return list(UPSTREAM_TOOLS[name])
    return [t.name for h in WRAPPED_UPSTREAMS + PASSTHROUGH_HANDLES
            if h.name == name for t in h.tools]


class UpstreamView:
    """One gate instance's slice of the process-wide upstream pool (K1).

    The POOL is shared: one config parse, one boot probe, one client per
    upstream server — N views over N subgateways cost nothing extra, and the
    gate is the only thing talking upstream, so per-instance clients would buy
    no isolation for N× sockets (ROADMAP K open decisions).

    A VIEW answers the four questions that differ per instance: which
    upstreams exist for me, which handles my dispatcher may route to, what my
    tools are advertised as, and what to mount on my app. `select=None` is the
    full pool, which is exactly the root gate.

    K3: a `surface` narrows a view to a profile's selectors AT CONSTRUCTION —
    handles come back with only the tools inside the surface (copies; the
    client is still the pool's), an upstream with no tool inside it is not in
    the view, and `allows()` is the compiled predicate the gate's remaining
    per-call checks consult as a backstop.
    """

    def __init__(self, select: list[str] | None = None,
                 surface: "Surface | None" = None):
        self.select = None if select is None else list(select)
        self.surface = surface
        self._narrowed: dict[int, UpstreamHandle] = {}

    def recompile(self, surface: "Surface | None") -> None:
        """A profile's policy reloaded: its tags may now expand differently."""
        self.surface = surface
        self._narrowed.clear()

    def _wanted(self, name: str) -> bool:
        if self.select is not None and name not in self.select:
            return False
        if self.surface is not None and not self.surface.covers(
                name, _tool_names(name)):
            return False
        return True

    def allows(self, canonical: str | None) -> bool:
        """Is this canonical upstream tool inside the view? None (one of
        stratigate's own tools) always is."""
        if canonical is None:
            return True
        if not self._wanted(canonical.split("__", 1)[0]):
            return False
        return self.surface is None or self.surface.allows(canonical)

    def _narrow(self, handle: UpstreamHandle) -> UpstreamHandle:
        if self.surface is None:
            return handle
        cached = self._narrowed.get(id(handle))
        if cached is None:
            cached = replace(handle, tools=[
                t for t in handle.tools
                if self.surface.allows(f"{handle.name}__{t.name}")])
            self._narrowed[id(handle)] = cached
        return cached

    def status(self) -> list[dict]:
        return [s for s in UPSTREAM_STATUS if self._wanted(s["name"])]

    def inventory(self) -> list[dict]:
        """`status()` widened to in-process handles — the OPERATOR inventory.
        Kept separate from `status()` deliberately: `status()` backs
        `known_names()`, which the engine uses
        to canonicalise tool names, and widening those would change what the
        gate believes its namespaces are."""
        return [s for s in inventory() if self._wanted(s["name"])]

    def known_names(self) -> list[str]:
        return [s["name"] for s in self.status()]

    def wrapped_handles(self) -> list[UpstreamHandle]:
        """The LAZY-wrapped upstreams in this view — the ones whose tools are
        hidden from the advertised list and re-exposed through the
        dispatcher. Empty means this instance has no dispatcher surface, and
        the dispatcher tools hide themselves accordingly."""
        return [self._narrow(h) for h in WRAPPED_UPSTREAMS
                if self._wanted(h.name)]

    def dispatcher_handles(self) -> list[UpstreamHandle]:
        """Every upstream this instance's dispatcher can route a call to —
        lazy-wrapped ones (also advertised via find_tools) plus passthrough
        ones (reachable as a call_tool fallback, but not advertised via the
        dispatcher list)."""
        return [self._narrow(h) for h in WRAPPED_UPSTREAMS + PASSTHROUGH_HANDLES
                if self._wanted(h.name)]

    def mode_of(self, name: str) -> str | None:
        for s in self.status():
            if s["name"] == name:
                return s["mode"]
        return None

    def advertised_names(self, name: str) -> list[str]:
        if not self._wanted(name):
            return []
        return [f"{name}__{tool}" for tool in UPSTREAM_TOOLS.get(name, [])
                if self.allows(f"{name}__{tool}")]

    def admin_list(self) -> list[dict]:
        """Per-profile upstream inventory (Epic N / N3).

        One row per upstream this view contains — narrowed by ``select`` /
        ``surface`` so a profile with a tight selector does not list the pool.
        Includes probe metadata (transport/url/error) even when no dispatcher
        handle was registered (e.g. unreachable at boot).
        """
        by_handle = {h.name: h for h in self.dispatcher_handles()}
        rows: list[dict] = []
        for st in self.inventory():
            name = st["name"]
            h = by_handle.get(name)
            rows.append({
                "name": name,
                "mode": st.get("mode") or (h.mode if h else None),
                "tools": len(h.tools) if h else 0,
                "advertised_tools": len(self.advertised_names(name)),
                "transport": st.get("transport"),
                "url": st.get("url"),
                "error": st.get("error"),
                "already_lazy": st.get("already_lazy"),
                # M2: reachability, on the SAME row as the inventory. An
                # upstream with no handle is now a row that says `down`
                # rather than a row that is not there.
                **_row_health(st),
            })
        return rows

    def health_report(self) -> list[dict]:
        """This view's upstream health — what `enrollment.profile_report` nests
        under this profile on the beat.

        ⚠️ A profile whose selector is PATTERN-ONLY cannot contain an upstream
        that has never been probed successfully: `Surface.covers` matches
        patterns against tool names, and a never-reachable upstream has no
        known tool names. Such a profile reports that upstream only once it has
        answered once. A profile that names the upstream NAMESPACE (`upstreams:
        [x]`) reports it down from the first beat, because that selector
        needs no tool names to match.
        """
        return [{**health_of(s["name"]).report(), **_row_health(s)}
                for s in self.inventory()]

    def health_summary(self) -> dict:
        return health_summary([s["name"] for s in self.inventory()])

    def admin_report(self) -> dict:
        return {
            "narrowed": self.surface is not None,
            "select": list(self.select) if self.select is not None else None,
            "upstreams": self.admin_list(),
            "health": self.health_summary(),
        }

    def mount_onto(self, app) -> None:
        """Mount this view's passthrough proxies onto one FastMCP app.

        A fresh `create_proxy` per instance, deliberately: a mounted proxy is
        bound to the app it was mounted on, and sharing one across instances
        would let a tool list computed for one subgateway be served by
        another. The underlying CLIENT is still the shared pool's.

        M2: the (view, app) pair is remembered — weakly — so an upstream that
        was down at boot and comes back can be mounted into an app that is
        already serving. Without that, re-admission would only ever reach the
        dispatcher and a passthrough upstream would still need a pod roll to
        be advertised, which is precisely the thing M2 promises it does not.
        """
        mounted: set = set()
        try:
            _MOUNTS.append((weakref.ref(self), weakref.ref(app), mounted))
        except TypeError:                # a test double that cannot be weak
            pass
        for cfg in PASSTHROUGH_CONFIGS:
            if not self._wanted(cfg["name"]):
                continue
            app.mount(create_proxy(_make_client(cfg), name=cfg["name"]),
                      namespace=toolnames.mount_namespace(cfg["name"]))
            mounted.add(cfg["name"])


# The root view: the whole pool. The module-level functions below are kept as
# its facade so every existing caller — the engine's `upstream_names`, the
# dispatcher, admin.py, the tests — keeps working untouched.
def tool_sources(view: "UpstreamView | None" = None) -> dict[str, tuple[str, frozenset[str]]]:
    """What this gateway knows about the real tools behind one view, in the
    terms the policy engine registers them: for each upstream name, a status
    and its tools as "<upstream>__<tool>".

      complete     the upstream answered and this is its whole list (inside
                   the view's surface). Any other name under it does not exist
      partial      no list has ever been obtained and nothing will fetch one
                   (the re-probe is off). What exists cannot be said, so a
                   name is let on to the policy and fails on use if it must
      unavailable  the upstream is down and the re-probe will notice it
                   return. Calls are refused meanwhile, without being charged

    An upstream that is down while the re-probe is OFF stays `complete` with
    the tools it last had: a call is then the only thing that can find it
    back, so calls must be allowed to try.
    """
    view = view if view is not None else ROOT_VIEW
    names = list(view.known_names())
    names += [h.name for h in view.dispatcher_handles() if h.name not in names]
    out: dict[str, tuple[str, frozenset[str]]] = {}
    for name in names:
        raw = _tool_names(name)
        tools = frozenset(f"{name}__{t}" for t in raw
                          if view.allows(f"{name}__{t}"))
        listed = name in UPSTREAM_TOOLS or bool(raw)
        if health_of(name).state == DOWN and probing():
            status = "unavailable"
        elif not listed:
            status = "partial"
        else:
            status = "complete"
        out[name] = (status, tools)
    return out


ROOT_VIEW = UpstreamView()


def dispatcher_handles() -> list[UpstreamHandle]:
    return current_view().dispatcher_handles()


def wrapped_handles() -> list[UpstreamHandle]:
    return current_view().wrapped_handles()


def known_names() -> list[str]:
    """Names of all configured upstreams (any mode). Used by the gate engine
    to map exposed tool names back to canonical "{upstream}__{tool}" form."""
    return current_view().known_names()


def mode_of(name: str) -> str | None:
    """The mount mode of an upstream (passthrough / passthrough-lazy /
    wrapped), or None if there is no such upstream."""
    return current_view().mode_of(name)


def advertised_names(name: str) -> list[str]:
    """For a PASSTHROUGH upstream, the namespaced names its tools are
    advertised under ("{name}_{tool}") — i.e. how the client calls them
    directly."""
    return current_view().advertised_names(name)


# Per-request view binding, mirroring engine.bind_context_engine: a gate
# instance binds ITS view for the duration of a request, so the shared
# module-level helpers below resolve per-instance without any caller
# learning that views exist. Contextvars are task-local, so concurrent
# requests to different subgateways cannot see each other's view.
_VIEW_CTX: contextvars.ContextVar["UpstreamView | None"] = \
    contextvars.ContextVar("stratigate_upstream_view", default=None)


def bind_context_view(view: "UpstreamView"):
    """Bind an upstream view for the CURRENT task context; returns the token."""
    return _VIEW_CTX.set(view)


def unbind_context_view(token) -> None:
    _VIEW_CTX.reset(token)


def current_view() -> UpstreamView:
    """This request's view, or the root view (the whole pool) outside one."""
    return _VIEW_CTX.get() or ROOT_VIEW


# There is no `list_upstreams` MCP tool any more (security review 2026-12-08,
# finding 9). It handed the MODEL each upstream's status row as it stood:
# the address (where a credential can sit, in a query string or user-info),
# the transport and the raw text of a connection error. A model has no use
# for the list: its tool list and `find_tools` already name every tool it
# can reach, with the upstream as prefix. The inventory is the operator's:
# `/admin/upstreams` and `sgctl profile upstreams`.


# The periodic re-probe starts at IMPORT, next to the boot probe it continues
# — this module already does network I/O at import, and anything that imports
# it (server.py, ctl.py, sandbox_host.py) wants the same answer about whether
# its upstreams are alive. A daemon thread, so it neither delays boot nor
# holds shutdown, and a no-op when nothing is configured (the test suite,
# every in-memory sandbox) or when STRATIGATE_UPSTREAM_PROBE is `0`.
start_probe_thread()
