"""Per-upstream health, re-admission and reporting (ROADMAP M2).

The bug this item exists to kill: an upstream that was DOWN AT BOOT did not
read as `down`, it DISAPPEARED. One probe at module import decided the mount
mode forever; a failed probe left no handle, and everything an operator could
read — `/admin/upstreams`, the `/admin/status` counts — was derived from
handles. Its error survived only in `UPSTREAM_STATUS`, which is exposed by
the `list_upstreams` MCP tool to the GATED AGENT. The agent could see the
outage and the operator could not.

So the tests below pin four things:

  REPORTED       a configured upstream is a row in the operator's inventory
                 whether or not it ever answered, carrying state + reason.
  FED FROM BOTH  a periodic probe AND real call outcomes move the state, and
                 a tool-level error is NOT an outage.
  RE-ADMITTED    an upstream down at boot is wired in when it comes back,
                 with no restart.
  PER PROFILE       the beat nests each profile's own upstreams under that profile.

Plus the `/readyz` decision, pinned as a test because it is a decision:
upstream health does NOT hold a gate out of the Service unless an operator
asks for it. See `health.py`'s header for the reasoning.
"""

from __future__ import annotations

import threading

import httpx
import pytest
from fastmcp.exceptions import ToolError

import enrollment
import upstreams
from app import mcp as app_mcp
from upstreams import (DEGRADED, DOWN, SERVING, Surface, UpstreamHandle,
                       UpstreamView)

import health  # noqa: F401 — registers /healthz + /readyz on app_mcp
import admin   # noqa: F401 — registers /admin/* on app_mcp

ADMIN = {"Authorization": "Bearer admin-sekrit"}


class _Tool:
    """Enough of an mcp.types.Tool for the admission path (it reads .name)."""

    def __init__(self, name: str):
        self.name = name


@pytest.fixture
def pool(monkeypatch):
    """An EMPTY upstream pool, isolated from the process-wide one.

    Every registry `upstreams` mutates is replaced, so a test that admits an
    upstream cannot leak it into the next test's `/admin/status` counts.
    """
    monkeypatch.setattr(upstreams, "UPSTREAM_CONFIGS", [])
    monkeypatch.setattr(upstreams, "UPSTREAM_STATUS", [])
    monkeypatch.setattr(upstreams, "UPSTREAM_TOOLS", {})
    monkeypatch.setattr(upstreams, "PASSTHROUGH_CONFIGS", [])
    monkeypatch.setattr(upstreams, "PASSTHROUGH_HANDLES", [])
    monkeypatch.setattr(upstreams, "WRAPPED_UPSTREAMS", [])
    monkeypatch.setattr(upstreams, "HEALTH", {})
    monkeypatch.setattr(upstreams, "_MOUNTS", [])
    monkeypatch.delenv("STRATIGATE_UPSTREAM_DOWN_AFTER", raising=False)
    return upstreams


@pytest.fixture
def admin_env(monkeypatch):
    monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN", "admin-sekrit")
    monkeypatch.delenv("STRATIGATE_ADMIN_TOKEN_FILE", raising=False)


async def _req(method, path, headers=None, **kw):
    app = app_mcp.http_app(path="/mcp", transport="http")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport,
                                 base_url="http://gate") as hc:
        return await hc.request(method, path, headers=headers, **kw)


def _cfg(name="late", **kw):
    return {"name": name, "transport": "sse",
            "url": f"http://127.0.0.1:1/{name}/sse", **kw}


# ------------------------------------------------------------- the states ---

def test_an_unobserved_upstream_reads_serving_without_being_recorded(pool):
    """`health_of` must not MUTATE. The registry is written from a daemon
    thread and read from request tasks; a read that created entries would
    grow one per name anybody ever asked about."""
    assert pool.health_of("never-seen").state == SERVING
    assert pool.HEALTH == {}


def test_a_failed_call_degrades_before_it_goes_down(pool):
    """One timeout under load is not an outage. `down` is a claim about a
    server, and it takes more than a single flaky call to make it."""
    pool.record_failure("u", ConnectionError("boom"))
    h = pool.health_of("u")
    assert h.state == DEGRADED and h.consecutive_failures == 1
    assert "ConnectionError: boom" in h.last_error

    pool.record_failure("u", ConnectionError("boom"))
    assert pool.health_of("u").state == DOWN


def test_a_failed_probe_goes_straight_down(pool):
    """A DEDICATED connection attempt that fails admits no other reading —
    unlike a call, which could have failed for the call's own reasons."""
    pool.record_failure("u", ConnectionError("refused"), probe=True)
    h = pool.health_of("u")
    assert h.state == DOWN and h.consecutive_failures == 1
    assert h.last_probe_at is not None


def test_the_down_threshold_is_configurable(pool, monkeypatch):
    monkeypatch.setenv("STRATIGATE_UPSTREAM_DOWN_AFTER", "3")
    for _ in range(2):
        pool.record_failure("u", ConnectionError("boom"))
    assert pool.health_of("u").state == DEGRADED
    pool.record_failure("u", ConnectionError("boom"))
    assert pool.health_of("u").state == DOWN


def test_one_success_clears_the_whole_streak(pool):
    """Reachability is about the LAST outcome. A decaying average would leave
    a recovered server reading `degraded` with nothing an operator could do
    about it."""
    for _ in range(5):
        pool.record_failure("u", ConnectionError("boom"))
    assert pool.health_of("u").state == DOWN
    pool.record_ok("u", tool_count=3)
    h = pool.health_of("u")
    assert h.state == SERVING and h.consecutive_failures == 0
    assert h.last_error == "" and h.tool_count == 3 and h.last_ok_at


# ------------------------------------------------- reported, not vanished ---

def test_an_upstream_down_at_boot_is_a_row_that_says_down(pool, monkeypatch):
    """THE M2 BUG. Before this, a boot probe failure left no handle and the
    upstream was ABSENT from the operator's inventory — not down, gone."""
    cfg = _cfg()
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    monkeypatch.setattr(pool, "_probe",
                        lambda client: (_ for _ in ()).throw(
                            ConnectionError("connection refused")))

    assert pool.probe_upstream(cfg) is False
    # No handle was created — that part is unchanged and correct.
    assert pool.WRAPPED_UPSTREAMS == [] and pool.PASSTHROUGH_HANDLES == []
    # ...and yet it is RIGHT THERE in the inventory, saying why.
    rows = UpstreamView().admin_list()
    assert [r["name"] for r in rows] == ["late"]
    assert rows[0]["state"] == DOWN
    assert "connection refused" in rows[0]["reason"]
    assert pool.health_summary() == {"configured": 1, SERVING: 0,
                                     DEGRADED: 0, DOWN: 1}


def test_an_in_process_handle_is_in_the_inventory_too(pool):
    """The same bug pointed the other way: `sandbox.py`'s mock packs and the
    tests register handles with no config row. An inventory built only from
    config rows would make THOSE disappear."""
    pool.WRAPPED_UPSTREAMS.append(
        UpstreamHandle(name="mock", client=object(), tools=[_Tool("echo")]))
    assert [r["name"] for r in pool.inventory()] == ["mock"]
    assert pool.health_summary()["configured"] == 1


def test_status_stays_narrow_while_the_inventory_widens(pool):
    """`status()` backs `known_names()`,
    which the engine uses to canonicalise tool names. Widening THAT would
    change what the gate believes its namespaces are — so the operator
    inventory is a separate call."""
    pool.WRAPPED_UPSTREAMS.append(
        UpstreamHandle(name="mock", client=object(), tools=[_Tool("echo")]))
    view = UpstreamView()
    assert view.status() == []
    assert [r["name"] for r in view.inventory()] == ["mock"]


# --------------------------------------------------------- re-admission -----

def test_an_upstream_down_at_boot_comes_back_without_a_restart(pool,
                                                               monkeypatch):
    """The exit criterion: `down` while the gate runs, `serving` again when
    it returns, no pod roll."""
    cfg = _cfg()
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    answers = {"n": 0}

    def probe(client):
        answers["n"] += 1
        if answers["n"] == 1:
            raise ConnectionError("connection refused")
        return [_Tool("echo"), _Tool("get_record")]

    monkeypatch.setattr(pool, "_probe", probe)

    assert pool.probe_upstream(cfg) is False
    assert pool.health_of("late").admitted is False
    # It IS mounted as a bare proxy even while down — the path exists and the
    # failure surfaces on use (pre-M2 behaviour, deliberately kept).
    assert pool.PASSTHROUGH_CONFIGS == [cfg]

    assert pool.probe_upstream(cfg) is True
    h = pool.health_of("late")
    assert h.state == SERVING and h.admitted is True and h.tool_count == 2
    # Wired exactly as a boot-reachable upstream would have been.
    assert [x.name for x in pool.PASSTHROUGH_HANDLES] == ["late"]
    assert pool.UPSTREAM_TOOLS["late"] == ["echo", "get_record"]
    assert pool.PASSTHROUGH_CONFIGS == [cfg]        # mounted once, not twice
    assert UpstreamView().advertised_names("late") == ["late__echo",
                                                       "late__get_record"]


def test_re_admission_honours_the_lazy_decision(pool, monkeypatch):
    """A late arrival must be wrapped/passed-through by the SAME rule a boot
    arrival would have been, or the mode would depend on when the upstream
    happened to be up."""
    cfg = _cfg(lazy=True)
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    answers = {"n": 0}

    def probe(client):
        answers["n"] += 1
        if answers["n"] == 1:
            raise ConnectionError("refused")
        return [_Tool("echo")]

    monkeypatch.setattr(pool, "_probe", probe)
    pool.probe_upstream(cfg)
    assert pool.PASSTHROUGH_CONFIGS == [cfg]     # provisional bare mount
    pool.probe_upstream(cfg)
    assert [x.name for x in pool.WRAPPED_UPSTREAMS] == ["late"]
    # ...and the provisional mount is withdrawn, or the profile would advertise
    # the tools the lazy wrap exists to hide.
    assert pool.PASSTHROUGH_CONFIGS == []
    assert UpstreamView().mode_of("late") == "wrapped"


def test_re_probing_an_admitted_upstream_refreshes_its_tools(pool,
                                                             monkeypatch):
    cfg = _cfg()
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    tools = {"list": [_Tool("echo")]}
    monkeypatch.setattr(pool, "_probe", lambda client: tools["list"])

    pool.probe_upstream(cfg)
    assert len(pool.PASSTHROUGH_HANDLES[0].tools) == 1
    tools["list"] = [_Tool("echo"), _Tool("new_tool")]
    pool.probe_upstream(cfg)
    # Refreshed IN PLACE — one handle, not a second one alongside it.
    assert len(pool.PASSTHROUGH_HANDLES) == 1
    assert [t.name for t in pool.PASSTHROUGH_HANDLES[0].tools] == [
        "echo", "new_tool"]
    assert pool.UPSTREAM_TOOLS["late"] == ["echo", "new_tool"]


def test_an_upstream_that_goes_away_keeps_its_handle(pool, monkeypatch):
    """Un-wiring a failing upstream would make it vanish from the inventory
    again — the exact regression M2 removes. It stays, and reads `down`."""
    cfg = _cfg()
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    live = {"up": True}

    def probe(client):
        if not live["up"]:
            raise ConnectionError("gone")
        return [_Tool("echo")]

    monkeypatch.setattr(pool, "_probe", probe)
    pool.probe_upstream(cfg)
    assert pool.health_of("late").state == SERVING

    live["up"] = False
    pool.probe_upstream(cfg)
    assert pool.health_of("late").state == DOWN
    assert [x.name for x in pool.PASSTHROUGH_HANDLES] == ["late"]
    assert UpstreamView().admin_list()[0]["state"] == DOWN


class _FakeApp:
    """Records what a view mounts onto it (weakref-able, unlike a Mock)."""

    def __init__(self):
        self.mounts: list = []

    def mount(self, proxy, namespace=None):
        self.mounts.append(namespace)


def test_a_returning_upstream_is_not_mounted_twice(pool, monkeypatch):
    """CAUGHT LIVE, not by a unit test. An upstream that is down at boot is
    still mounted as a bare proxy so its path exists — so when it comes back,
    mounting it again gives fastmcp two providers for the same namespace and
    it logs "Duplicate list_tools component" for every one of its tools."""
    cfg = _cfg("alpha")
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    live = {"up": False}

    def probe(client):
        if not live["up"]:
            raise ConnectionError("refused")
        return [_Tool("echo")]

    monkeypatch.setattr(pool, "_probe", probe)
    pool.probe_upstream(cfg)

    view, app = UpstreamView(), _FakeApp()
    view.mount_onto(app)
    assert app.mounts == ["alpha_"]          # mounted while DOWN, deliberately

    live["up"] = True
    pool.probe_upstream(cfg)
    assert app.mounts == ["alpha_"]          # and not a second time


def test_a_profile_that_could_not_see_it_gets_it_when_it_returns(pool,
                                                              monkeypatch):
    """A PATTERN-ONLY profile cannot contain an upstream whose tool names are
    unknown, and an upstream that has never answered has none. Such a profile
    legitimately excluded it at boot and legitimately includes it now — so
    the live mount has to re-ask, or that profile alone would still need a pod
    roll."""
    cfg = _cfg("alpha")
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    live = {"up": False}

    def probe(client):
        if not live["up"]:
            raise ConnectionError("refused")
        return [_Tool("echo")]

    monkeypatch.setattr(pool, "_probe", probe)
    pool.probe_upstream(cfg)

    view = UpstreamView(surface=Surface(patterns=("alpha__echo",)))
    app = _FakeApp()
    view.mount_onto(app)
    assert app.mounts == []                 # no tool names => not in the profile

    live["up"] = True
    pool.probe_upstream(cfg)
    assert app.mounts == ["alpha_"]
    assert view.advertised_names("alpha") == ["alpha__echo"]


def test_probe_all_never_raises(pool, monkeypatch):
    """A probe is a question and "no answer" is one of the answers — this
    runs on a daemon thread that must not die."""
    cfg = _cfg()
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    monkeypatch.setattr(pool, "_probe",
                        lambda client: (_ for _ in ()).throw(RuntimeError("x")))
    assert pool.probe_all() == {"late": False}


# ------------------------------------------------------- the probe thread ---

def test_the_probe_thread_is_a_daemon_and_stoppable(pool, monkeypatch):
    """Daemon, like `watch.py`'s: it must never delay boot and never hold
    shutdown open."""
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [_cfg()])
    monkeypatch.setenv("STRATIGATE_UPSTREAM_PROBE", "0.05")
    monkeypatch.setattr(pool, "_PROBE_THREAD", None)
    monkeypatch.setattr(pool, "_PROBE_STOP", threading.Event())
    monkeypatch.setattr(pool, "_probe", lambda client: [_Tool("echo")])
    t = pool.start_probe_thread()
    try:
        assert t is not None and t.daemon
        assert pool.start_probe_thread() is t       # idempotent
    finally:
        pool.stop_probe_thread()
        t.join(timeout=5)
    assert not t.is_alive()


def test_no_probe_thread_without_upstreams_or_with_interval_zero(pool,
                                                                 monkeypatch):
    monkeypatch.setattr(pool, "_PROBE_THREAD", None)
    monkeypatch.setenv("STRATIGATE_UPSTREAM_PROBE", "30")
    assert pool.start_probe_thread() is None         # nothing configured
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [_cfg()])
    monkeypatch.setenv("STRATIGATE_UPSTREAM_PROBE", "0")
    assert pool.start_probe_thread() is None         # explicitly disabled


def test_probe_interval_defaults_and_tolerates_garbage(monkeypatch):
    monkeypatch.delenv("STRATIGATE_UPSTREAM_PROBE", raising=False)
    assert upstreams.probe_interval() == 60.0
    monkeypatch.setenv("STRATIGATE_UPSTREAM_PROBE", "not-a-number")
    assert upstreams.probe_interval() == 60.0
    monkeypatch.setenv("STRATIGATE_UPSTREAM_PROBE", "5")
    assert upstreams.probe_interval() == 5.0


# --------------------------------------------- passive: real call outcomes ---

@pytest.mark.asyncio
async def test_a_tool_error_is_not_an_outage(pool, toy_mcp):
    """The upstream ANSWERED — with a tool-level error. Counting that as a
    failure would let one bad argument mark a healthy server `down`."""
    client = upstreams._ObservedClient(toy_mcp)
    client._sg_upstream = "toy"
    async with client:
        with pytest.raises(ToolError):
            await client.call_tool("no_such_tool", {})
    assert pool.health_of("toy").state == SERVING
    assert pool.health_of("toy").consecutive_failures == 0


@pytest.mark.asyncio
async def test_a_real_call_records_success(pool, toy_mcp):
    client = upstreams._ObservedClient(toy_mcp)
    client._sg_upstream = "toy"
    async with client:
        tools = await client.list_tools()
        await client.call_tool("get_status", {"service": "db"})
    h = pool.health_of("toy")
    assert h.state == SERVING and h.tool_count == len(tools)


@pytest.mark.asyncio
async def test_an_unreachable_upstream_records_a_failure_on_connect(pool):
    """The passthrough / `open` path never reaches the ledger — this is the
    only place its failures are recorded at all."""
    client = upstreams._make_client(
        {"name": "dead", "transport": "sse", "url": "http://127.0.0.1:1/sse"})
    with pytest.raises(Exception):
        async with client:
            await client.list_tools()
    assert pool.health_of("dead").consecutive_failures >= 1
    assert pool.health_of("dead").state in (DEGRADED, DOWN)


def test_the_probe_client_is_not_observed(pool):
    """It records its own outcome with `probe=True`; an observed client would
    double-count and turn one failed probe into two."""
    cfg = _cfg()
    assert isinstance(upstreams._make_client(cfg), upstreams._ObservedClient)
    assert not isinstance(upstreams._make_client(cfg, observed=False),
                          upstreams._ObservedClient)


# ------------------------------------------------------- reported per profile ---

def test_the_beat_nests_upstream_health_under_each_profile(pool, monkeypatch):
    """Per profile, not beside it: a profile's view contains only its own
    upstreams, so "which upstreams are down" has no process-wide answer that
    means anything to the operator of one profile."""
    cfg = _cfg("alpha")
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    monkeypatch.setattr(pool, "_probe",
                        lambda client: (_ for _ in ()).throw(
                            ConnectionError("refused")))
    pool.probe_upstream(cfg)

    report = enrollment.PullState("i-1").profile_report()
    assert [d["profile"] for d in report] == ["root"]
    entry = report[0]
    # The two M1 axes are untouched...
    assert "state" in entry and "content_sha256" in entry
    # ...and upstream health rides BESIDE them, never folded into `state`.
    assert entry["upstream_health"] == {"configured": 1, SERVING: 0,
                                        DEGRADED: 0, DOWN: 1}
    assert [u["name"] for u in entry["upstreams"]] == ["alpha"]
    assert entry["upstreams"][0]["state"] == DOWN
    assert "refused" in entry["upstreams"][0]["reason"]


def test_a_dead_upstream_does_not_make_the_profile_unhealthy(pool, monkeypatch,
                                                          engine):
    """A profile whose upstream is dead is still gating exactly as published.
    Folding the two together would make an upstream outage read as a
    policy-DELIVERY failure, which is a different problem with a different
    fix."""
    cfg = _cfg("alpha")
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    monkeypatch.setattr(pool, "_probe",
                        lambda client: (_ for _ in ()).throw(
                            ConnectionError("refused")))
    pool.probe_upstream(cfg)
    entry = enrollment.PullState("i-1").profile_report()[0]
    assert entry["state"] == SERVING
    assert entry["upstream_health"][DOWN] == 1


# ----------------------------------------------------- the operator surface ---

@pytest.mark.asyncio
async def test_admin_upstreams_lists_a_down_upstream(pool, monkeypatch,
                                                     admin_env):
    cfg = _cfg("alpha")
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    monkeypatch.setattr(pool, "_probe",
                        lambda client: (_ for _ in ()).throw(
                            ConnectionError("refused")))
    pool.probe_upstream(cfg)

    r = await _req("GET", "/admin/upstreams", headers=ADMIN)
    assert r.status_code == 200
    body = r.json()
    assert [u["name"] for u in body["upstreams"]] == ["alpha"]
    assert body["upstreams"][0]["state"] == DOWN
    assert "refused" in body["upstreams"][0]["reason"]
    assert body["health"] == {"configured": 1, SERVING: 0, DEGRADED: 0,
                              DOWN: 1}
    assert body["probe_seconds"] > 0


@pytest.mark.asyncio
async def test_admin_status_counts_configured_not_just_handles(pool,
                                                               monkeypatch,
                                                               admin_env,
                                                               engine):
    """`wrapped` + `passthrough` are HANDLE counts, and a down upstream has
    no handle — on their own they made an outage look like a smaller
    deployment."""
    cfg = _cfg("alpha")
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    monkeypatch.setattr(pool, "_probe",
                        lambda client: (_ for _ in ()).throw(
                            ConnectionError("refused")))
    pool.probe_upstream(cfg)

    r = await _req("GET", "/admin/status", headers=ADMIN)
    up = r.json()["upstreams"]
    assert up["wrapped"] == 0 and up["passthrough"] == 0
    assert up["configured"] == 1 and up[DOWN] == 1 and up[SERVING] == 0


# ------------------------------------------------------- the /readyz call ---

async def _get(path):
    app = app_mcp.http_app(path="/mcp", transport="http")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport,
                                 base_url="http://gate") as hc:
        return await hc.get(path)


@pytest.fixture
def all_upstreams_dead(pool, monkeypatch):
    cfg = _cfg("alpha")
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [cfg])
    monkeypatch.setattr(pool, "_probe",
                        lambda client: (_ for _ in ()).throw(
                            ConnectionError("refused")))
    pool.probe_upstream(cfg)
    return pool


@pytest.mark.asyncio
async def test_readyz_ignores_dead_upstreams_by_default(all_upstreams_dead,
                                                        monkeypatch, engine):
    """THE DECISION (see health.py's header). A gate whose upstreams are all
    dead is still classifying, refusing, ledgering and serving its approvals
    queue — and every replica shares the upstream set, so failing readiness
    would evict the whole Deployment at once and turn a partial upstream
    outage into a total gate outage."""
    monkeypatch.delenv("STRATIGATE_READY_REQUIRES_UPSTREAMS", raising=False)
    r = await _get("/readyz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "gated": True}


@pytest.mark.asyncio
async def test_readyz_can_be_opted_in_to_weigh_upstreams(all_upstreams_dead,
                                                         monkeypatch, engine):
    """The single-upstream pure-proxy deployment, where "no upstream ⇒ not
    ready" genuinely IS true, says so explicitly."""
    for mode in ("all", "any"):
        monkeypatch.setenv("STRATIGATE_READY_REQUIRES_UPSTREAMS", mode)
        r = await _get("/readyz")
        assert r.status_code == 503, mode
        assert r.json()["status"] == "unready"
        assert "upstream" in r.json()["reason"]


@pytest.mark.asyncio
async def test_opt_in_readiness_is_satisfied_by_one_live_upstream(
        pool, monkeypatch, engine):
    """`any` means at least one; an optional upstream being down must not
    take the gate out of the Service even when the operator opted in."""
    up, down = _cfg("up"), _cfg("down")
    monkeypatch.setattr(pool, "UPSTREAM_CONFIGS", [up, down])

    def probe(client):
        raise ConnectionError("refused")

    monkeypatch.setattr(pool, "_probe", lambda c: [_Tool("echo")])
    pool.probe_upstream(up)
    monkeypatch.setattr(pool, "_probe", probe)
    pool.probe_upstream(down)

    monkeypatch.setenv("STRATIGATE_READY_REQUIRES_UPSTREAMS", "any")
    assert (await _get("/readyz")).status_code == 200
    monkeypatch.setenv("STRATIGATE_READY_REQUIRES_UPSTREAMS", "all")
    assert (await _get("/readyz")).status_code == 503


@pytest.mark.asyncio
async def test_opt_in_readiness_never_fails_a_gate_with_no_upstreams(
        pool, monkeypatch, engine):
    """A policy-only gate and every in-memory sandbox have nothing to be
    unready about — failing them would break the whole fleet on a typo."""
    monkeypatch.setenv("STRATIGATE_READY_REQUIRES_UPSTREAMS", "all")
    assert (await _get("/readyz")).status_code == 200


# ------------------------------------------------------ one vocabulary ------

def test_the_health_words_are_m1s_not_a_second_set():
    """`down` next to a profile and `down` next to an upstream must mean the
    same thing to whoever reads them, so there is exactly one definition."""
    import router
    assert (router.SERVING, router.DEGRADED, router.DOWN) == (
        SERVING, DEGRADED, DOWN)
    assert router.SERVING is upstreams.SERVING


# --- the caller's credential stays at the gateway -----------------------------

@pytest.mark.parametrize("url", ["http://upstream.test/mcp",
                                 "http://upstream.test/sse"])
def test_a_callers_credential_is_never_passed_on_to_an_upstream(url):
    """Found live on 2026-12-12: fastmcp's proxy switches on forwarding of
    the caller's Authorization header for any client it is handed, so a
    mounted upstream received the caller's key or token on every call."""
    from fastmcp.server import create_proxy
    from fastmcp.server.providers.proxy import ProxyClient

    cfg = {"name": "up", "transport": "streamable-http", "url": url}
    for observed in (True, False):
        client = upstreams._make_client(cfg, observed=observed)
        assert client.transport.forward_incoming_headers is False
        create_proxy(client, name="up")           # the library switches it on
        assert client.transport.forward_incoming_headers is False
        assert client.new().transport.forward_incoming_headers is False
        # and wrapped the way the library wraps a proxy's own client
        assert ProxyClient(client.transport).transport \
            .forward_incoming_headers is False
