"""The router in front of N subgateways (ROADMAP Epic K / K2).

`/xyz/mcp` and `/abc/mcp` are not two views of one gate. They are two gates in
one process — each with its own policy, store, engine and (K4) credential —
and this module is the thing that hands a connection to the one its path
names. The bare `/` mount is a subgateway like any other, named `root` and
built from `STRATIGATE_POLICY`.

The router owns **no** policy, **no** store and **no** session state. Anything
it appears to decide is routing.

⚠️ THE ONE THING THIS FILE EXISTS TO GET RIGHT
----------------------------------------------
Mounting `/` last as a catch-all would make an unmatched path fall through to
**root — the full surface**. That is a silent widening, and it is a
REGRESSION: today an unrecognised profile name resolves to the EMPTY surface
(`profiles.UNKNOWN`), deliberately, so that a typo can only ever narrow access,
never widen it. Starlette's longest-prefix matching does not preserve that on
its own.

So the router rejects an unmatched first segment EXPLICITLY, ahead of the
catch-all — `_UnmatchedSegmentGuard`, below, and
`test_router.py::test_an_unknown_first_segment_is_refused_not_served_by_root`.
This is the one place the instance-per-subgateway design is *less* safe by
default than the runtime-filter design it replaces, which is why the guard is
a hard 404 rather than a fallback, and why it names nothing in its response.

Anyone "simplifying" this by deleting the guard reintroduces a fail-open.

WHAT LIVES WHERE
----------------
  /healthz, /readyz, /admin/*    the ROUTER's (really root's app, which
                                 carries them) — process-level endpoints, and
                                 a subgateway named `admin` would shadow the
                                 operator API for the whole process, which is
                                 exactly why `RESERVED` exists
  /{profile}/mcp, /{profile}/sse that subgateway's app
  /mcp, /sse, /messages/         root's

SSE follow-up POSTs come back to `/{profile}/messages/`, not to
`/{profile}/mcp`. Per-path `Mount`s give that for free — the whole subtree
belongs to one instance — which is why this file does not parse paths itself
beyond the guard. A hand-rolled parse had to rediscover that distinction, and
getting it wrong silently served the full surface.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
import threading
from pathlib import Path

import adminlog
import authn
import build
import policy as policy_mod
import profiles
import store as store_mod
import upstreams
from policy import PolicyError
from profiles import INHERIT, ROOT
from store import Store

# "no auth argument given" — distinct from `auth=None`, which a caller may
# pass to mean "build these profiles open" (tests, a deliberately open gate).
_UNSET = object()

# ROADMAP M1 — the SERVING axis of a profile, deliberately distinct from the
# DELIVERY axis (which version and hash the profile holds). A profile can be
# perfectly healthy on a policy two versions old, and a profile can hold exactly
# the published bytes while its store is wedged; one field cannot say both.
#
#   serving   built, engine installed, store answering
#   degraded  it IS gating, but not on what was published — the delivered
#             document was refused and the previous version is still in force
#             — or its store is not answering
#   down      the profile failed to build; it is not routable at all
#
# `missing` is deliberately NOT here: a profile the control plane published to
# and this process does not serve is the ABSENCE of a report, derived there,
# never a state a gate claims about itself.
#
# M2 gave the SAME three words to an upstream, which is the point: `down`
# next to a profile and `down` next to an upstream must mean the same thing to
# whoever reads them. The literals therefore have exactly one definition, and
# it lives in `upstreams` because the import runs THIS way — router imports
# upstreams, never the reverse. `router.SERVING` keeps working for every
# existing caller (enrollment, admin, the tests) via this re-export.
from upstreams import DEGRADED, DOWN, SERVING  # noqa: E402,F401


def _probe_store(engine) -> str:
    """The exception type name from a store that will not answer, or "".
    Same question `/readyz` asks (health.py), asked the same way, so the
    probe and the heartbeat can never disagree about a wedged store."""
    if engine is None:
        return ""
    try:
        engine.probe_store()
    except Exception as exc:              # a wedged store is a status, not a crash
        return type(exc).__name__
    return ""


def engine_health(engine, *, pull_configured: bool = False,
                  store_error: str | None = None) -> tuple[str, str]:
    """(state, reason) for a bare engine — ROOT in single-app mode, where
    there is no `Subgateway` to ask.

    `pull_configured` distinguishes the two ways to have no engine: a gate
    that never chose to gate (plain proxy by operator decision) is serving,
    while a pull-mode gate with nothing applied yet is DOWN — the same call
    `/readyz` makes, and for the same reason: that gate's fail-open hole must
    not read as healthy.
    """
    if engine is None:
        if pull_configured:
            return (DOWN, "pull mode configured, no policy applied yet")
        return (SERVING, "")
    if store_error is None:               # None = probe now; "" = it answered
        store_error = _probe_store(engine)
    if store_error:
        return (DEGRADED, f"store unavailable: {store_error}")
    return (SERVING, "")


class Subgateway:
    """One built profile, or the record of why it could not be built.

    A load or lint failure is kept as a subgateway rather than dropped,
    because dropping it would let the path fall through to the guard's 404 —
    "no such profile" — when the truth is "this profile is broken". Those are
    different operator problems and must not look alike.
    """

    def __init__(self, name: str, path: str, gate: build.Gate | None = None,
                 error: str = "", *, source=None, inherits: bool = False,
                 credential_scoped: bool = False):
        self.name = name
        self.path = path
        self.gate = gate
        self.error = error
        # K4: this profile accepts ONLY its own credential (else the gate-wide).
        self.credential_scoped = credential_scoped
        # Where this profile's policy was read from (a file or a directory), or
        # None for a plain proxy. `watch.py` polls it; `inherits` says the
        # source is ROOT's, so a root reload must be replayed into this
        # profile's own engine too — K2 built inheriting profiles from root's text
        # once at boot and never again, which is the gap this closes.
        self.source = source
        self.inherits = inherits
        # sha256 of the exact bytes at `source` when they were last applied.
        # This is what lets the control plane confirm delivery over the
        # ConfigMap chain (K9b-on-B2): the CP knows the `content_sha256` of
        # what it published, the operator writes those bytes verbatim into
        # the ConfigMap key, so equality here IS the acknowledgement.
        self.source_sha256 = source_sha256(source)
        # The last file-watch reload that was REFUSED (invalid file), or "".
        # Cleared by the next successful reload.
        self.reload_error = ""
        # K3: the profile's definition, kept so a policy reload can recompile
        # its surface (tags resolve against the profile's own policy) — and so
        # a profile broken at boot can be REBUILT from it (`rebuild_profile`).
        self.profile_def = None
        self.build_kwargs: dict = {}
        self.holder: "_ProfileApp | None" = None

    def recompile_surface(self, policy) -> None:
        if self.gate is not None and self.gate.view is not None \
                and self.profile_def is not None:
            self.gate.view.recompile(
                profiles.compile_surface(self.profile_def, policy))

    @property
    def healthy(self) -> bool:
        return self.gate is not None

    @property
    def engine(self):
        return self.gate.engine if self.gate is not None else None

    @property
    def policy_version(self) -> str | None:
        # Live, not the value captured at build: a file-watch reload moves
        # the engine's version and the status must move with it.
        if self.gate is None:
            return None
        return (self.gate.engine.policy_version_id if self.gate.engine
                else self.gate.policy_version or None)

    def health(self, *, store_error: str | None = None) -> tuple[str, str]:
        """(state, reason) for this profile — ROADMAP M1.

        `store_error` lets a caller that has already probed the store pass the
        answer in rather than probing twice; None means "probe now".

        A REFUSED policy outranks a wedged store in the reason, deliberately:
        both are `degraded`, but the refusal is the one tied to an action
        somebody just took, and it is the one they can fix.
        """
        if self.gate is None:
            return (DOWN, self.error or "profile failed to build")
        if self.reload_error:
            return (DEGRADED, f"published policy refused: {self.reload_error}")
        if store_error is None:
            store_error = _probe_store(self.engine)
        if store_error:
            return (DEGRADED, f"store unavailable: {store_error}")
        return (SERVING, "")

    def status(self) -> dict:
        out = {
            "name": self.name,
            "path": self.path,
            "healthy": self.healthy,
            "gated": bool(self.gate and self.gate.gated),
            "policy_version": self.policy_version,
            "policy_source": str(self.source) if self.source else None,
            "source_sha256": self.source_sha256,
            "inherits_root_policy": self.inherits,
            "credential_scoped": self.credential_scoped,
            "store": (self.gate.store.path
                      if self.gate and self.gate.store else None),
            "error": self.error or None,
            "reload_error": self.reload_error or None,
        }
        if self.gate is not None and self.gate.view is not None:
            view = self.gate.view
            # K3: what this instance actually CONTAINS, by construction.
            out["surface"] = {
                "upstreams": view.known_names(),
                "tools": sum(len(h.tools) for h in view.dispatcher_handles())
                         + sum(len(view.advertised_names(n))
                               for n in view.known_names()),
                "narrowed": view.surface is not None,
            }
            # M2: reachability of THIS profile's upstreams, beside the surface
            # that lists them. Deliberately not folded into the profile's own
            # `state`: a profile with a dead upstream is still gating correctly
            # — it is refusing and ledgering exactly as published — and
            # collapsing the two would make an upstream outage look like a
            # policy-delivery failure, which is a different fix.
            out["upstream_health"] = view.health_summary()
            out["upstreams"] = view.health_report()
        engine = self.engine
        store_error = ""
        if engine is not None:
            try:
                engine.probe_store()
                out["active_sessions"] = len(
                    engine.list_sessions(include_closed=False))
                out["pending_approvals"] = len(
                    engine.approvals.list("pending"))
            except Exception as exc:          # a wedged store is a status, not a crash
                store_error = type(exc).__name__
                out["store_error"] = store_error
        # M1: the serving axis, from the SAME derivation the heartbeat sends,
        # so the probe and the beat cannot report a profile differently. The
        # store was just probed above — pass that answer in rather than
        # hitting it a second time.
        out["state"], out["reason"] = self.health(store_error=store_error)
        return out

    def close(self) -> None:
        if self.gate is not None:
            self.gate.close()


def source_sha256(source) -> str | None:
    """sha256 of a policy FILE's exact bytes; None for a directory of
    fragments (no single document to hash) or no source at all."""
    if source is None:
        return None
    try:
        path = Path(source)
        if not path.is_file():
            return None
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _store_for(profile: profiles.ProfileDef) -> Store:
    """This subgateway's own store.

    One SQLite file per subgateway is the decision the whole epic turns on
    (dev-notes/0003): a `session_id` from one profile is simply not a row in
    another's, so cross-profile isolation is structural rather than checked. The
    cost — a fragmented ledger — is paid back by K5's merged read.
    """
    if store_mod.in_memory():
        return Store(":memory:")
    if profile.store:
        return Store(profile.store)
    base = store_mod.db_path()
    return Store(base.with_name(f"{base.stem}-{profile.name}{base.suffix}"))


def _policy_source(profile: profiles.ProfileDef):
    """(policy_path_or_None, plain_proxy) for one subgateway.

    What the profile's definition says, and collapsing any two is a bug:
      null     -> a deliberate plain proxy FOR THIS PATH, which must never
                  fall back to any policy
      omitted  -> the gateway's default policy file (STRATIGATE_POLICY);
                  adding a profile stays a surface-only change (its own
                  instance and store, same policy text)
      a path   -> that file or directory, through the ordinary loader

    A gateway MANAGED by a control plane reads the last two differently. The
    policy a profile runs is the one the control plane gave it, saved under
    the state directory, and that is what it is built from at boot, without
    asking anyone. A configured path is only where it starts from before
    anything has been published to it. With `policy` omitted there is no
    default file to start from, so the path returned is where its policy
    WILL be saved: it does not exist yet, and `build_subgateway` reports
    the profile as waiting.
    """
    if profile.policy is None:
        return None, True
    import enrollment
    if enrollment.managed():
        saved = enrollment.saved_policy(profile.name)
        if saved is not None:
            return saved["path"], False
        if profile.policy is INHERIT:
            return policy_mod.saved_policy_path(profile.name), False
        return Path(profile.policy), False
    if profile.policy is INHERIT:
        return policy_mod.policy_path(), False
    return Path(profile.policy), False


WAITING = "waiting for its first policy from the control plane"


def _verifier_for(profile: profiles.ProfileDef, gate_wide):
    """This profile's bearer verifier (K4).

    Its own credential(s) when configured — and then ONLY its own: the
    gate-wide credential does not open a scoped profile, or "scoped" would mean
    nothing. Otherwise the gate-wide verifier, exactly as root. A profile is
    never built more open than the gate it belongs to.
    """
    if profile.auth_token_file:
        keys = authn.parse_keys(Path(profile.auth_token_file).read_text())
        if not keys:
            raise ValueError(
                f"auth_token_file {profile.auth_token_file!r} holds no tokens")
        # from the file, so it is re-read when a key is added or revoked
        return authn.GateTokenVerifier(keys, path=profile.auth_token_file)
    if profile.auth_tokens:
        return authn.GateTokenVerifier(list(profile.auth_tokens))
    return gate_wide


def build_subgateway(name: str, profile: profiles.ProfileDef,
                     *, auth=_UNSET, instructions=None) -> Subgateway:
    """Build one non-root profile. Fails CLOSED and ALONE.

    A broken `abc` must not take `xyz` down, and must not silently ungate
    `abc` — so a policy that will not load or lint leaves a subgateway whose
    every request is refused, not one that quietly became a plain proxy.

    `auth` is the GATE-WIDE verifier the profile inherits unless it carries its
    own credential; not given = read from the environment, the same way root
    does. ⚠️ Found live 2026-09-05: K2 built every profile with `auth=None`, so
    `/ops/mcp` answered without a token while `/mcp` demanded one.
    """
    path = f"/{name}"
    gate_wide = authn.build_verifier_from_env() if auth is _UNSET else auth
    build_kwargs = {"auth": gate_wide, "instructions": instructions}
    source, plain_proxy = _policy_source(profile)
    inherits = profile.policy is INHERIT
    scoped = profile.credential_scoped

    def broken(error: str) -> Subgateway:
        # Kept as a profile (503), with everything `rebuild_profile` needs to try
        # again when its file changes.
        sub = Subgateway(name, path, error=error, source=source,
                         inherits=inherits, credential_scoped=scoped)
        sub.profile_def = profile
        sub.build_kwargs = build_kwargs
        return sub

    try:
        verifier = _verifier_for(profile, gate_wide)
    except (OSError, ValueError) as exc:
        # A profile whose credential cannot be read is a BROKEN profile, not an
        # open one.
        print(f"stratigate: subgateway {name!r} UNAVAILABLE — credential: "
              f"{exc}", file=sys.stderr)
        return broken(f"credential: {exc}")
    pol, store = None, None
    if inherits and not plain_proxy:
        import enrollment
        if enrollment.managed() and enrollment.saved_policy(name) is None:
            # Nothing this gateway may use is saved for it: nothing was ever
            # published to it, or what is on disk was saved for another
            # gateway, or was changed since. It has no policy to gate with,
            # so it refuses (503 on its own path) until one arrives;
            # enrollment then builds it in place. Decided on whether a USABLE
            # policy is saved, never on whether a file happens to be there:
            # a file that failed that check must not be loaded.
            return broken(WAITING)
    if source is not None:
        try:
            pol = policy_mod.load_policy(source)
        except (PolicyError, OSError, ValueError) as exc:
            print(f"stratigate: subgateway {name!r} UNAVAILABLE — "
                  f"{type(exc).__name__}: {exc}", file=sys.stderr)
            return broken(f"{type(exc).__name__}: {exc}")
        store = _store_for(profile)

    gate = build.build_gate(
        policy=pol,
        store=store,
        # K3: the profile's selectors are compiled into ITS view at construction
        # — tags against its own policy — so an out-of-profile tool is absent
        # from this instance (its handles, its advertised names, its mounts)
        # rather than filtered out of it per message. `profile_allows` still
        # runs at the call sites, consulting this same compiled surface, as a
        # backstop. The view is recompiled by watch.py when the profile's policy
        # reloads (its tags may expand differently).
        upstreams=upstreams.UpstreamView(
            surface=profiles.compile_surface(profile, pol)),
        name=f"stratigate/{name}",
        instructions=instructions,
        auth=verifier,
        plain_proxy=plain_proxy,
        profile=name,
    )
    sub = Subgateway(name, path, gate=gate, source=source, inherits=inherits,
                     credential_scoped=scoped)
    sub.profile_def = profile
    sub.build_kwargs = build_kwargs
    return sub


class _ProfileApp:
    """The ASGI app mounted for one non-root profile — a DELEGATE to the profile's
    CURRENT app, so a profile that was broken at boot can be rebuilt in place
    (`rebuild_profile`) and start serving without a process restart. Before
    that, a broken profile served `_UnavailableApp` forever: the CP would show
    it `unavailable`, the operator would fix the policy, and nothing would
    happen until someone rolled the pod.
    """

    def __init__(self, sub: "Subgateway", endpoint: str, transport: str):
        self.sub = sub
        self.endpoint = endpoint
        self.transport = transport
        self.app = self._make()
        self.stop = None                 # asyncio.Event of a late lifespan

    def _make(self):
        if not self.sub.healthy:
            return _UnavailableApp(self.sub.name, self.sub.error)
        return self.sub.gate.mcp.http_app(path=self.endpoint,
                                          transport=self.transport)

    @property
    def router(self):
        # `_combined_lifespan` reaches for `app.router.lifespan_context`; a
        # broken profile has none to run at startup.
        return getattr(self.app, "router", None)

    async def __call__(self, scope, receive, send):
        await self.app(scope, receive, send)


# The server's event loop, captured when the router's lifespan starts, so a
# late-built profile's lifespan can be entered from the watcher thread.
LOOP: "asyncio.AbstractEventLoop | None" = None


async def _hold_lifespan(app, ready: threading.Event, holder: _ProfileApp):
    """Own a late-built app's lifespan in a DEDICATED task on the server
    loop (anyio task groups must enter and exit in the same task), and hold
    it open until `holder.stop` is set — the same shape sandbox_host uses."""
    stop = asyncio.Event()
    holder.stop = stop
    ctx = getattr(getattr(app, "router", None), "lifespan_context", None)
    try:
        if ctx is None:
            ready.set()
            await stop.wait()
        else:
            async with ctx(app):
                ready.set()
                await stop.wait()
    except BaseException:
        ready.set()
        raise


def rebuild_profile(name: str) -> bool:
    """Rebuild a profile that failed at boot, from the same definition, and swap
    it in under its existing mount. Called by `watch.py` when the profile's
    policy file changes. Returns True when the profile is now serving.

    Fails closed at every step: a rebuild that does not yield a healthy
    gate leaves the 503 in place with the new error; a lifespan that cannot
    be entered (no server loop — a test without one) leaves it too.
    """
    sub = SUBGATEWAYS.get(name)
    if sub is None or sub.healthy or sub.profile_def is None:
        return False
    fresh = build_subgateway(name, sub.profile_def, **sub.build_kwargs)
    if not fresh.healthy:
        sub.error = fresh.error
        return False
    holder = sub.holder
    if holder is not None:
        if LOOP is None:
            fresh.close()
            return False
        try:
            asyncio.get_running_loop()
            fresh.close()               # would deadlock waiting on our own loop
            return False
        except RuntimeError:
            pass
        app = fresh.gate.mcp.http_app(path=holder.endpoint,
                                      transport=holder.transport)
        ready = threading.Event()
        if holder.stop is not None:
            LOOP.call_soon_threadsafe(holder.stop.set)
        asyncio.run_coroutine_threadsafe(_hold_lifespan(app, ready, holder),
                                         LOOP)
        if not ready.wait(timeout=15):
            fresh.close()
            return False
        holder.app = app
    sub.gate = fresh.gate
    sub.error = ""
    sub.reload_error = ""
    sub.source_sha256 = fresh.source_sha256
    sub.credential_scoped = fresh.credential_scoped
    print(f"stratigate: subgateway {name!r} REBUILT and serving — policy "
          f"{sub.policy_version}", file=sys.stderr)
    return True


class _UnavailableApp:
    """The ASGI app a broken subgateway serves: 503, and nothing else.

    Fail closed, and fail HERE — never fall through to root, never degrade to
    a plain proxy. An operator whose policy has a typo gets a refusal that
    names the profile; the traffic that profile governs does not quietly become
    ungated traffic on another one.

    WHY it is broken is not in the reply. A broken profile has no login
    check (that is part of what failed to build), so this answers anyone who
    can reach the path, and the reason quotes the deployment: file paths on
    the gateway, tool and rule names out of the policy, addresses. The
    operator reads it where an operator is known: the profile's admin status
    (`sgctl profile status <name>`) and the gateway's own log.
    """

    def __init__(self, name: str, error: str):
        self.name = name
        self.error = error

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return
        body = json.dumps({
            "code": "SUBGATEWAY_UNAVAILABLE",
            "message": f"profile {self.name!r} is unavailable and is "
                       "refusing every request. Its operator can see why "
                       f"with `sgctl profile status {self.name}` or in the "
                       "gateway's log",
        }).encode()
        await send({"type": "http.response.start", "status": 503,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length",
                                 str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


class _UnmatchedSegmentGuard:
    """Reject a first path segment that names no subgateway, ahead of the
    catch-all mount. See this module's docstring: without it, `/nosuch/mcp`
    is served by root's FULL surface.

    Deliberately says nothing about what DOES exist. A 404 that enumerated
    the other profiles would hand any caller the map the profiles exist to
    withhold.
    """

    def __init__(self, app, allowed: set[str]):
        self.app = app
        self.allowed = allowed

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            segments = [s for s in (scope.get("path") or "").split("/") if s]
            if segments and segments[0] not in self.allowed:
                body = json.dumps({
                    "code": "UNKNOWN_SUBGATEWAY",
                    "message": "no such path on this gateway",
                }).encode()
                await send({"type": "http.response.start", "status": 404,
                            "headers": [(b"content-type", b"application/json"),
                                        (b"content-length",
                                         str(len(body)).encode())]})
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


def _combined_lifespan(apps: list):
    """Run EVERY subgateway's lifespan, not just root's.

    ⚠️ The pre-K router mounted the SAME inner app under every path, so one
    lifespan was all there was. With an app per profile, passing only root's
    leaves the others' session managers uninitialised — and streamable-http
    fails at the first request with "task group is not initialized", i.e.
    every profile but `/` is dead on arrival. Easy to miss, because `/healthz`
    and `/` keep working perfectly.
    """
    from contextlib import AsyncExitStack, asynccontextmanager

    @asynccontextmanager
    async def lifespan(_app):
        global LOOP
        LOOP = asyncio.get_running_loop()
        async with AsyncExitStack() as stack:
            for sub_app in apps:
                context = getattr(getattr(sub_app, "router", None),
                                  "lifespan_context", None)
                if context is not None:
                    await stack.enter_async_context(context(sub_app))
            yield

    return lifespan


def build_router(subgateways: dict[str, Subgateway], transport: str = "sse"):
    """Mount each subgateway on its own path, root last, behind the guard."""
    from starlette.applications import Starlette
    from starlette.routing import Mount

    endpoint = "/sse" if transport == "sse" else "/mcp"

    def asgi(sub: Subgateway):
        if sub.name == ROOT:
            return sub.gate.mcp.http_app(path=endpoint, transport=transport)
        holder = _ProfileApp(sub, endpoint, transport)
        sub.holder = holder
        return holder

    apps = {name: asgi(sub) for name, sub in subgateways.items()}

    routes = [Mount(f"/{name}", app=app)
              for name, app in apps.items() if name != ROOT]
    # The reviewer's endpoint. Always mounted: with no key that carries the
    # approval role its verifier accepts nobody, so it is closed, not absent
    # and never open.
    import approve
    approve.report_keys()
    apps[profiles.APPROVE] = approve.mcp.http_app(path=endpoint,
                                                   transport=transport)
    routes.append(Mount(f"/{profiles.APPROVE}", app=apps[profiles.APPROVE]))
    routes.append(Mount("/", app=apps[ROOT]))   # last: it matches everything

    # Everything a caller may legitimately ask for: a subgateway's name, or
    # one of the endpoints that belong to the router/root. `RESERVED` is
    # exactly that endpoint list, which is why profile names may not take one.
    allowed = set(subgateways) | set(profiles.RESERVED)

    app = Starlette(routes=routes,
                    lifespan=_combined_lifespan(list(apps.values())))
    return _UnmatchedSegmentGuard(app, allowed)


def build_all(root_gate: build.Gate, *, auth=_UNSET,
              instructions=None) -> dict[str, Subgateway]:
    """Every profile on this process, `root` first and always present.

    Root is the gate `app.py` ALREADY built, never a second one: it carries
    `/healthz`, `/readyz` and `/admin/*`, it is what `set_engine` installed
    process-wide, and building it twice would give the same path two stores.

    Root is always present so that an UNCONFIGURED gate is byte-for-byte what
    it was before Epic K: one profile, at `/`, built from `STRATIGATE_POLICY`.

    `auth` not given = every profile inherits the gate-wide credential from the
    environment (root's own). Pass `auth=None` only to build profiles OPEN on
    purpose.
    """
    gate_wide = authn.build_verifier_from_env() if auth is _UNSET else auth
    # Root holds no policy: it has no source to read, watch or report.
    out: dict[str, Subgateway] = {
        ROOT: Subgateway(ROOT, "/", gate=root_gate, source=None)}
    for name, profile in profiles.PROFILES.items():
        out[name] = build_subgateway(name, profile, auth=gate_wide,
                                     instructions=instructions)
    # Published process-wide so `watch.py` (per-profile reloads), `admin.py`
    # (`/admin/status.subgateways`, `/admin/profiles`) and `health.py` can
    # see the profiles without any of them importing `server.py`.
    SUBGATEWAYS.clear()
    SUBGATEWAYS.update(out)
    # (C) Accepting a profile is accepting a new addressable domain: a path this
    # process will answer on, with its own policy, store and credential. It is
    # decided once, at boot, so this is the only moment it can be recorded —
    # and it is exactly what an operator compares against the control plane
    # when a profile "should" be live and is not.
    for profile_name, sub in out.items():
        state, reason = sub.health()
        adminlog.record(
            "profile.accepted" if sub.healthy else "profile.rejected",
            profile=profile_name, path=sub.path, state=state, detail=reason,
            policy=str(sub.source) if sub.source else "(plain proxy)",
            inherits_root=sub.inherits or "",
            credential="scoped to this profile" if sub.credential_scoped
                       else "gate-wide")
    return out


# The profiles this process serves, filled by `build_all`. Empty when the gate
# runs unconfigured (no profiles): one profile, root, and nothing here to say.
SUBGATEWAYS: dict[str, Subgateway] = {}


def status(subgateways: dict[str, Subgateway] | None = None) -> list[dict]:
    subs = SUBGATEWAYS if subgateways is None else subgateways
    return [sub.status() for sub in subs.values()]
