"""Connection-scoped tool surfaces ("profiles").

A profile is a named SUBSET of the gate's total proxied surface, chosen by HOW
THE CLIENT CONNECTED — the path prefix (``/derp/mcp``) or the Host label
(``g1-derp.gates.example.com``) — and never by anything in the message stream.
That is the whole point: an LLM can emit any tool name it likes, but it cannot
change the URL its client was configured with, so it cannot widen its own
surface. One gate can therefore front many upstreams while each connected chat
sees only the slice it was assigned.

Configuration (first match wins):
  STRATIGATE_PROFILES      — JSON object, inline
  STRATIGATE_PROFILES_FILE — path to a JSON file of the same shape. This is
                             how the control plane delivers profiles (K6): the
                             operator projects them into the gate's ConfigMap
                             as `profiles.json` beside the policy files, so
                             profile topology and profile policy travel on the ONE
                             edit chain B2 already proved (CR → ConfigMap →
                             file). A missing file is NO profiles, never an
                             error: root alone is the fail-closed shape.
  profiles.json            — same shape, alongside this file (local dev)

  {
    "derp": {"upstreams": ["svcA"]},
    "werp": {"tools": ["svcB__read_*"], "tags": ["readonly"],
             "policy": "policy.d/werp.yaml", "store": "werp.db"}
  }

Epic K: a profile is THE IDENTITY OF A SUBGATEWAY — its own gate instance,
with its own policy, store, engine and (K4) credential — rather than a filter
over one shared surface. `policy` and `store` are what say so:

  policy omitted      inherit root's policy (its OWN instance and store, built
                      from the same source), so adding a subgateway stays a
                      surface-only change until someone opts into a second policy
  policy: null        an ungated plain proxy FOR THAT PATH ONLY — never
                      inherited, never fallen back to
  policy: "<path>"    a file or a directory of fragments, resolved through the
                      ordinary `policy.load_policy` — K adds no file semantics
                      and no merge rules of its own, and `includes:` already
                      gives a shared baseline across subgateways for free
  store               that subgateway's SQLite file; defaults to a sibling of
                      root's named for the profile (`:memory:` when the gate
                      runs in-memory)

Selectors — a tool is IN the profile when ANY of them matches:
  upstreams — whole upstream namespaces ("just one of the MCPs")
  tools     — fnmatch patterns over canonical "{upstream}__{tool}" names,
              the same matching the rest of the DSL uses
  tags      — names from the policy's `tags:` table, resolved live so a
              policy reload (§17) is picked up without a restart

Resolution per request: path segment first, then Host label.
  no profile bound -> the ROOT address (/mcp). Nothing is filtered here, and
                      nothing needs to be: root is built with no upstreams
                      (app.py), so it serves the gateway's own tools only
  unknown name     -> the EMPTY surface (fail closed)

stratigate's OWN tools (open_session, recount, find_tools, ...) are never
profile-restricted — profiles carve the UPSTREAM surface only. A profile is a
surface-shaping mechanism against LLM interference, not an authorization
boundary against a hostile operator: anyone who can craft raw HTTP picks their
own path/Host. Bind profiles to credentials if you need the stronger property.
"""

from __future__ import annotations

import contextvars
import json
import os
import sys
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from fastmcp.server.middleware import Middleware, MiddlewareContext

import upstreams
import surface
import toolnames
from current import current_engine

_HERE = Path(__file__).parent

# Bound per request by ProfileBinder. None = no profile = the root address,
# which holds the gateway's own tools and no upstream tools.
_PROFILE_CTX: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "stratigate_profile", default=None)

# Sentinel bound when the connection named a profile that does not exist. Kept
# distinct from None so an unrecognised name fails CLOSED instead of being
# taken for "no profile": a caller who asked for a profile must never be
# served as if it had asked for none.
UNKNOWN = "\x00unknown"


# "policy was not mentioned" — distinct from `policy: null`, which is a
# MEANINGFUL value ("this profile is a deliberate plain proxy"). Conflating them
# would make a typo silently ungate a path.
INHERIT: object = object()


@dataclass
class ProfileDef:
    """One subgateway: a named surface, and from Epic K its own policy and
    store as well."""
    name: str
    upstreams: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    # INHERIT = root's policy source | None = plain proxy | str = a path
    policy: object = INHERIT
    store: str | None = None
    # K4: this profile's OWN bearer credential(s). A file of one token per line
    # (the k8s Secret-mount shape) or inline tokens (local dev / tests).
    # Neither set = the profile accepts the GATE-WIDE credential — never "open".
    # Either set = the profile accepts ONLY its own: a credential minted for
    # `xyz` cannot reach `abc`, regardless of what URL its holder types, and
    # the gate-wide credential does not open a scoped profile either. That is
    # the boundary `profiles.py`'s docstring used to say it did not have.
    auth_token_file: str | None = None
    auth_tokens: list[str] = field(default_factory=list)

    @property
    def credential_scoped(self) -> bool:
        return bool(self.auth_token_file or self.auth_tokens)

    def _tag_patterns(self) -> list[str]:
        """Tool patterns contributed by this profile's tag references, read
        from the CURRENT policy so reloads apply without a restart. Unknown
        tags contribute nothing (a profile must never widen on a typo)."""
        if not self.tags:
            return []
        engine = current_engine()
        if engine is None:
            return []
        table = getattr(engine.policy, "tags", {}) or {}
        out: list[str] = []
        for tag in self.tags:
            out.extend(table.get(tag, []))
        return out

    def allows(self, canonical: str) -> bool:
        namespace = canonical.split("__", 1)[0]
        if namespace in self.upstreams:
            return True
        for pattern in list(self.tools) + self._tag_patterns():
            if fnmatchcase(canonical, pattern):
                return True
        return False


def _load_config() -> dict:
    raw = os.environ.get("STRATIGATE_PROFILES")
    if raw and raw.strip():
        return json.loads(raw)
    file_env = (os.environ.get("STRATIGATE_PROFILES_FILE") or "").strip()
    if file_env:
        cfg = Path(file_env)
        if not cfg.exists():
            # The operator always writes the key, so absence means the mount
            # is not there (yet). No profiles is the safe shape: nothing is
            # widened, root serves `/` exactly as an unconfigured gate would,
            # and the CP's convergence view shows every profile as missing.
            print(f"stratigate: STRATIGATE_PROFILES_FILE={cfg} does not "
                  "exist — serving root only", file=sys.stderr)
            return {}
        text = cfg.read_text().strip()
        return json.loads(text) if text else {}
    cfg = _HERE / "profiles.json"
    if cfg.exists():
        return json.loads(cfg.read_text())
    return {}


# Path segments the gate already serves. A profile may not take one of these
# names: its mount would shadow the real endpoint.
# `root` joins them for Epic K: under a router these endpoints belong to the
# ROUTER, and `root` is the name of the subgateway served at `/`. A profile
# called `root` would either shadow that or invent a second URL for the same
# profile — and the epic's answer is one URL per subgateway, no aliasing question
# in the ledger.
ROOT = "root"
# `approve` is the reviewer's endpoint (`/approve/mcp`, see approve.py). It is
# written in the profiles config like a profile, but it is not one: it has no
# tools, policy or store, only the keys that may decide approval requests.
APPROVE = "approve"
RESERVED = frozenset({"mcp", "sse", "messages", "healthz", "readyz", "admin",
                      ROOT, APPROVE})


def _build(config: dict) -> dict[str, ProfileDef]:
    out: dict[str, ProfileDef] = {}
    for name, sel in (config or {}).items():
        if name == APPROVE:
            continue                    # read by approve_def(), not a profile
        if name in RESERVED:
            raise ValueError(
                f"profile {name!r} is a reserved path segment "
                f"({sorted(RESERVED)}) — its mount would shadow that endpoint")
        if not name or "/" in name:
            raise ValueError(f"profile name {name!r} must be a single path segment")
        if not isinstance(sel, dict):
            raise ValueError(f"profile {name!r} must be an object of selectors")
        unknown = set(sel) - {"upstreams", "tools", "tags", "policy", "store",
                              "auth_token_file", "auth_tokens"}
        if unknown:
            raise ValueError(
                f"profile {name!r} has unknown key(s) {sorted(unknown)}; "
                "valid: upstreams, tools, tags, policy, store, "
                "auth_token_file, auth_tokens")
        if not any(sel.get(k) for k in ("upstreams", "tools", "tags")):
            raise ValueError(
                f"profile {name!r} selects nothing — it would expose an empty "
                "surface; give it upstreams, tools or tags")
        policy = sel["policy"] if "policy" in sel else INHERIT
        if policy is not None and policy is not INHERIT \
                and not isinstance(policy, str):
            raise ValueError(
                f"profile {name!r} policy must be a path string, or null for "
                "an ungated plain proxy; omit it to inherit root\'s")
        store = sel.get("store")
        if store is not None and not isinstance(store, str):
            raise ValueError(f"profile {name!r} store must be a path string")
        token_file = sel.get("auth_token_file")
        if token_file is not None and not isinstance(token_file, str):
            raise ValueError(
                f"profile {name!r} auth_token_file must be a path string")
        tokens = sel.get("auth_tokens") or []
        if not isinstance(tokens, list) or not all(
                isinstance(t, str) and t.strip() for t in tokens):
            raise ValueError(
                f"profile {name!r} auth_tokens must be a list of non-empty "
                "strings")
        out[name] = ProfileDef(name=name,
                               upstreams=list(sel.get("upstreams") or []),
                               tools=list(sel.get("tools") or []),
                               tags=list(sel.get("tags") or []),
                               policy=policy, store=store,
                               auth_token_file=token_file,
                               auth_tokens=[t.strip() for t in tokens])
    return out


def approve_def(config: dict) -> ProfileDef | None:
    """The `approve` entry of the profiles config: the keys that carry the
    approval role. It takes `auth_token_file` and `auth_tokens` and nothing
    else. Absent = nobody holds the role, and `/approve/mcp` refuses every
    connection: it never runs open."""
    sel = (config or {}).get(APPROVE)
    if sel is None:
        return None
    if not isinstance(sel, dict):
        raise ValueError("profile 'approve' must be an object")
    unknown = set(sel) - {"auth_token_file", "auth_tokens"}
    if unknown:
        raise ValueError(
            f"profile 'approve' has unknown key(s) {sorted(unknown)}: it is "
            "the reviewer's endpoint and takes only auth_token_file and "
            "auth_tokens")
    token_file = sel.get("auth_token_file")
    if token_file is not None and not isinstance(token_file, str):
        raise ValueError("profile 'approve' auth_token_file must be a path "
                         "string")
    tokens = sel.get("auth_tokens") or []
    if not isinstance(tokens, list) or not all(
            isinstance(t, str) and t.strip() for t in tokens):
        raise ValueError("profile 'approve' auth_tokens must be a list of "
                         "non-empty strings")
    return ProfileDef(name=APPROVE, auth_token_file=token_file,
                      auth_tokens=[t.strip() for t in tokens])


PROFILES: dict[str, ProfileDef] = _build(_load_config())
APPROVE_DEF: ProfileDef | None = approve_def(_load_config())


def enabled() -> bool:
    """True when any profile is configured (nothing changes when not)."""
    return bool(PROFILES)


# --------------------------------------------------------------------------- #
# Name handling                                                                #
# --------------------------------------------------------------------------- #

def canonical_name(name: str) -> str | None:
    """Map an exposed tool name to canonical "{upstream}__{tool}", or None for
    stratigate's own tools. Mirrors Engine.canonicalize but works with NO
    policy loaded — profiles apply in plain-proxy mode too."""
    engine = current_engine()
    if engine is not None:
        return engine.canonicalize(name)
    return toolnames.canonicalize(name, upstreams.known_names())


def stray_upstream_tool(name: str) -> str | None:
    """The canonical name of an exposed tool that belongs to an upstream of
    this PROCESS but not to this connection's surface, else None.

    `canonical_name` answers from the connection's own view, and returns None
    both for the gateway's own tools and for a name it does not recognise. A
    passthrough upstream is mounted on a profile's app when the profile is
    built; if the profile's policy is later edited so its surface no longer
    covers that upstream, the mount is still there but the view no longer
    knows the name. Callers that treat None as "the gateway's own tool" must
    ask this first.
    """
    if canonical_name(name) is not None:
        return None
    return toolnames.canonicalize(name, upstreams.ROOT_VIEW.known_names())


# --------------------------------------------------------------------------- #
# Per-request binding                                                          #
# --------------------------------------------------------------------------- #

def current_profile() -> str | None:
    return _PROFILE_CTX.get()


def bind_profile(name: str | None):
    return _PROFILE_CTX.set(name)


def unbind_profile(token) -> None:
    _PROFILE_CTX.reset(token)


def compile_surface(profile: ProfileDef, policy) -> upstreams.Surface:
    """K3: a profile's selectors as a compiled `Surface` — `upstreams` as
    namespaces, `tools` as patterns, and `tags` expanded ONCE against the
    profile's OWN policy (`policy` may be None for a plain-proxy profile: tags then
    contribute nothing, exactly as the runtime filter did without an engine).
    An unknown tag contributes nothing — a typo must never widen a profile."""
    table = (getattr(policy, "tags", None) or {}) if policy is not None else {}
    patterns: list[str] = list(profile.tools)
    for tag in profile.tags:
        patterns.extend(table.get(tag, []))
    return upstreams.Surface(upstreams=frozenset(profile.upstreams),
                             patterns=tuple(patterns))


def profile_allows(canonical: str | None) -> bool:
    """Is this canonical upstream tool inside the connection's profile?

    None (a stratigate-local tool) is always allowed; with no profile bound
    nothing is filtered here (the root instance has no upstream tools to
    filter: see app.py); an unrecognised profile allows nothing.

    K3: an instance built with a compiled surface answers from THAT — the
    selectors were decided at construction and the tools outside them are
    not in the instance at all; this call is then a backstop, not the
    mechanism. The per-call resolution below remains for the single-app
    mode (a profile bound by URL on the root app, no router).
    """
    if canonical is None:
        return True
    if upstreams.dispatcher_blocked(canonical):
        return False            # an upstream's own dispatcher, not opted in
    view = upstreams.current_view()
    if view.surface is not None:
        return view.allows(canonical)
    name = current_profile()
    if name is None:
        return True
    prof = PROFILES.get(name)
    if prof is None:
        return False
    return prof.allows(canonical)


def allows_exposed(name: str) -> bool:
    """profile_allows() for a name in any exposed form."""
    return profile_allows(canonical_name(name))


def profile_from_path(path: str) -> str | None:
    """The profile named by a leading path segment, if there is one.

    A profile prefix exists only when the path carries MORE than one segment:
    "/derp/mcp" is prefixed, plain "/mcp" is the root (the gateway's own
    tools, no upstream tools). Without
    that check the endpoint's own name reads as an unknown profile and the
    root endpoint fails closed — safe, but it would break every existing
    client.

    Deliberately first-segment rather than the mount's root_path, because the
    two transports disagree: streamable-http posts to "/derp/mcp", but SSE
    posts follow-up messages to "/derp/messages/" (root_path "/derp/messages").
    Matching root_path would resolve on the first request and silently MISS on
    every later one — serving a profiled connection as if it had no profile.
    """
    segments = [s for s in (path or "").split("/") if s]
    if len(segments) < 2:
        return None                       # root endpoint: no profile
    head = segments[0]
    return head if head in PROFILES else UNKNOWN


def profile_from_host(host: str) -> str | None:
    """Profile named by the leftmost Host label, as "{gate}-{profile}" or a
    bare "{profile}". Returns None (no profile: the root address) when the
    label names no profile at all — that is the gate's own hostname."""
    label = (host or "").split(":", 1)[0].split(".", 1)[0]
    if not label:
        return None
    if label in PROFILES:
        return label
    if "-" in label:
        candidate = label.split("-", 1)[1]
        if candidate in PROFILES:
            return candidate
    return None


def resolve(path: str, host: str) -> str | None:
    """The profile for one request: an explicit path prefix wins, Host is the
    fallback for subdomain deployments (which carry no prefix at all).

    A path prefix naming a profile that does not exist is NOT rescued by the
    Host — the client addressed something specific and got it wrong, so that
    fails closed. Subdomain routing is unaffected: those requests arrive at
    "/mcp" or "/messages/", which carry no prefix and fall through to Host.
    """
    from_path = profile_from_path(path)
    if from_path is not None:
        return from_path              # a real profile, or UNKNOWN => closed
    return profile_from_host(host)    # None => no profile (root)


# `mounted_app` lived here until K2 and is gone: it mounted the SAME inner app
# under every path, which is exactly the thing Epic K replaces. Routing to a
# DIFFERENT gate instance per path is `router.build_router`, and it lives in
# its own module because it now owns a fail-closed decision — an unmatched
# first segment must be refused, not handed to root: the caller named a
# profile and would be served a different surface from the one it asked for.


class ProfileBinder(Middleware):
    """Bind the connection's profile for the whole message, so every downstream
    check — the gate transform, the gating middleware, and the lazy dispatcher
    — resolves the same surface. Registered FIRST so it wraps them all."""

    async def on_message(self, context: MiddlewareContext, call_next):
        if not enabled():
            return await call_next(context)
        if current_profile() is not None:
            # Epic K: under the router each SUBGATEWAY binds its own profile
            # at the instance level, which is strictly better than parsing the
            # path — an instance cannot be wrong about which profile it is, and
            # the streamable-http/SSE path disagreement below stops mattering
            # entirely. Nothing to re-derive here.
            return await call_next(context)
        try:
            from fastmcp.server.dependencies import get_http_request
            request = get_http_request()
        except Exception:
            # No HTTP request in scope — an in-memory or stdio client, which
            # has no path or Host to read. Leave any existing binding alone
            # rather than resetting it; there is no connection to infer from.
            return await call_next(context)
        token = bind_profile(resolve(request.url.path,
                                     request.headers.get("host", "")))
        try:
            return await call_next(context)
        finally:
            unbind_profile(token)


surface.middleware(lambda ctx: ProfileBinder(), order=surface.ORDER_PROFILE,
                   label="ProfileBinder")
