"""stratigate — a stateful, policy-gated MCP proxy fronting upstream MCP servers.

Run with: uv run python server.py

WHAT IS SERVED WHERE
  /mcp, /sse                    ROOT: the gateway's own tools (the session-loop
                                tools and `ping`). No upstream tools and no
                                policy, ever.
  /<profile>/mcp, /<profile>/sse  one PROFILE: its upstreams' tools, its own
                                policy, its own sessions. This is where an
                                agent connects.
A gateway with no profile configured serves only root.

Configuration:
  upstreams.json / STRATIGATE_UPSTREAMS — upstream MCP servers (upstreams.py)
  profiles.json  / STRATIGATE_PROFILES[_FILE]
                                        — the profiles (profiles.py): for each,
                                          which upstreams/tools it carries and,
                                          optionally, its own `policy` file.
                                          `"policy": null` = that profile is a
                                          plain proxy
  inject.json    / STRATIGATE_INJECT    — extra schema decoration (inject.py)
  policy.yaml    / STRATIGATE_POLICY    — the DEFAULT policy file: used by every
                                          profile that names none of its own.
                                          With no policy at all, such a profile
                                          is a plain proxy
  STRATIGATE_CP_URL (+ a join token, or a gate id and enrollment token)
                                        — take each profile's policy from a
                                          control plane instead (enrollment.py).
                                          A profile then runs only what the
                                          control plane gave it, and refuses
                                          (503) until it has been given one
  STRATIGATE_STATE_DIR                  — where a managed gateway keeps what it
                                          must still have after a restart: its
                                          identity and the last policy applied
                                          to each profile. Meant to be a
                                          volume (the image: /var/lib/stratigate).
                                          At boot it serves from what is saved
                                          there and does NOT wait for the
                                          control plane
  STRATIGATE_DB                         — SQLite state + provenance database
                                          (default: stratigate.db here)
  STRATIGATE_STORE=memory               — keep all session state in memory
                                          (nothing on disk, nothing survives a
                                          restart; see store.in_memory())
  STRATIGATE_CP_INSECURE=1              — use a control-plane address that is
                                          plain http to another machine. Without
                                          it such an address is refused: the
                                          credentials and the policies would
                                          cross the network unprotected
  STRATIGATE_MAX_OPEN_SESSIONS          — sessions one gate may have open at
                                          once (default 200; 0 = no limit)
  STRATIGATE_HOST / STRATIGATE_PORT     — bind address / port (default
                                          127.0.0.1:8082; use HOST=0.0.0.0 in a
                                          container)
  STRATIGATE_TRANSPORT                  — sse (default) | streamable-http
  STRATIGATE_AUTH_TOKEN                 — bearer credential required on the MCP
                                          endpoint (comma/newline-separated to
                                          accept several during rotation);
                                          unset = open endpoint (local dev)
  STRATIGATE_AUTH_TOKEN_FILE            — same, one token per line from a file
                                          (k8s Secret mount); wins over the
                                          inline var when both are set
  STRATIGATE_ADMIN_TOKEN[_FILE]         — SEPARATE operator credential for the
                                          /admin/* Gate Manager API (admin.py);
                                          unset = admin API disabled (403).
                                          Re-read per request (live rotation)
  STRATIGATE_CTL_SOCKET                 — Unix domain socket path for the
                                          read-only local control surface
                                          (sgctl / Epic N). Empty/unset =
                                          disabled. Example:
                                          /var/run/stratigate/ctl.sock

Health probes (plain HTTP, always unauthenticated):
  GET /healthz — liveness (process up)
  GET /readyz  — readiness: ready when no profile is configured, or at least
                 one profile is serving. A profile that is broken or waiting
                 for its policy refuses on its own path without taking the
                 others out

Admin API (plain HTTP, requires the ADMIN credential — see admin.py):
  /admin/policy [+ /validate + /reload], /admin/sessions[/{id}],
  /admin/ledger, /admin/upstreams, /admin/status

Local control socket (HTTP over UDS, read-only, no bearer — see ctl.py):
  /ctl/ping, GET /admin/profiles|status|policy|…  (mutations refused)
"""

import os
import sys

# The gate's SURFACE is declared, not accumulated (K1): these imports make
# each module's `surface.tool` / `surface.transform` declarations run, and
# `app` then BUILDS the root gate from the whole declaration in one call.
# Import order no longer decides the middleware stack — `surface`'s ORDER_*
# constants do — but the modules must still be imported before `app`.
#
# Nothing here talks to a control plane. A managed gateway builds each
# profile from the policy it saved last time and starts serving; the pull
# runs afterwards, in the background (enrollment.start_puller).
import enrollment   # noqa: F401

import inject      # noqa: F401 — InjectionTransform + InjectionMiddleware
import profiles    # noqa: F401 — per-connection tool surfaces (ProfileBinder)
import gate        # noqa: F401 — GateTransform + GateMiddleware (classify/enforce/ledger)
import gateway     # noqa: F401 — the session loop: open/plan/act/recount/close
import dispatcher  # noqa: F401 — find_tools / describe_tool / call_tool over wrapped upstreams
import upstreams   # noqa: F401 — probes the upstream pool

from app import mcp, ROOT   # noqa: F401 — builds the root gate from the above

import health      # noqa: F401 — /healthz + /readyz (PROCESS endpoints, on the root app)
import admin       # noqa: F401 — /admin/* Gate Manager API (B1; needs STRATIGATE_ADMIN_TOKEN[_FILE])


if __name__ == "__main__":
    # Bind address, port, and transport are env-configurable so this one
    # entrypoint serves both local dev (default 127.0.0.1:8082) and a container
    # (set STRATIGATE_HOST=0.0.0.0). See the module docstring.
    import watch
    watch.start_watcher()   # no-op unless STRATIGATE_POLICY_WATCH is set
    import ctl
    # no-op unless STRATIGATE_CTL_SOCKET is set. Bind failure never takes
    # the gate down — same rule as enrollment / watch.
    ctl.start_ctl_server()
    host = os.environ.get("STRATIGATE_HOST") or "127.0.0.1"
    port = int(os.environ.get("STRATIGATE_PORT") or "8082")
    transport = os.environ.get("STRATIGATE_TRANSPORT") or "sse"
    # One SUBGATEWAY per profile — its own policy, store and engine — behind
    # a router that owns none of those, with root at `/`. Root serves the
    # gateway's own tools and nothing else; a gateway with no profile
    # configured therefore has no upstream tools at all.
    import uvicorn
    import router
    from app import INSTRUCTIONS
    subgateways = router.build_all(ROOT, instructions=INSTRUCTIONS)
    endpoint = "/sse" if transport == "sse" else "/mcp"
    for sub in subgateways.values():
        if sub.name == profiles.ROOT:
            note = "the gateway's own tools; no upstream tools, no policy"
        else:
            note = (f"policy {sub.gate.policy_version}" if sub.healthy
                    and sub.gate.gated else
                    "PLAIN PROXY" if sub.healthy else f"UNAVAILABLE: {sub.error}")
        print(f"stratigate: {sub.name!r} at {sub.path.rstrip('/')}{endpoint}"
              f" — {note}", file=sys.stderr)
    # No-op unless STRATIGATE_CP_URL is set. Started AFTER the profiles are
    # built, so it can see which of them already hold a saved policy, and it
    # never blocks boot: joining and pulling happen on its own thread.
    enrollment.start_puller()
    if len(subgateways) == 1:
        print("stratigate: NO PROFILE is configured (STRATIGATE_PROFILES). "
              "This gateway serves only its own tools at the root address; "
              "upstream tools are reachable only through a profile.",
              file=sys.stderr)
    uvicorn.run(router.build_router(subgateways, transport),
                host=host, port=port)
