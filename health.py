"""Health endpoints for the gate container (ROADMAP Epic A / A1).

Plain HTTP GET endpoints registered alongside the MCP transport so k8s can
probe the gate with httpGet instead of a bare TCP-socket check:

  /healthz — liveness: the process is up and serving HTTP. Never touches
             engine or store; a wedged store must NOT get the pod killed
             (that is readiness's job to report).
  /readyz  — readiness: the gate can do useful work. In gated mode the
             engine must be installed and its store answering queries; in
             plain-proxy mode (no policy) serving HTTP is all there is —
             UNLESS pull mode (Epic I / I4) is configured with no policy
             to gate with yet (no file, no cache): that gate never chose to
             run open, it is just waiting on its first successful pull, so
             it reports unready rather than silently passing traffic
             through ungated. This is a k8s-idiomatic way to satisfy I4's
             "refuse to serve ungated" requirement — stay out of the
             Service's endpoints instead of crash-looping, and recover
             instantly (no restart needed) the moment a policy lands.

Both stay UNAUTHENTICATED even when the MCP endpoint has a bearer credential
(authn.py): fastmcp's RequireAuthMiddleware wraps only the MCP route, and
kubelet probes cannot send Authorization headers. Neither endpoint leaks
state — fixed-shape JSON, no ids, no counts.

DOES /readyz WEIGH UPSTREAM HEALTH? (ROADMAP M2 — decided, not defaulted)
------------------------------------------------------------------------
**No, not by default.** A gate with every upstream dead still reports
`{"status": "ok", "gated": true}`, and that is the chosen answer. Four
reasons, in the order they mattered:

1. **The gate's job is to REFUSE, not to forward.** A gate whose upstreams
   are unreachable is still classifying, still refusing out-of-policy calls,
   still ledgering, still serving its approvals queue and `/admin/*`. Every
   one of those keeps working, and every one of them is what an operator
   needs most during an upstream outage.
2. **Readiness evicts EVERY replica at once.** Replicas of one gate share
   their upstream set, so "upstream down ⇒ unready" takes the whole
   Deployment out of the Service simultaneously. That converts a partial
   upstream outage into a total gate outage, and the callers stop getting a
   policy refusal that says WHY and start getting a connection error that
   says nothing.
3. **Optional upstreams are the normal case.** A gate fronting several
   upstreams where one is nice-to-have must not leave the Service because
   that one is down; nothing in the config distinguishes "essential" from
   "optional", so a probe cannot make that judgement honestly.
4. **Upstream health is REPORTED instead, loudly.** `/admin/upstreams`,
   `/admin/status.upstreams` and the per-profile `upstreams` block on the
   heartbeat all carry it with a reason and a timestamp. That is a richer
   signal than a probe, which can only say yes or no, and it reaches the
   console rather than only the kubelet.

The one deployment where "no upstream ⇒ not ready" IS true — a single-
upstream gate that is a pure proxy for that one server — gets it by opting
in: `STRATIGATE_READY_REQUIRES_UPSTREAMS=all` (every configured upstream
must be serving) or `=any` (at least one must be). Unset is off, which is
the behaviour above. It is an explicit operator statement, exactly as
"which upstream is essential" has to be.
"""

import os

from starlette.requests import Request
from starlette.responses import JSONResponse

import enrollment
import upstreams
from app import mcp
from current import current_engine


@mcp.custom_route("/healthz", methods=["GET"], include_in_schema=False)
async def healthz(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


def _upstream_unready() -> str:
    """"" unless the OPT-IN upstream readiness gate is configured and unmet.

    See the module header for why this is opt-in rather than the default.
    `all` = every configured upstream must be serving; `any` = at least one.
    A gate with NO upstreams configured is never held unready by this — it
    has nothing to be unready about, and failing one would break every
    policy-only and sandbox gate on the fleet.
    """
    mode = (os.environ.get("STRATIGATE_READY_REQUIRES_UPSTREAMS")
            or "").strip().lower()
    if mode not in ("all", "any"):
        return ""
    counts = upstreams.health_summary()
    if not counts["configured"]:
        return ""
    serving = counts[upstreams.SERVING]
    if mode == "all" and serving < counts["configured"]:
        return (f"{counts['configured'] - serving} of "
                f"{counts['configured']} upstreams not serving")
    if mode == "any" and serving == 0:
        return f"none of {counts['configured']} upstreams are serving"
    return ""


def _profiles_ready(served: dict) -> JSONResponse:
    """Readiness of a gateway as the server builds it: root, plus profiles.

    Root holds no policy and forwards nothing, so it has nothing to be
    unready about. What a client came for is a profile:

      * no profile configured   ready. The gateway serves its own tools and
                                that is all it was asked to do.
      * at least one serving    ready. A profile that is broken or still
                                waiting for its policy answers 503 on its own
                                path; it must not take the working ones out
                                of the Service with it.
      * none serving            unready. Every path a client could use would
                                refuse it.

    "Serving" is built AND, when gated, its store answering.
    """
    if not served:
        return JSONResponse({"status": "ok", "gated": False})
    serving, gated, store_fault = 0, False, ""
    for sub in served.values():
        if not sub.healthy:
            continue
        if sub.engine is not None:
            try:
                sub.engine.probe_store()
            except Exception as exc:
                store_fault = type(exc).__name__
                continue
            gated = True
        serving += 1
    if serving == 0:
        reason = (store_fault if store_fault else
                  "no profile has a policy to serve with yet"
                  if enrollment.configured() else "no profile is serving")
        return JSONResponse({"status": "unready", "reason": reason},
                            status_code=503)
    return JSONResponse({"status": "ok", "gated": gated})


@mcp.custom_route("/readyz", methods=["GET"], include_in_schema=False)
async def readyz(request: Request) -> JSONResponse:
    engine = current_engine()
    if reason := _upstream_unready():
        # Opt-in only (STRATIGATE_READY_REQUIRES_UPSTREAMS). Checked BEFORE
        # the engine questions because when an operator has asked for it, an
        # unreachable upstream is the more specific thing to report.
        return JSONResponse({"status": "unready", "reason": reason},
                            status_code=503)
    import router
    if router.SUBGATEWAYS:
        return _profiles_ready({name: sub for name, sub
                                in router.SUBGATEWAYS.items()
                                if name != "root"})
    # A gate built on its own, with no router (a test, an embedding): the
    # one engine this process has is the whole answer.
    if engine is None:
        # M3: `configured()`, not `build_client()` — a gate that is pointed at
        # a control plane but has not enrolled yet (no identity, or a join
        # that has not succeeded) is still a pull-mode gate, and must report
        # unready rather than `ok, gated: false`. An UNADOPTED gate lives in
        # exactly this state: real, polling, nothing published to it, so it
        # stays out of the Service's endpoints until it has a policy.
        if enrollment.configured():
            # Pull mode IS configured — this gate never decided to run open,
            # it just has nothing to gate with yet (no file, no cache; a
            # first boot before the control plane is reachable, or before it
            # has published anything). Unready, not "ok": I4's fail-open
            # hole must not read as healthy.
            return JSONResponse(
                {"status": "unready",
                 "reason": "pull mode configured, no policy applied yet"},
                status_code=503)
        # No policy configured and no pull mode either => plain proxy by
        # genuine operator choice; a failed policy load would have aborted
        # the process at import, so None here means open-by-design.
        return JSONResponse({"status": "ok", "gated": False})
    try:
        engine.probe_store()
    except Exception as exc:
        return JSONResponse(
            {"status": "unready", "reason": type(exc).__name__}, status_code=503
        )
    return JSONResponse({"status": "ok", "gated": True})
