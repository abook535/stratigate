"""Gate Manager admin API (ROADMAP Epic B / B1).

Out-of-band, operator-facing HTTP surface embedded in the gate process —
the API form of what an operator does today with files and restarts:
inspect/validate/reload policy, browse provenance, list upstreams, status.

  GET  /admin/policy            the policy in force (full render)
  POST /admin/policy/validate   lint a CANDIDATE policy (YAML body) — nothing
                                is applied; reuses the fail-closed lint_policy
  POST /admin/policy/reload     validate-then-swap the policy FROM DISK
  GET  /admin/sessions          operator session list (?include_closed=1)
  GET  /admin/sessions/{id}     one session, replayed from the ledger
  GET  /admin/ledger            paginated calls (?session_id=&execution_id=
                                &tool=&verdict=blocked&limit=&offset=)
  GET  /admin/upstreams         configured upstreams + modes + HEALTH (M2:
                                a down upstream is a row that says so, not a
                                row that is missing)
  GET  /admin/cp                control-plane enrollment / heartbeat (N4)
  GET  /admin/status            gate at a glance (+ `subgateways[]` when the
                                gate serves profiles — Epic K / K5)
  GET  /admin/profiles          the profiles: name, path, health, policy
                                version, source sha256 (K5 / K9b-on-B2)

AuthN/AuthZ: a DEDICATED admin credential (STRATIGATE_ADMIN_TOKEN /
STRATIGATE_ADMIN_TOKEN_FILE — file wins; comma/newline-separated for
rotation), deliberately DISTINCT from the gate's MCP credential: the gated
party must never be able to manage its own firewall, so the MCP bearer opens
none of these routes. Tokens are re-read PER REQUEST, so rotating a mounted
Secret takes effect without a restart. No admin token configured ⇒ every
admin route answers 403 (fail closed; local dev enables it explicitly).

These are fastmcp custom routes: they sit OUTSIDE RequireAuthMiddleware
(which wraps only the MCP route), hence the self-contained bearer check.

Reload semantics (§17 / D1): validate-first and atomic (a bad policy leaves
the old one in force), and CONTENT-VERSIONED — every distinct policy gets an
immutable fingerprint version; identical content dedupes; the reload is
ledgered. Sessions gate through the version pinned at their open_session for
their whole life, so a reload affects only NEW sessions ("which policy gated
this call?" is always answerable). /admin/policy/versions lists history;
/admin/sessions/{id}/repin is the operator clamp-down for in-flight sessions.
Exception, by design: redaction/vault hygiene follows the CURRENT policy —
a tightened redaction applies to everyone immediately.
"""

import hmac
import json
import os
import sys
from pathlib import Path

import yaml
from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

import enrollment
import policy as policy_mod
import router
import upstreams
from app import mcp
from current import current_engine

MAX_PAGE = 200


# --------------------------------------------------------------------------- #
# auth
# --------------------------------------------------------------------------- #

class _TokenFileUnreadable(Exception):
    """STRATIGATE_ADMIN_TOKEN_FILE is set and cannot be read."""


_said_unreadable: set[str] = set()


def _admin_tokens() -> list[str]:
    """Read the accepted admin tokens NOW (per request — rotation-friendly).

    A token file that is set and cannot be read raises _TokenFileUnreadable:
    it does not fall back to the inline token, which the file is meant to
    replace, and it is not the same thing as no token being configured.
    """
    path = os.environ.get("STRATIGATE_ADMIN_TOKEN_FILE")
    if path:
        try:
            raw = Path(path).read_text()
        except (OSError, UnicodeDecodeError) as exc:
            fault = f"{path}: {type(exc).__name__}"
            if fault not in _said_unreadable:       # once per fault, not per request
                _said_unreadable.add(fault)
                print(f"stratigate: admin token file cannot be read ({fault}: "
                      f"{exc}). /admin is refusing every request until it can.",
                      file=sys.stderr, flush=True)
            raise _TokenFileUnreadable(path) from exc
        _said_unreadable.clear()                    # readable again: say so next time
    else:
        raw = os.environ.get("STRATIGATE_ADMIN_TOKEN", "")
    parts = [p.strip() for p in raw.replace(",", "\n").splitlines()]
    return [p for p in parts if p]


def _unauthorized(request: Request) -> Response | None:
    """The admin gatekeeper; None means the request may proceed.

    Epic N: requests arriving over the local control socket set
    ``scope["stratigate_ctl_trusted"]`` and skip the bearer check — the
    socket's filesystem permissions are the auth. TCP `/admin` is unchanged.
    """
    if request.scope.get("stratigate_ctl_trusted"):
        return None
    try:
        tokens = _admin_tokens()
    except _TokenFileUnreadable:
        # Deny, and say nothing about the file: the caller has not logged in
        # (GPT's first report, L2: this read used to raise, a 500).
        return JSONResponse(
            {"error": "ADMIN_UNAVAILABLE",
             "message": "the admin credential cannot be checked right now; "
                        "see the gateway's log"},
            status_code=503)
    if not tokens:
        return JSONResponse(
            {"error": "ADMIN_DISABLED",
             "message": "no STRATIGATE_ADMIN_TOKEN[_FILE] configured"},
            status_code=403)
    header = request.headers.get("authorization", "")
    presented = header.removeprefix("Bearer ").encode() if header else b""
    matched = False
    for accepted in tokens:
        if hmac.compare_digest(presented, accepted.encode()):
            matched = True
    if not matched:
        return JSONResponse({"error": "UNAUTHORIZED"}, status_code=401)
    return None


# --------------------------------------------------------------------------- #
# policy
# --------------------------------------------------------------------------- #

def _render_pattern(p) -> dict:
    """PatternDef.render() plus STRUCTURED requires clauses per step — the
    human `describe()` strings are kept for display, the structured form
    feeds the console's flow diagram (B5), which needs a clause's
    `required_calls` to draw evidence edges. A clause that was written with
    a tag also says which (`tags`): the tools are expanded in place, and the
    console's tag view needs the name."""
    out = p.render()
    for step_def, step_out in zip(p.steps, out["steps"]):
        if step_def.requires:
            step_out["requires_detail"] = [
                detail for c in step_def.requires
                for detail in _clause_details(c)]
    return out


def _clause_details(clause, group: str | None = None) -> list[dict]:
    """One entry for each clause the diagram draws an edge for. A group
    (`any_of`, `all_of`) is given as its clauses, each saying which kind of
    group it is in; a `disqualifying_call` clause says so, and names its
    calls under `required_calls` like any other, so the edge is found the
    same way."""
    if clause.group is not None:
        kind, entries = clause.group
        return [detail for entry in entries
                for detail in _clause_details(entry, group or kind)]
    detail = clause.model_dump(exclude_defaults=True)
    if clause.disqualifying:
        detail["required_calls"] = list(clause.required_calls)
        detail["disqualifying"] = True
    if group:
        detail["group"] = group
    if clause.tag_refs:
        detail["tags"] = clause.tag_refs
    return [detail]


def _policy_view(pol) -> dict:
    return {
        # The DSL SCHEMA this policy speaks (D2) — a different axis from
        # version_id, which is the content fingerprint a session pins to.
        "version": pol.version,
        "description": pol.description,
        "tags": pol.tags,
        "classification": pol.classification.model_dump(),
        "patterns": [_render_pattern(p) for p in pol.patterns],
        "rules": {k: r.model_dump(exclude_defaults=True)
                  for k, r in pol.rules.items()},
        "loop_guard": pol.loop_guard.model_dump(),
        "adhoc_plans": pol.adhoc_plans.model_dump(),
        "approvals": {k: a.model_dump(exclude_defaults=True)
                      for k, a in pol.approvals.items()},
        "http_checks": {k: c.model_dump(exclude_defaults=True)
                        for k, c in pol.http_checks.items()},
        "wait": pol.wait.model_dump(exclude_defaults=True),
        "linkages": [l.model_dump(exclude_defaults=True) for l in pol.linkages],
        "max_executions_per_session": pol.max_executions_per_session,
        # dev-note 0006: present only when a policy uses them, so existing
        # consumers of this view see no new keys.
        **({"superflows": [f.render() for f in pol.superflows]}
           if pol.superflows else {}),
        **({"max_loop_depth": pol.max_loop_depth}
           if any(s.loop for p in pol.patterns for s in p.steps) else {}),
    }


@mcp.custom_route("/admin/policy", methods=["GET"], include_in_schema=False)
async def admin_policy(request: Request) -> Response:
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    path = policy_mod.policy_path()
    if engine is None:
        return JSONResponse({"gated": False, "source": None,
                             "message": "plain proxy — no policy configured"})
    return JSONResponse({"gated": True,
                         "version_id": engine.policy_version_id,
                         "schema_version": policy_mod.SCHEMA_VERSION,
                         "source": str(path) if path else None,
                         "policy": _policy_view(engine.policy)})


@mcp.custom_route("/admin/policy/validate", methods=["POST"],
                  include_in_schema=False)
async def admin_policy_validate(request: Request) -> Response:
    """Lint a candidate WITHOUT applying it — the UI's preflight (B2 dep)."""
    if resp := _unauthorized(request):
        return resp
    body = (await request.body()).decode()
    if request.headers.get("content-type", "").startswith("application/json"):
        import json
        try:
            body = json.loads(body).get("policy_yaml", "")
        except (ValueError, AttributeError):
            return JSONResponse(
                {"valid": False,
                 "errors": [{"code": "BAD_REQUEST",
                             "message": "JSON body must be "
                                        '{"policy_yaml": "<yaml>"}'}]},
                status_code=422)

    try:
        raw = yaml.safe_load(body)
    except yaml.YAMLError as exc:
        return JSONResponse(
            {"valid": False,
             "errors": [{"code": "YAML_PARSE", "message": str(exc)}]},
            status_code=422)
    if not isinstance(raw, dict):
        return JSONResponse(
            {"valid": False,
             "errors": [{"code": "NOT_A_POLICY",
                         "message": "body must be a YAML mapping"}]},
            status_code=422)

    # D2: migrate an older declared schema before validating, so the console
    # preflights exactly what a gate would load — including the deprecation
    # warnings, which are the operator's cue to update the file.
    try:
        migrated, deprecations = policy_mod.migrate(raw)
    except policy_mod.PolicyError as exc:
        return JSONResponse(
            {"valid": False,
             "errors": [{"code": "SCHEMA_VERSION", "message": str(exc)}]},
            status_code=422)

    try:
        candidate = policy_mod.Policy.model_validate(migrated)
    except ValidationError as exc:
        return JSONResponse(
            {"valid": False,
             "errors": [{"code": "SCHEMA", "message": str(e["msg"]),
                         "loc": ".".join(str(x) for x in e["loc"])}
                        for e in exc.errors()]},
            status_code=422)

    findings = deprecations + policy_mod.lint_policy(candidate)
    errors = [{"code": f.code, "message": f.message}
              for f in findings if f.severity == "error"]
    warnings = [{"code": f.code, "message": f.message}
                for f in findings if f.severity == "warning"]
    if errors:
        return JSONResponse({"valid": False, "errors": errors,
                             "warnings": warnings}, status_code=422)
    return JSONResponse({"valid": True, "errors": [], "warnings": warnings,
                         "schema_version": candidate.version,
                         "patterns": len(candidate.patterns),
                         "rules": len(candidate.rules)})


@mcp.custom_route("/admin/policy/reload", methods=["POST"],
                  include_in_schema=False)
async def admin_policy_reload(request: Request) -> Response:
    """Validate-then-swap from disk. Inline apply stays forbidden until the
    §17 versioning slice — disk is the only write path to a live policy."""
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    path = policy_mod.policy_path()
    if engine is None or path is None:
        return JSONResponse(
            {"error": "NOT_GATED",
             "message": "gate runs as a plain proxy; set STRATIGATE_POLICY "
                        "and restart to enable gating"},
            status_code=409)
    try:
        candidate = policy_mod.load_policy(path)   # raises before any change
    except policy_mod.PolicyError as exc:
        return JSONResponse(
            {"reloaded": False, "error": "POLICY_INVALID", "message": str(exc),
             "in_force": "previous policy retained"},
            status_code=422)
    # Content-versioned swap (§17): a new immutable version is recorded and
    # ledgered; identical content dedupes; in-flight sessions keep their pin.
    outcome = engine.set_policy(candidate, source=str(path),
                                reason="admin API reload")
    return JSONResponse({"reloaded": True, **outcome,
                         "source": str(path),
                         "patterns": len(candidate.patterns),
                         "rules": len(candidate.rules),
                         "note": ("new sessions gate through this version; "
                                  "in-flight sessions keep their pinned one"
                                  if outcome["changed"] else
                                  "identical content — version unchanged")})


@mcp.custom_route("/admin/policy/versions", methods=["GET"],
                  include_in_schema=False)
async def admin_policy_versions(request: Request) -> Response:
    """Every policy version this gate has ever run (metadata; content is
    immutable in the store). The audit answer to "which policy gated this?"."""
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    if engine is None:
        return JSONResponse({"error": "NOT_GATED"}, status_code=409)
    return JSONResponse({"current": engine.policy_version_id,
                         "versions": engine.store.fetch_policy_versions()})


@mcp.custom_route("/admin/sessions/{session_id}/repin", methods=["POST"],
                  include_in_schema=False)
async def admin_session_repin(request: Request) -> Response:
    """Operator escape hatch (§17): force an IN-FLIGHT session onto the
    CURRENT policy version — the emergency clamp-down when a tightened policy
    must not wait for old sessions to close. Never LLM-callable."""
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    if engine is None:
        return JSONResponse({"error": "NOT_GATED"}, status_code=409)
    try:
        outcome = engine.repin_session(request.path_params["session_id"])
    except Exception as exc:
        return JSONResponse({"error": "SESSION_NOT_FOUND",
                             "message": str(exc)}, status_code=404)
    return JSONResponse(outcome)


@mcp.custom_route("/admin/validators/test", methods=["POST"],
                  include_in_schema=False)
async def admin_validator_test(request: Request) -> Response:
    """B4: fire a SAMPLE call at a candidate validator so an operator can
    check wiring before putting a hook in the policy. Honors the live
    policy's outbound allowlist (a non-allowlisted endpoint is reported, not
    called), evaluates `expect` exactly like the real hook would, and touches
    no state — nothing is recorded as evidence.

    Body: {endpoint, expect: {path, equals?, contains?}, payload?}
    """
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    if engine is None:
        return JSONResponse({"error": "NOT_GATED"}, status_code=409)
    import json as _json

    from tmspl.gate import judge_reply
    from tmspl.model import Expect

    import outbound

    try:
        body = _json.loads((await request.body()).decode() or "{}")
        endpoint = body["endpoint"]
        expect = Expect.model_validate(body.get(
            "expect", {"path": "verdict", "equals": "ok"}))
    except Exception as exc:
        return JSONResponse(
            {"error": "BAD_REQUEST",
             "message": f"body must be {{endpoint, expect{{path, equals?, "
                        f"contains?}}, payload?}}: {exc}"},
            status_code=422)

    if not engine.policy.outbound.allows(endpoint):
        return JSONResponse({
            "allowlisted": False, "tested": False, "expect_met": False,
            "message": f"{endpoint!r} does not match outbound.allowlist "
                       f"{engine.policy.outbound.allowlist!r} — add it to the "
                       "policy's outbound.allowlist first",
        })

    payload = body.get("payload") or {
        "tool": "sample__tool",
        "args": {"sample": True},
        "result": {"sample": True, "note": "stratigate validator test"},
    }
    try:
        response = await outbound.post_json(
            endpoint, payload, timeout=10.0,
            allowlist_check=engine.policy.outbound.allows)
    except outbound.OutboundError as exc:
        return JSONResponse({"allowlisted": True, "tested": True,
                             "expect_met": False, "error": str(exc)})
    met, detail = judge_reply(response, expect)
    return JSONResponse({"allowlisted": True, "tested": True,
                         "response": response, "expect_met": met,
                         **({"detail": detail} if detail else {})})


# --------------------------------------------------------------------------- #
# provenance
# --------------------------------------------------------------------------- #

@mcp.custom_route("/admin/sessions", methods=["GET"], include_in_schema=False)
async def admin_sessions(request: Request) -> Response:
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    if engine is None:
        return JSONResponse({"sessions": [], "gated": False})
    include_closed = request.query_params.get("include_closed", "") in (
        "1", "true", "yes")
    return JSONResponse(
        {"sessions": engine.list_sessions(include_closed=include_closed)})


@mcp.custom_route("/admin/sessions/{session_id}", methods=["GET"],
                  include_in_schema=False)
async def admin_session_detail(request: Request) -> Response:
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    if engine is None:
        return JSONResponse({"error": "NOT_GATED"}, status_code=409)
    reply = engine.gate.session(request.path_params["session_id"])
    if not reply.ok:
        return JSONResponse({"error": "SESSION_NOT_FOUND",
                             "message": reply.error.message}, status_code=404)
    return JSONResponse(dict(reply.data))


@mcp.custom_route("/admin/ledger", methods=["GET"], include_in_schema=False)
async def admin_ledger(request: Request) -> Response:
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    if engine is None:
        return JSONResponse({"error": "NOT_GATED"}, status_code=409)
    q = request.query_params
    try:
        limit = min(int(q.get("limit", "50")), MAX_PAGE)
        offset = max(int(q.get("offset", "0")), 0)
    except ValueError:
        return JSONResponse({"error": "BAD_PAGINATION"}, status_code=422)
    filters = dict(session_id=q.get("session_id") or None,
                   execution_id=q.get("execution_id") or None,
                   tool=q.get("tool") or None,
                   verdict=q.get("verdict") or None)
    if q.get("all") in ("1", "true", "yes") and router.SUBGATEWAYS:
        # K5: the read-only FAN-IN. One store per profile is the isolation the
        # epic turns on (dev-notes/0003); this is the cross-profile audit view
        # it would otherwise cost. Each profile is queried for the page's
        # reach, rows are merged by timestamp and stamped with their profile —
        # nothing is written, nothing crosses between stores.
        def profile_engine(name, sub):
            # Root's entry carries the process gate; when it does not (a
            # test-constructed registry), root is the engine this request
            # already resolved — never a profile skipped from its own audit.
            if sub.engine is not None:
                return sub.engine
            return engine if name == "root" else None

        merged: list[dict] = []
        total = 0
        covered: list[str] = []
        for name, sub in router.SUBGATEWAYS.items():
            eng = profile_engine(name, sub)
            if eng is None:
                continue
            covered.append(name)
            rows, count = eng.store.fetch_calls(
                **filters, limit=limit + offset, offset=0)
            for row in rows:
                row["profile"] = name
            merged.extend(rows)
            total += count
        merged.sort(key=lambda r: (r.get("ts") or 0, r.get("seq") or 0))
        page = merged[offset:offset + limit]
        return JSONResponse({"calls": page, "total": total, "limit": limit,
                             "offset": offset, "merged": True,
                             "profiles": covered})
    rows, total = engine.store.fetch_calls(**filters, limit=limit,
                                           offset=offset)
    return JSONResponse({"calls": rows, "total": total,
                         "limit": limit, "offset": offset})


# --------------------------------------------------------------------------- #
# upstreams + status
# --------------------------------------------------------------------------- #

@mcp.custom_route("/admin/upstreams", methods=["GET"], include_in_schema=False)
async def admin_upstreams(request: Request) -> Response:
    """Every CONFIGURED upstream and its reachability (ROADMAP M2).

    ⚠️ This route used to list HANDLES. An upstream that was down at boot got
    no handle, so it did not read as `down` here — it was simply ABSENT, and
    an operator comparing this list against `upstreams.json` had to notice a
    missing row to discover an outage. Worse, its error did survive, in
    `UPSTREAM_STATUS`, then reachable through a `list_upstreams` MCP tool
    (since removed): the GATED AGENT could see the failure and the OPERATOR
    could not.

    So the rows come from the configured inventory now, each carrying
    `state` / `reason` / `last_ok_at` / `consecutive_failures`. An upstream
    with no handle is a row that says `down`.
    """
    if resp := _unauthorized(request):
        return resp
    return JSONResponse({
        "upstreams": upstreams.ROOT_VIEW.admin_list(),
        "health": upstreams.health_summary(),
        "probe_seconds": upstreams.probe_interval(),
    })


@mcp.custom_route("/admin/cp", methods=["GET"], include_in_schema=False)
async def admin_cp(request: Request) -> Response:
    """Epic N4 — control-plane enrollment / heartbeat connectivity.

    Read-only snapshot of whether this process is pulling from a CP, who it
    thinks it is, and what the last tick reported. Unconfigured gates answer
    ``configured: false`` rather than 404.
    """
    if resp := _unauthorized(request):
        return resp
    return JSONResponse(enrollment.status())


def _refusal_status(exc: Exception) -> tuple[str, str, int]:
    """Map an engine refusal (a JSON-encoded ToolError) to (code, msg, http)."""
    try:
        payload = json.loads(str(exc))
        code = payload.get("stratigate_refusal", "ERROR")
        msg = payload.get("message", str(exc))
    except (ValueError, AttributeError):
        code, msg = "ERROR", str(exc)
    http = {"UNKNOWN_APPROVAL": 404, "APPROVAL_DECIDED": 409,
            "APPROVAL_EXPIRED": 410, "BAD_REQUEST": 400}.get(code, 400)
    return code, msg, http


@mcp.custom_route("/admin/approvals", methods=["GET"], include_in_schema=False)
async def admin_approvals(request: Request) -> Response:
    """Epic H: the gate's pending human-approval queue (expired ones are
    swept to denied on read). Each row carries the redacted payload the
    reviewer judges."""
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    if engine is None:
        return JSONResponse({"error": "NOT_GATED"}, status_code=409)
    return JSONResponse({"pending": engine.approvals.list("pending")})


async def _decide(request: Request, decision: str) -> Response:
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    if engine is None:
        return JSONResponse({"error": "NOT_GATED"}, status_code=409)
    try:
        body = await request.json()
    except Exception:
        body = {}
    approval_id = request.path_params["approval_id"]
    try:
        outcome = engine.approvals.decide(
            approval_id, decision == "approve",
            by=(body.get("by") or "operator"),
            note=(body.get("comment") or ""))
    except KeyError:
        return JSONResponse({"error": "UNKNOWN_APPROVAL",
                             "message": f"no approval {approval_id!r}"},
                            status_code=404)
    except ValueError as exc:
        return JSONResponse({"error": "APPROVAL_DECIDED",
                             "message": str(exc)}, status_code=409)
    return JSONResponse(outcome)


@mcp.custom_route("/admin/approvals/history", methods=["GET"],
                  include_in_schema=False)
async def admin_approvals_history(request: Request) -> Response:
    """H3: decided approvals (approved/denied/expired), newest first — the
    audit surface for who decided what."""
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    if engine is None:
        return JSONResponse({"error": "NOT_GATED"}, status_code=409)
    decided = [a for a in engine.approvals.list() if a["status"] != "pending"]
    return JSONResponse({"decided": list(reversed(decided))})


@mcp.custom_route("/admin/approvals/{approval_id}/approve", methods=["POST"],
                  include_in_schema=False)
async def admin_approval_approve(request: Request) -> Response:
    """Approve a pending validation — records the satisfying verdict that
    unblocks the downstream `requires`/`gates`."""
    return await _decide(request, "approve")


@mcp.custom_route("/admin/approvals/{approval_id}/deny", methods=["POST"],
                  include_in_schema=False)
async def admin_approval_deny(request: Request) -> Response:
    """Deny a pending validation — the gated path stays closed."""
    return await _decide(request, "deny")


@mcp.custom_route("/admin/status", methods=["GET"], include_in_schema=False)
async def admin_status(request: Request) -> Response:
    if resp := _unauthorized(request):
        return resp
    engine = current_engine()
    path = policy_mod.policy_path()
    out = {
        "gated": engine is not None,
        "policy_source": str(path) if path else None,
        "upstreams": {
            "wrapped": len(upstreams.WRAPPED_UPSTREAMS),
            "passthrough": len(upstreams.PASSTHROUGH_HANDLES),
            # M2: these two are HANDLE counts, and an upstream that was down
            # at boot has no handle — so on their own they made an outage
            # look like a smaller deployment. `configured` vs `serving` is
            # the comparison that makes the missing one visible.
            **upstreams.health_summary(),
        },
    }
    store_error = ""
    if engine is not None:
        out["patterns"] = len(engine.policy.patterns)
        out["rules"] = len(engine.policy.rules)
        out["policy_version"] = engine.policy_version_id
        # M1: a wedged store is a STATUS, not a 500. This block used to raise
        # straight out of the route, and the control plane's tolerant probe
        # swallows any error into `None` — so a gate that was up and answering
        # with a broken store reported as UNREACHABLE, which is a different
        # problem with a different fix. Same guard the profiles have carried.
        try:
            engine.probe_store()
            out["active_sessions"] = len(
                engine.list_sessions(include_closed=False))
            out["pending_approvals"] = len(
                engine.approvals.list("pending"))
        except Exception as exc:
            store_error = type(exc).__name__
            out["store_error"] = store_error
    # The bytes root is actually running, so the control plane can confirm
    # a ConfigMap-chain delivery without an ack protocol (K9b-on-B2).
    out["source_sha256"] = router.source_sha256(path)
    # M1: root's SERVING axis, from the same derivation the heartbeat sends,
    # so a control plane that probes and a control plane that listens cannot
    # be told different things about the same profile.
    root_sub = router.SUBGATEWAYS.get("root")
    if root_sub is not None:
        out["state"], out["reason"] = root_sub.health(store_error=store_error)
    else:
        out["state"], out["reason"] = router.engine_health(
            engine, pull_configured=enrollment.build_client() is not None,
            store_error=store_error if engine is not None else None)
    # Epic K / K5: the scalar fields above stay ROOT's — E2/E3/E4 read them —
    # and the profiles are listed BESIDE them, never instead of them.
    if router.SUBGATEWAYS:
        out["subgateways"] = router.status()
    return JSONResponse(out)


# --------------------------------------------------------------------------- #
# K5: one profile's admin surface — /admin/profiles/{name}/…
#
# Bare /admin/* is ROOT's (B1/B2 and every shipped script keep working). The
# per-profile form binds that profile's engine for the duration of the request and
# hands off to the SAME handlers, so a profile's policy, sessions, ledger and
# approvals are read and decided exactly the way root's are — there is one
# implementation of each, and it cannot disagree with itself across profiles.
# Process-level surfaces (reload-from-disk, validate, validators/test,
# upstreams) are deliberately NOT reachable per profile.
# --------------------------------------------------------------------------- #

import re as _re

from current import bind_context_engine, unbind_context_engine

_PROFILE_ROUTES: list[tuple[str, "_re.Pattern[str]", object]] = []


def _profile_route(method: str, pattern: str, handler) -> None:
    _PROFILE_ROUTES.append((method, _re.compile("^" + pattern + "$"), handler))


@mcp.custom_route("/admin/profiles/{name}/{rest:path}",
                  methods=["GET", "POST"], include_in_schema=False)
async def admin_profile_surface(request: Request) -> Response:
    if resp := _unauthorized(request):
        return resp
    name = request.path_params["name"]
    rest = request.path_params["rest"].strip("/")
    sub = router.SUBGATEWAYS.get(name)
    if sub is None:
        if name == "root" and not router.SUBGATEWAYS:
            # An unconfigured gate: root IS the process. Status is not a
            # _PROFILE_ROUTES entry (profiles serve it from Subgateway.status), so
            # answer it here — Epic N / sgctl profile status root.
            if rest == "status":
                return JSONResponse(_root_alone_status())
            if rest == "upstreams":
                return JSONResponse(_profile_upstreams(
                    "root", upstreams.ROOT_VIEW))
            return await _dispatch_profile(request, rest, engine=current_engine())
        return JSONResponse({"error": "UNKNOWN_SUBGATEWAY",
                             "message": "no such profile on this gateway"},
                            status_code=404)
    if not sub.healthy:
        return JSONResponse({"error": "SUBGATEWAY_UNAVAILABLE",
                             "detail": sub.error}, status_code=503)
    if rest == "status":
        return JSONResponse(sub.status())
    if rest == "upstreams":
        view = (sub.gate.view if sub.gate and sub.gate.view is not None
                else upstreams.ROOT_VIEW)
        return JSONResponse(_profile_upstreams(name, view))
    return await _dispatch_profile(request, rest, engine=sub.engine)


def _profile_upstreams(profile: str, view) -> dict:
    """Epic N3 — profile's UpstreamView, not the process-wide pool list."""
    report = view.admin_report()
    report["profile"] = profile
    return report


def _root_alone_status() -> dict:
    """Status shape for the single-gate (no SUBGATEWAYS) root profile.

    Mirrors ``Subgateway.status()`` fields the console / sgctl expect, so
    ``GET /admin/profiles/root/status`` works whether or not profiles are
    configured.
    """
    engine = current_engine()
    path = policy_mod.policy_path()
    out: dict = {
        "name": "root",
        "path": "/",
        "healthy": True,
        "gated": engine is not None,
        "policy_version": engine.policy_version_id if engine else None,
        "policy_source": str(path) if path else None,
        "source_sha256": router.source_sha256(path),
        "inherits_root_policy": False,
        "credential_scoped": False,
        "store": (engine.store.path if engine and engine.store else None),
        "error": None,
        "reload_error": None,
    }
    store_error = ""
    if engine is not None:
        try:
            engine.probe_store()
            out["active_sessions"] = len(
                engine.list_sessions(include_closed=False))
            out["pending_approvals"] = len(
                engine.approvals.list("pending"))
        except Exception as exc:
            store_error = type(exc).__name__
            out["store_error"] = store_error
    out["state"], out["reason"] = router.engine_health(
        engine, pull_configured=enrollment.build_client() is not None,
        store_error=store_error if engine is not None else None)
    return out


async def _dispatch_profile(request: Request, rest: str, *, engine) -> Response:
    for method, pattern, handler in _PROFILE_ROUTES:
        if method != request.method:
            continue
        m = pattern.match(rest)
        if not m:
            continue
        scope = dict(request.scope)
        scope["path_params"] = {**request.path_params, **m.groupdict()}
        inner = Request(scope, request.receive)
        token = bind_context_engine(engine)
        try:
            return await handler(inner)
        finally:
            unbind_context_engine(token)
    return JSONResponse({"error": "NOT_FOUND",
                         "message": f"/admin/profiles/{{name}}/{rest} is not "
                                    "a per-profile surface"}, status_code=404)


_profile_route("GET", r"policy", admin_policy)
_profile_route("GET", r"policy/versions", admin_policy_versions)
_profile_route("GET", r"sessions", admin_sessions)
_profile_route("GET", r"sessions/(?P<session_id>[^/]+)", admin_session_detail)
_profile_route("POST", r"sessions/(?P<session_id>[^/]+)/repin",
            admin_session_repin)
_profile_route("GET", r"ledger", admin_ledger)
_profile_route("GET", r"approvals", admin_approvals)
_profile_route("GET", r"approvals/history", admin_approvals_history)
_profile_route("POST", r"approvals/(?P<approval_id>[^/]+)/approve",
            admin_approval_approve)
_profile_route("POST", r"approvals/(?P<approval_id>[^/]+)/deny",
            admin_approval_deny)


@mcp.custom_route("/admin/profiles", methods=["GET"], include_in_schema=False)
async def admin_profiles(request: Request) -> Response:
    """Every profile this process serves, root included — K5's canonical list.

    An unconfigured gate answers with root alone rather than 404: "this
    gateway has one profile" is a true statement, and the control plane's
    per-profile convergence view should not need to special-case it.
    """
    if resp := _unauthorized(request):
        return resp
    if router.SUBGATEWAYS:
        return JSONResponse({"profiles": router.status()})
    engine = current_engine()
    path = policy_mod.policy_path()
    return JSONResponse({"profiles": [{
        "name": "root", "path": "/", "healthy": True,
        "gated": engine is not None,
        "policy_version": engine.policy_version_id if engine else None,
        "policy_source": str(path) if path else None,
        "source_sha256": router.source_sha256(path),
        "inherits_root_policy": False,
        "store": engine.store.path if engine and engine.store else None,
        "error": None,
    }]})
