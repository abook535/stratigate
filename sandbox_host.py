"""DISABLED 2026-12-09. Everything below the next block is commented out.

The sandbox worker is only used by the control plane (the console's policy
playground), which is not part of the first release. It is switched off
because of finding 2 in dev-notes/security-review-2026-12-08.md: a sandbox
makes real outside requests for whatever policy it is given, and can reach
the worker's real upstreams. Fix that before uncommenting. `sandbox.py`
(in-process sandboxes, for tests and CI) is unaffected.

What follows is the module's original description.

The sandbox worker (ROADMAP Epic F / F2): hosts many ephemeral sandbox
gates in ONE process, behind one HTTP server.

    uvicorn sandbox_host:app --port 8095

Runs on the gate image (it needs the engine code), deployed as its own small
Deployment so sandbox load never mixes with control-plane API traffic — the
"dedicated sandbox-worker" option from the Epic F open decisions. The control
plane calls this API; nothing here is publicly routable (ClusterIP only).

Endpoints (bearer: STRATIGATE_SANDBOX_TOKEN, required):
  POST   /sandboxes                {policy_yaml, ttl_seconds?}
         -> {id, mcp_path, credential, expires_at, policy_version}
  GET    /sandboxes                list live sandboxes
  DELETE /sandboxes/{id}           immediate teardown
  POST   /sandboxes/{id}/call      {tool, args?} — drive one tool through the
         gate IN PROCESS (the console playground's fire button; no MCP
         client needed in the browser)
  GET    /sandboxes/{id}/ledger    the sandbox's provenance ledger
  GET    /healthz

Each sandbox's real MCP endpoint mounts at /sandboxes/{id}/mcp (its own
bearer credential, returned once at create). TTL eviction runs in-loop; caps
via STRATIGATE_SANDBOX_MAX (default 20) and STRATIGATE_SANDBOX_MAX_TTL
(default 3600s).
"""

raise RuntimeError(
    "sandbox_host is disabled: see the note at the top of sandbox_host.py")

# import asyncio
# import hmac
# import json
# import os
# import time
#
# from starlette.applications import Starlette
# from starlette.requests import Request
# from starlette.responses import JSONResponse, Response
# from starlette.routing import Mount, Route
#
# from fastmcp import Client
# from policy import PolicyError
# from sandbox import Sandbox, create_sandbox
#
# MAX_SANDBOXES = int(os.environ.get("STRATIGATE_SANDBOX_MAX", "20"))
# MAX_TTL = float(os.environ.get("STRATIGATE_SANDBOX_MAX_TTL", "3600"))
# DEFAULT_TTL = float(os.environ.get("STRATIGATE_SANDBOX_DEFAULT_TTL", "900"))
#
# _sandboxes: dict[str, dict] = {}    # id -> {sandbox, expires_at, mount, app}
#
#
# def _token() -> str:
#     token = os.environ.get("STRATIGATE_SANDBOX_TOKEN", "")
#     if not token:
#         raise RuntimeError("STRATIGATE_SANDBOX_TOKEN is required — the "
#                            "sandbox host never runs open")
#     return token
#
#
# def _unauthorized(request: Request) -> Response | None:
#     presented = request.headers.get("authorization", "").removeprefix("Bearer ")
#     if not hmac.compare_digest(presented.encode(), _token().encode()):
#         return JSONResponse({"error": "UNAUTHORIZED"}, status_code=401)
#     return None
#
#
# def _entry_out(entry: dict) -> dict:
#     sb: Sandbox = entry["sandbox"]
#     return {"id": sb.id, "mcp_path": f"/sandboxes/{sb.id}/mcp",
#             "policy_version": sb.policy_version,
#             "expires_at": entry["expires_at"],
#             "ttl_remaining": max(0, round(entry["expires_at"] - time.time()))}
#
#
# async def _run_sub_app(entry: dict) -> None:
#     """Own a sandbox sub-app's lifespan in ONE task: anyio task groups inside
#     the MCP session manager must be entered and exited by the same task."""
#     sub_app = entry["app"]
#     async with sub_app.router.lifespan_context(sub_app):
#         entry["ready"].set()
#         await entry["stop"].wait()
#
#
# async def _evict(sandbox_id: str) -> None:
#     entry = _sandboxes.pop(sandbox_id, None)
#     if entry is None:
#         return
#     entry["stop"].set()
#     try:
#         await asyncio.wait_for(entry["task"], timeout=5)
#     except (asyncio.TimeoutError, Exception):
#         entry["task"].cancel()
#     if entry["mount"] in app.router.routes:
#         app.router.routes.remove(entry["mount"])
#     entry["sandbox"].close()
#
#
# async def _sweep_expired() -> list[str]:
#     now = time.time()
#     expired = [s for s, e in _sandboxes.items() if e["expires_at"] <= now]
#     for sid in expired:
#         await _evict(sid)
#     return expired
#
#
# async def _reaper() -> None:
#     while True:
#         await asyncio.sleep(5)
#         await _sweep_expired()
#
#
# # --------------------------------------------------------------------------- #
# # handlers
# # --------------------------------------------------------------------------- #
#
# async def create(request: Request) -> Response:
#     if resp := _unauthorized(request):
#         return resp
#     if len(_sandboxes) >= MAX_SANDBOXES:
#         return JSONResponse(
#             {"error": "SANDBOX_LIMIT",
#              "message": f"host is at its cap of {MAX_SANDBOXES} sandboxes"},
#             status_code=429)
#     try:
#         body = json.loads((await request.body()).decode() or "{}")
#         policy_yaml = body["policy_yaml"]
#     except (ValueError, KeyError):
#         return JSONResponse({"error": "BAD_REQUEST",
#                              "message": "body must be {policy_yaml, ttl_seconds?}"},
#                             status_code=422)
#     ttl = min(float(body.get("ttl_seconds") or DEFAULT_TTL), MAX_TTL)
#     try:
#         sb = create_sandbox(policy_yaml, with_credential=True)
#     except (PolicyError, Exception) as exc:
#         return JSONResponse({"error": "POLICY_INVALID", "message": str(exc)},
#                             status_code=422)
#
#     sub_app = sb.mcp.http_app(path="/mcp", transport="http")
#     mount = Mount(f"/sandboxes/{sb.id}", app=sub_app)
#     entry = {"sandbox": sb, "expires_at": time.time() + ttl, "mount": mount,
#              "app": sub_app, "stop": asyncio.Event(),
#              "ready": asyncio.Event()}
#     entry["task"] = asyncio.create_task(_run_sub_app(entry))
#     await asyncio.wait_for(entry["ready"].wait(), timeout=10)
#     # APPEND: the host's own /sandboxes/{id}/call|ledger routes must match
#     # first; only unmatched paths (…/mcp) fall through to the mount.
#     app.router.routes.append(mount)
#     _sandboxes[sb.id] = entry
#     out = _entry_out(entry)
#     out["credential"] = sb.credential       # shown exactly once
#     return JSONResponse(out, status_code=201)
#
#
# async def list_sandboxes(request: Request) -> Response:
#     if resp := _unauthorized(request):
#         return resp
#     return JSONResponse({"sandboxes": [_entry_out(e)
#                                        for e in _sandboxes.values()],
#                          "cap": MAX_SANDBOXES})
#
#
# async def delete(request: Request) -> Response:
#     if resp := _unauthorized(request):
#         return resp
#     sid = request.path_params["sandbox_id"]
#     if sid not in _sandboxes:
#         return JSONResponse({"error": "NOT_FOUND"}, status_code=404)
#     await _evict(sid)
#     return JSONResponse({"deleted": sid})
#
#
# async def call_tool(request: Request) -> Response:
#     """Drive one tool through the sandbox's own gate, in process — the
#     playground's fire button. Refusals come back as structured JSON, not
#     exceptions, so the UI can render the coaching."""
#     if resp := _unauthorized(request):
#         return resp
#     sid = request.path_params["sandbox_id"]
#     entry = _sandboxes.get(sid)
#     if entry is None:
#         return JSONResponse({"error": "NOT_FOUND"}, status_code=404)
#     try:
#         body = json.loads((await request.body()).decode() or "{}")
#         tool = body["tool"]
#     except (ValueError, KeyError):
#         return JSONResponse({"error": "BAD_REQUEST",
#                              "message": "body must be {tool, args?}"},
#                             status_code=422)
#     sb: Sandbox = entry["sandbox"]
#     try:
#         async with Client(sb.mcp) as client:
#             result = await client.call_tool(tool, body.get("args") or {})
#         payload = [c.model_dump() for c in result.content]
#         return JSONResponse({"ok": True, "content": payload})
#     except Exception as exc:
#         return JSONResponse({"ok": False, "refusal": str(exc)})
#
#
# async def ledger(request: Request) -> Response:
#     if resp := _unauthorized(request):
#         return resp
#     sid = request.path_params["sandbox_id"]
#     entry = _sandboxes.get(sid)
#     if entry is None:
#         return JSONResponse({"error": "NOT_FOUND"}, status_code=404)
#     sb: Sandbox = entry["sandbox"]
#     rows, total = sb.store.fetch_calls(limit=500)
#     return JSONResponse({"calls": rows, "total": total})
#
#
# async def healthz(request: Request) -> Response:
#     return JSONResponse({"status": "ok", "sandboxes": len(_sandboxes),
#                          "cap": MAX_SANDBOXES})
#
#
# async def _lifespan(app):
#     task = asyncio.create_task(_reaper())
#     try:
#         yield
#     finally:
#         task.cancel()
#         for sid in list(_sandboxes):
#             await _evict(sid)
#
#
# from contextlib import asynccontextmanager  # noqa: E402
#
# app = Starlette(routes=[
#     Route("/healthz", healthz, methods=["GET"]),
#     Route("/sandboxes", create, methods=["POST"]),
#     Route("/sandboxes", list_sandboxes, methods=["GET"]),
#     Route("/sandboxes/{sandbox_id}", delete, methods=["DELETE"]),
#     Route("/sandboxes/{sandbox_id}/call", call_tool, methods=["POST"]),
#     Route("/sandboxes/{sandbox_id}/ledger", ledger, methods=["GET"]),
# ], lifespan=asynccontextmanager(_lifespan))
