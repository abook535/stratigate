"""Making the outside calls a policy asks for.

TMSPL decides WHEN an outside call is owed and builds its arguments; it never
makes one. Each comes back to the gateway as a due call, on the reply to a
session call (`reply.due`), on a begun tool call (`begun.due`) or on a finished
one (`result.due`). This module makes them and reports how each went:

    mcp        a tool on one of this gateway's upstreams, called directly
               (it is the gateway's own call, not the model's: not gated)
    http       a request, through outbound.py
    approval   not a call: a request to put to a person. It goes on the
               host's approvals queue and is decided through the admin API.

A due call with `check` set is an `http_check`: the reply goes back to TMSPL,
which judges it against the policy and returns the verdict.

Best-effort by default. A linkage the policy marks `on_error: fail` raises a
ToolError when it does not succeed; what caused it is already recorded and is
not undone.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from fastmcp.exceptions import ToolError
from tmspl.gate import failed, succeeded, unknown

import outbound
from mcpresult import serialize_result


async def _call_mcp(name: str, arguments: dict) -> Any:
    """Call an upstream MCP tool directly (NOT through the gate)."""
    import upstreams
    upstream, sep, tool = name.partition("__")
    if sep:
        handle = next((h for h in upstreams.dispatcher_handles()
                       if h.name == upstream), None)
        tool_name = tool
    else:  # bare tool name: accept only if it is unique across upstreams
        tool_name = name
        cands = [h for h in upstreams.dispatcher_handles()
                 if any(t.name == name for t in h.tools)]
        handle = cands[0] if len(cands) == 1 else None
    if handle is None:
        raise RuntimeError(
            f"no configured/reachable upstream provides MCP tool {name!r}")
    async with handle.client:
        result = await handle.client.call_tool(tool_name, arguments)
    return serialize_result(result)


async def deliver_due(host: Any, due: list | None) -> list[dict]:
    """Make every due call and report it. Returns the verdicts of any
    http checks among them, for the caller to show beside the result."""
    verdicts: list[dict] = []
    hard: tuple[Any, str] | None = None
    for call in due or []:
        if call.kind == "approval":
            host.approvals.add(call)
            continue
        report = host.gate.report_check if call.check else host.gate.report_linkage
        if call.undeliverable:
            # Already recorded as failed by TMSPL; nothing to make or report.
            outcome, error = None, call.undeliverable
        else:
            try:
                if call.kind == "mcp":
                    result = await _call_mcp(call.tool, dict(call.arguments))
                else:
                    result = await outbound.request(
                        {**call.http, "id": call.id}, dict(call.arguments))
                outcome, error = succeeded(result), None
            except Exception as exc:  # noqa: BLE001: best-effort by default
                error = str(exc) or type(exc).__name__
                outcome = failed(error)
            except BaseException as exc:
                try:
                    report(call.id, unknown(f"interrupted: {type(exc).__name__}"))
                except Exception:  # noqa: BLE001
                    pass
                raise
        if outcome is not None:
            try:
                verdict = report(call.id, outcome)
            except Exception as exc:  # noqa: BLE001
                # The call was made; only the record of it is missing.
                print(f"[stratigate] could not record {call.linkage!r}: {exc}",
                      file=sys.stderr, flush=True)
                verdict = None
            if call.check and isinstance(verdict, dict):
                verdicts.append(verdict)
        if error is not None and not call.check:
            if call.on_error == "fail" and hard is None:
                hard = (call, error)
            else:
                print(f"[stratigate] linkage {call.linkage!r} (on "
                      f"{call.trigger}) failed: {error}",
                      file=sys.stderr, flush=True)
    if hard is not None:
        call, error = hard
        # What the receiver answered can be in `error`. The model is told the
        # call failed; what came back goes to the log and the record.
        print(f"[stratigate] linkage {call.linkage!r} (on {call.trigger}) "
              f"failed, and its policy says to stop: {error}",
              file=sys.stderr, flush=True)
        raise ToolError(json.dumps({
            "stratigate_linkage_error": call.linkage,
            "on": call.trigger, "target": call.describe(),
            "message": "the linked call did not succeed; what it answered "
                       "is in the gateway's log and call record",
        }, default=str))
    return verdicts
