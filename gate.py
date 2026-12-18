"""Gate enforcement at the proxy boundary.

Wires the engine (engine.py) into both paths a tool call can take through
stratigate:

  * ADVERTISED (mounted-proxy) path — GateTransform decorates every gated
    upstream tool's advertised schema with required `execution_id` and
    `reason` args and hides blocked tools; GateMiddleware enforces the gate
    on each call, strips the gate args, forwards upstream, and records the
    call + response in the ledger before returning.

  * LAZY (dispatcher) path — dispatcher.py calls gated_upstream_call() /
    gate_decorate_schema() so wrapped tools behave identically.

If no policy file is configured (see policy.policy_path), no engine is
created and stratigate behaves as a plain proxy — the transform and
middleware are no-ops.
"""

from __future__ import annotations

import callers
import copy
import json
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Sequence

from fastmcp.exceptions import PromptError, ResourceError, ToolError
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.server.transforms import Transform
from fastmcp.tools import Tool

import linkage
import profiles
import surface
import upstreams
from tmspl.gate import CallContext, failed, not_run, succeeded, unknown
from tmspl.refusals import recovery_for

from current import current_engine
from gwrefusals import GATEWAY_REFUSALS
from mcpresult import serialize_result
from inject import (InjectedArg, InjectionConfig, decorate_description,
                    decorate_param_schema)

# The session reference a gated call carries, inside its arguments. The
# gateway takes both out before the tool is run; neither is ever sent upstream.
EXEC_ARG = "execution_id"
REASON_ARG = "reason"


def refuse(code: str, message: str, **extra: Any) -> ToolError:
    """A refusal the GATEWAY itself makes, in the same shape as the policy
    engine's."""
    payload: dict[str, Any] = {"stratigate_refusal": code, "message": message}
    payload.update({k: v for k, v in extra.items() if v is not None})
    own = GATEWAY_REFUSALS.get(code)
    recovery = own.recovery if own is not None else recovery_for(code)
    if recovery and "recovery" not in payload:
        payload["recovery"] = recovery
    return ToolError(json.dumps(payload, default=str))


GATE_CONFIG = InjectionConfig(
    tool_description_suffix=(
        "\n\n[stratigate] GATED: callable only inside an active execution. "
        f"Pass {EXEC_ARG} (from execute_pattern/submit_plan) and {REASON_ARG} "
        "(why this call serves the current intent) with every call. "
        "Start with get_policy() if you have no execution yet."
    ),
    injected_args=[
        InjectedArg(
            name=EXEC_ARG, type="string", required=True,
            description="stratigate execution id this call belongs to "
                        "(from execute_pattern / submit_plan).",
        ),
        InjectedArg(
            name=REASON_ARG, type="string", required=True,
            description="Why this call serves the execution's intent — "
                        "recorded in the provenance ledger.",
        ),
    ],
)


def gate_decorate_schema(description: str | None, schema: dict | None) -> tuple[str, dict]:
    """Apply the gate decoration to a (description, input-schema) pair."""
    return (decorate_description(description, GATE_CONFIG),
            decorate_param_schema(schema, GATE_CONFIG))


def hide_schema_params(schema: dict | None, hidden: set[str]) -> dict:
    """Remove concealed params from an advertised input schema (properties
    AND required) — the LLM never learns these arguments exist."""
    out = copy.deepcopy(schema or {})
    properties = out.get("properties") or {}
    out["properties"] = {k: v for k, v in properties.items() if k not in hidden}
    if "required" in out:
        out["required"] = [r for r in out["required"] if r not in hidden]
    return out


def apply_tool_instructions(canonical: str, description: str | None) -> str | None:
    """Wrap a description in the CURRENT policy's `instructions` pre/post for
    this tool (§17: the advertised surface tracks the latest policy). No
    engine or no matching entry => returned untouched."""
    engine = current_engine()
    return engine.policy.describe_tool(canonical, description) if engine else description


def prepare_gated_schema(canonical: str, description: str | None,
                         schema: dict | None) -> tuple[str, dict]:
    """Full advertised-schema treatment for one gated tool: hide vault-managed
    params, write in what the policy asks of the arguments (an allowed list
    as `enum`, a bound as `maximum`, a required argument, the rest as a
    sentence), then inject the gate args."""
    engine = current_engine()
    if engine:
        schema = engine.shown_schema(canonical, schema)
    return gate_decorate_schema(description, schema)


def _out_of_profile_error(tool: str) -> ToolError:
    if upstreams.dispatcher_blocked(tool):
        return refuse(
            "UPSTREAM_DISPATCHER_BLOCKED",
            f"{tool} is an upstream's own dispatcher: it runs whichever "
            "operation its arguments name, which the policy cannot see",
            hint="it is switched off for this gateway; use the tools that "
                 "are listed",
        )
    return refuse(
        "TOOL_NOT_IN_PROFILE",
        f"{tool} is not part of the tool surface this connection was "
        "configured with",
        hint="this is fixed by how the client connected and cannot be changed "
             "from here; reconnect on the endpoint that carries this tool",
    )


class GateTransform(Transform):
    """Advertised-tool decoration: mark gated tools; blocked tools stay
    advertised untouched by default (attempted calls are refused AND
    ledgered — useful provenance) or vanish when hide_blocked is set."""

    async def list_tools(self, tools: Sequence[Tool]) -> Sequence[Tool]:
        engine = current_engine()
        out: list[Tool] = []
        for tool in tools:
            canonical = profiles.canonical_name(tool.name)
            # A tool of an upstream this connection's surface does not cover
            # is not one of the gateway's own tools, whatever its name maps to.
            if canonical is None and profiles.stray_upstream_tool(tool.name):
                continue
            # Profiles carve the advertised surface even in plain-proxy mode,
            # so they do not depend on a policy being loaded.
            if not profiles.profile_allows(canonical):
                continue
            if engine is None or canonical is None:
                out.append(tool)
                continue
            cls = engine.classify(canonical)
            if engine.hidden(canonical):
                continue
            # Blocked tools stay otherwise as-is (refused at call time), but
            # still carry instructions — e.g. "use X instead".
            description = apply_tool_instructions(canonical, tool.description)
            parameters = tool.parameters
            if cls == "gated":
                description, parameters = prepare_gated_schema(
                    canonical, description, parameters)
            if description != tool.description or parameters is not tool.parameters:
                tool = tool.model_copy(update={
                    "description": description, "parameters": parameters})
            out.append(tool)
        return out


def _refusal_error(refusal) -> ToolError:
    """A refusal from the policy engine, as the MCP error the model is shown."""
    return ToolError(json.dumps(refusal.as_payload(), default=str))


def _unknown_tool(name: str) -> ToolError:
    return ToolError(f"Unknown tool {name!r}.")


def _is_error(result: Any) -> bool:
    """An MCP result that says the tool failed. A failing upstream reached
    through a mounted proxy does not raise: it hands back an ordinary result
    with this flag set."""
    return bool(getattr(result, "is_error", False)
                or getattr(result, "isError", False))


def _error_text(result: Any) -> str:
    texts = [t for t in (getattr(b, "text", None)
                         for b in (getattr(result, "content", None) or []))
             if t]
    return "\n".join(texts) or "the tool reported an error"


def _brief(exc: BaseException) -> str:
    return type(exc.__cause__ or exc).__name__


def outcome_of_error(exc: Exception) -> Any:
    """What an exception from an upstream call says about whether it ran.

      failed    the upstream ANSWERED, and the answer was an error
      not_run   the call was never sent: the upstream could not be reached
      unknown   anything else: it was sent, and no answer came back (a
                timeout, a dropped connection, an upstream that died)

    The difference matters most for an approved call. A failed or unsent
    one may be triggered again; an unknown one may have gone through, so
    it must not be (security review, finding 19). When in doubt it is
    unknown.

    A ToolError raised with no cause is the client reporting the upstream's
    own error result. One raised FROM another exception is the MCP server
    wrapping whatever went wrong while the proxy was making the call, so it
    is judged by its cause.
    """
    text = str(exc) or type(exc).__name__
    if upstreams.never_sent(exc):
        return not_run(text)
    if isinstance(exc, ToolError) and exc.__cause__ is None:
        return failed(text)
    return unknown(text)


@dataclass
class Ran:
    """How one upstream call went through the gate."""
    done: Any                 # tmspl CallResult
    raw: Any = None           # what the upstream handed back, when it was run
    status: dict | None = None    # progress, with any check verdicts added


async def run_upstream_call(canonical: str, args: dict | None,
                            invoke: Callable[[dict], Awaitable[Any]]) -> Ran:
    """THE call path. Both ways a model can reach an upstream tool (calling a
    listed tool, or `call_tool`) come here, and nothing else decides whether
    the tool may run.

    `invoke(arguments)` runs the real tool and returns what it handed back;
    it may raise. The session reference (`execution_id`, `reason`) is taken
    out of the arguments here and never sent past the gateway.
    """
    host = current_engine()
    tool_args = dict(args or {})
    context = CallContext(tool_args.pop(EXEC_ARG, None),
                          tool_args.pop(REASON_ARG, None))
    gate = host.gate
    # a call inside another caller's execution is refused before the engine
    # is asked anything, and so leaves no mark on that session
    callers.require_owner(host, execution_id=context.execution_id)
    host.sync_tools()           # the gate judges names against what exists now
    begun = gate.begin_call(canonical, tool_args, context)
    if begun.refusal is not None:
        if begun.refusal.code == "TOOL_BLOCKED" and host.hidden(canonical):
            # Recorded as a blocked attempt, and answered as if the tool
            # did not exist: a hidden tool is not disclosed by its refusal.
            raise _unknown_tool(canonical)
        raise _refusal_error(begun.refusal)
    try:
        await linkage.deliver_due(host, begun.due)
    except BaseException as exc:
        if begun.answer is None:
            gate.abort_call(begun, f"an outside call could not be made: {exc}")
        raise
    if begun.answer is not None:
        return Ran(begun.answer, status=begun.answer.status)

    start = time.perf_counter()
    try:
        raw = await invoke(begun.arguments)
    except Exception as exc:
        outcome = outcome_of_error(exc)
        done = await gate.finish_call(begun, outcome,
                                      (time.perf_counter() - start) * 1000)
        if outcome.kind == "unknown":
            # The model is told what is and is not known, so it does not
            # read this as an ordinary failure and simply try again.
            raise ToolError(
                f"OUTCOME_UNKNOWN: {canonical} was sent and no answer came "
                f"back ({_brief(exc)}). It may have run. It is recorded as "
                "unknown and is not given back: look at what it would have "
                "changed before you decide what to do, and do not assume it "
                "failed.") from exc
        _raise_as_the_model_may_see_it(done, outcome.error, exc)
        raise
    except BaseException as exc:      # cancelled: nobody knows if it ran
        gate.settle_open_call(begun.id,
                              unknown(f"interrupted: {type(exc).__name__}"))
        raise
    duration = (time.perf_counter() - start) * 1000
    outcome = (failed(_error_text(raw)) if _is_error(raw)
               else succeeded(serialize_result(raw)))
    done = await gate.finish_call(begun, outcome, duration)
    if done.refusal is not None:
        raise _refusal_error(done.refusal)
    if not outcome.ok:
        _raise_as_the_model_may_see_it(done, outcome.error)
    status = done.status
    verdicts = await linkage.deliver_due(host, done.due)
    if verdicts and isinstance(status, dict):
        # The model is told which check ran and whether it passed. A verdict's
        # `detail` can quote the checker's reply, and the reply to a call the
        # gateway made itself is not the model's to read: it stays in the
        # record, for the operator.
        status = {**status, "validations": [
            {k: v for k, v in verdict.items() if k != "detail"}
            for verdict in verdicts]}
    return Ran(done, raw, status)


def _raise_as_the_model_may_see_it(done: Any, said: str | None,
                                   cause: BaseException | None = None) -> None:
    """An upstream's error text is its own words, and may repeat what it was
    sent: an argument the policy injected, a value the model knows only by a
    stand-in. The engine hands back the text with those cut out (or withheld
    altogether, by the rule's `hide_errors`). When that differs from what the
    upstream said, or the policy hides anything about the tool, the model is
    given the engine's text and nothing else the upstream handed back.
    (Security review 2026-12-08, finding 7.)"""
    shown = getattr(done, "error", None)
    if shown is None or getattr(done, "refusal", None) is not None:
        return
    if shown != said or getattr(done, "hides", False):
        raise ToolError(shown) from None


STATUS_TAG = "[stratigate] "


def respond(ran: Ran) -> Any:
    """What the model is given for one upstream call. ONE shape, whichever way
    the tool was reached.

    The upstream's result is handed on as the upstream gave it: same content
    blocks, same structured content. The gateway does not re-wrap it. Two
    things only are ever done to it:

      * when the policy hides anything about a gated tool (part of its
        result, an argument), the result is rebuilt from what the model may
        see, whether or not this particular result had anything to hide;
      * for a gated call, one text block is ADDED after the tool's own:
        "[stratigate] {status}", so the model sees where it stands.
    """
    from fastmcp.tools.tool import ToolResult

    raw, done = ran.raw, ran.done
    if raw is None:                       # answered without running the tool
        result = ToolResult(
            content=None,
            structured_content=(done.result if isinstance(done.result, dict)
                                else {"result": done.result}))
    elif (done.classification == "gated" and not _is_error(raw)
          and (getattr(done, "hides", False)
               or done.result != serialize_result(raw))):
        # The policy hides something about this tool: the reply is built
        # from what the model may see, ALWAYS, and none of the upstream's
        # own content blocks is passed on. Hiding works on the data; a text
        # block beside it can say more than the data does, and nothing has
        # looked at it (finding 7).
        visible = done.result
        result = ToolResult(
            content=None,
            structured_content=(visible if isinstance(visible, dict)
                                else {"result": visible}))
    elif isinstance(raw, ToolResult):
        result = raw                      # a mounted upstream's own result
    else:                                 # a client result: same parts, as is
        result = ToolResult(
            content=list(getattr(raw, "content", None) or []),
            structured_content=getattr(raw, "structured_content", None))
    if done.classification == "gated" and ran.status and not _is_error(raw):
        from mcp.types import TextContent
        result.content = list(result.content or []) + [
            TextContent(type="text",
                        text=STATUS_TAG + json.dumps(ran.status, default=str))]
    return result


class GateMiddleware(Middleware):
    """Call-time enforcement for the advertised (mounted-proxy) path."""

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        host = current_engine()
        name = context.message.name
        canonical = profiles.canonical_name(name)
        if canonical is None:
            # "Not an upstream tool of this connection" is not the same as
            # "one of the gateway's own tools". An upstream can still be
            # mounted on this app after the profile's surface stopped covering
            # it (its policy was edited); its tools then have no canonical
            # name here, and must be refused, not forwarded as if local.
            stray = profiles.stray_upstream_tool(name)
            if stray is not None:
                raise _out_of_profile_error(stray)
        # Enforced before classification (and before the no-policy shortcut):
        # a profile is about which surface this CONNECTION reaches, which is
        # independent of whether a policy is loaded or how the tool is classed.
        if not profiles.profile_allows(canonical):
            raise _out_of_profile_error(canonical or name)
        if host is None:
            return await call_next(context)
        if canonical is None:  # stratigate's own control-plane / local tools
            return await call_next(context)

        async def invoke(arguments: dict) -> Any:
            message = context.message.model_copy(update={"arguments": arguments})
            return await call_next(context.copy(message=message))

        return respond(await run_upstream_call(
            canonical, context.message.arguments, invoke))

    # ---- resources and prompts: not served ---------------------------------
    #
    # A mounted upstream is a whole MCP server, and MCP has more than tools:
    # resources (data a client reads by address, some by a template it fills
    # in) and prompts. The policy language is about tools, so none of these
    # was classified, held to a profile, or recorded; a client could read an
    # upstream's resources under a policy that blocked every one of its tools
    # (security review 2026-12-08, GPT's unconfirmed item; reproduced
    # 2026-12-10). The gateway has no resources or prompts of its own, so the
    # answer is the same on every connection: there are none.

    async def on_list_resources(self, context: MiddlewareContext, call_next):
        return []

    async def on_list_resource_templates(self, context: MiddlewareContext,
                                         call_next):
        return []

    async def on_list_prompts(self, context: MiddlewareContext, call_next):
        return []

    async def on_read_resource(self, context: MiddlewareContext, call_next):
        raise ResourceError(NOT_SERVED.format(what="resources"))

    async def on_get_prompt(self, context: MiddlewareContext, call_next):
        raise PromptError(NOT_SERVED.format(what="prompts"))


NOT_SERVED = ("this gateway does not serve {what}. Only an upstream's tools "
              "are reachable through it, under the policy")


async def gated_upstream_call(handle: Any, tool: Any, qname: str,
                              args: dict | None) -> Any:
    """The entry for a tool reached through `call_tool`. Same call path and
    same answer as a listed tool; only how the real tool is reached differs.
    """
    # Backstop for the lazy path: dispatcher.call_tool already checks the
    # profile, but EVERY lazy call funnels through here, so it is enforced at
    # the choke point too rather than only at the edge.
    if not profiles.profile_allows(qname):
        raise _out_of_profile_error(qname)

    async def invoke(arguments: dict) -> Any:
        async with handle.client:
            return await handle.client.call_tool(tool.name, arguments)

    if current_engine() is None:
        forwarded = {k: v for k, v in (args or {}).items()
                     if k not in (EXEC_ARG, REASON_ARG)}
        from inject import strip_injected
        return _plain(await invoke(strip_injected(forwarded)))

    return respond(await run_upstream_call(qname, args, invoke))


def _plain(raw: Any) -> Any:
    """An upstream's result handed on untouched, when nothing is gated."""
    from fastmcp.tools.tool import ToolResult
    if isinstance(raw, ToolResult):
        return raw
    return ToolResult(content=list(getattr(raw, "content", None) or []),
                      structured_content=getattr(raw, "structured_content", None))


# --------------------------------------------------------------------------- #
# Declaration (K1)                                                             #
#                                                                              #
# The engine used to be BUILT here, at import, and installed process-globally  #
# — which is precisely what made one gate per process the only possibility.    #
# Construction now lives in `build.build_gate`; this module supplies the       #
# enforcement stack, and every instance gets its own copy of it.               #
# --------------------------------------------------------------------------- #

surface.transform(lambda ctx: GateTransform(), order=surface.ORDER_GATE,
                  label="GateTransform")
surface.middleware(lambda ctx: GateMiddleware(), order=surface.ORDER_GATE,
                   label="GateMiddleware")
