"""stratigate's control-plane tools — the strategy loop the gate enforces.

The loop (also served by get_policy and the server instructions):

  1. get_policy()                       — read the allowed patterns and rules
  2. open_session(goal, reason, policy_version) — establish the session
     (policy_version from get_policy; required)
     declare_superflow(...)            — (optional, or required by policy)
     bind the session to a superflow before its first execution
     (bootstrap: when the policy has one, it runs here, before any flow)
  3. execute_pattern(...) or submit_plan(...)  — start an execution (one
     iteration of the strategy loop); returns the execution_id every gated
     upstream call must carry
  4. ...gated upstream calls, each with execution_id + reason...
  5. recount(execution_id, summary, decision, reason) — end the iteration,
     get a recap of everything done so far, decide continue vs close
  6. repeat from 3, or finish: finalize_session(...) and its tools when the
     policy has a finalize, then close_session(...)

All of these calls are recorded in the provenance ledger alongside the
upstream calls, so the full chain of reasoning is reconstructable.
"""

from __future__ import annotations

import callers
import asyncio
import json
import os
import sys
from typing import Any, Callable, Literal

from fastmcp.exceptions import ToolError
from tmspl.results import Reply
from tmspl.wording import GATEWAY, with_text

import linkage
import profiles
import surface
from current import current_engine
from host import GateHost

LOOP_CONTRACT = """\
stratigate enforces this loop on all gated upstream tools. You cannot call a
gated tool directly — run the loop below.

The loop has named phases; each tool response tells you the current phase and
the next one.

[SETUP]  get_policy() — REQUIRED before opening a session: the allowed
         patterns, per-tool rules, superflows, and tool classification
         (gated / logged / open). Call it once and reuse it from context; it
         is not part of the repeating loop. Its policy_version is your ticket
         into open_session.

THE SESSION LOOP:

[OPEN]   open_session(goal, reason, policy_version)  (once per goal)
         Open ONE session for your overall goal, passing the policy_version
         from get_policy. Returns gate_session_id. If the policy was reloaded
         since you read it, this is refused — call get_policy again.

[BOOTSTRAP] Only when the policy has a `bootstrap`: open_session returns its
         execution_id. Call the bootstrap's tools (in step order, with that
         execution_id + reason) to set the session up. No execute_pattern, no
         recount — it closes itself at the next step below, and nothing below
         may start until it is complete. Bootstrap tools work ONLY here.

[DECLARE] declare_superflow(gate_session_id, superflow, reason)
         Only when the policy has superflows (see SUPERFLOWS below): bind the
         session to one, once, before its first iteration.

>>> The next three phases — PLAN -> ACT -> REFLECT — are THE LOOP. Repeat them
    over and over within this one session, once per iteration, until the goal
    is done. This repetition IS the point of a session. <<<

[PLAN]   execute_pattern(gate_session_id, pattern, reason, intent)
         Begin one iteration with a named pattern, OR propose your own:
         plan_schema(gate_session_id) says what a plan may contain and gives
         a plan_token; submit_plan(gate_session_id, steps, reason, intent,
         plan_token=...) then starts it (validated against policy). Returns
         execution_id. One execution at a time.

[ACT]    Call the upstream tools the pattern allows, IN ORDER. Each gated call
         takes the tool's OWN arguments (read them from the tool's schema —
         do not guess) PLUS:
             execution_id = the id from [PLAN]
             reason       = why this call serves the goal (recorded)
         Steps unlock in order; some calls require evidence from your earlier
         recorded results — e.g. binding prerequisites (you may only act on an
         entity you actually inspected) and session prerequisites (e.g. an
         approved approval obtained earlier this session).

[REFLECT] recount(execution_id, summary, decision, reason)
         End THIS iteration. You get the authoritative ledger of everything the
         session has done — treat it as ground truth; do not redo listed work.
             decision="continue" -> back to [PLAN] for the next iteration
             decision="close"    -> done; go to [FINALIZE] / [CLOSE]

[FINALIZE] finalize_session(gate_session_id, reason)
         Only when the policy has a `finalize` — the closing bracket to
         [BOOTSTRAP]. Once the last flow is recounted, open it: it returns
         its execution_id. Call its tools (in step order, with that
         execution_id + reason) to finish the session's work. No recount,
         and no flow may start after it. close_session completes it and is
         refused until its steps are met. Finalize tools work ONLY here.

[CLOSE]  close_session(gate_session_id, reason)          (once, at the end)
         When the goal is met or abandoned. force=true closes anyway — past
         an active execution or an unmet finalize — recorded as abandoned.

ONE SESSION, MANY ITERATIONS: a session exists to hold many
PLAN -> ACT -> REFLECT iterations driving toward a SINGLE goal; its
accumulated record is what keeps you oriented. Stay in the same session and
keep looping. Do NOT open a new session per iteration — open a second session
only for a genuinely different goal, with a clear reason.

NESTED LOOPS: a pattern step may declare `loop:` — it runs CHILD iterations
instead of tools. When your execution reaches it, start each iteration with
execute_pattern(..., parent_execution_id=<your execution>) choosing one of the
loop's patterns; the parent waits while the child runs PLAN -> ACT -> REFLECT
like any iteration. recount the child with decision="continue" for another
iteration, or decision="close" to end the loop and return to the parent's
[ACT]. The step's min_calls/max_calls count iterations.

SUPERFLOWS: declare_superflow(gate_session_id, superflow, reason) — or
open_session(..., superflow=<name>) — binds the session to a graph of stages
linking patterns (e.g. plan -> work -> review -> plan). Declare before the
first iteration; the choice is then fixed. Only the patterns the current stage
allows may run; a stage completes after enough satisfied iterations, then the
next stage's patterns unlock. Every response carries a `superflow` block
naming what may run next — follow it. A policy may default the superflow (used
if you declare none), or require one (execute_pattern / submit_plan are
refused until you declare).

Anti-loop guards: repeating an identical call is refused with the prior
result echoed back — use the recorded result instead of re-fetching. Each
execution also has a total call budget; when it runs out, recount.
Refused attempts are recorded in the ledger too.

Some argument values are vault-managed: hidden from tool schemas and
resolved server-side from your earlier calls' stored results (the call
status lists them as injected_args). Never supply them yourself — supplied
values are discarded. If one cannot be resolved, the refusal tells you
which producing call to make first.

If you lose track of where you are (context pressure, anything):
get_session(gate_session_id) — with the id from open_session — re-orients you from
the durable server-side record. Never guess. Your gate_session_id is private to
you: sessions cannot be enumerated, so no other context can find or take over
yours (and you cannot recover a session whose id you did not keep).
"""


def _engine() -> GateHost:
    engine = current_engine()
    if engine is None:
        if profiles.current_profile() == profiles.ROOT:
            raise ToolError(
                "This is the gateway's root address. It holds no policy and "
                "serves no upstream tools, so there is no session to open "
                "here. Policies and tools live in profiles: connect to a "
                "profile's own address (/<profile>/mcp or /<profile>/sse) "
                "and run the loop there.")
        raise ToolError(
            "stratigate has no policy configured — the gateway loop is "
            "disabled and upstream tools are plain pass-through. (Operator: "
            "set STRATIGATE_POLICY, or enrol the gate with a control plane.)"
        )
    return engine


async def _session_call(call: Callable[[Any], Reply], *,
                        session: str | None = None,
                        execution: str | None = None) -> dict:
    """Make one session call on the policy engine and answer the model.

    The engine returns a Reply and never raises to say no. A refusal becomes
    the MCP error the model is shown, worded with this gateway's tool names.
    Whatever outside calls the session call made due (the policy's linkages,
    an approval request) are made after it, refused or not.
    """
    host = _engine()
    # `session` or `execution` is the one the call names: it must be the
    # caller's own (callers.py), and is checked before the engine is asked
    callers.require_owner(host, session_id=session, execution_id=execution)
    host.sync_tools()      # a pattern or plan is judged against what exists now
    reply = call(host.gate)
    if not reply.ok:
        try:
            await linkage.deliver_due(host, reply.due)
        except ToolError:
            pass                      # the refusal is what the model is told
        if reply.broken and reply.exception is not None:
            raise reply.exception
        error = reply.error
        raise ToolError(json.dumps(
            {"stratigate_refusal": error.code, "message": error.message,
             **with_text(error.facts, GATEWAY)}, default=str))
    if session is None and execution is None and isinstance(reply.data, dict):
        callers.remember(host, reply.data.get("session_id")       # open_session
                         or reply.data.get("gate_session_id"))
    await linkage.deliver_due(host, reply.due)
    return with_text(reply.data, GATEWAY)


# What the MODEL is told about the outside calls a policy makes. The full
# definitions hold where each call goes, the headers it carries and the
# literal values it sends; a header is the only place a policy can put a
# credential for such a call. None of that is the model's to read, and none of
# it helps the model follow the policy. The operator's view (admin.py) keeps
# the whole definition.

def _public_linkage(link) -> dict:
    """A linkage, for the model: that it exists, what sets it off, and
    whether its failure will be shown. Not its target, headers or map."""
    return {"name": link.name, "trigger": link.trigger,
            "kind": "mcp" if link.call.mcp is not None else "http",
            "when": link.when, "on_error": link.on_error,
            **({"note": link.note} if link.note else {})}


def _public_check(check) -> dict:
    """An http check, for the model: which parts of its call are sent to the
    checker. Not the address, the headers or what reply passes."""
    send = check.send
    sends = [part for part, on in (("tool", send.tool), ("args", send.args),
                                   ("result", send.result),
                                   ("session_goal", send.session_goal)) if on]
    out: dict = {"sends": sends}
    if isinstance(send.args, list):
        out["args"] = list(send.args)
    return out


@surface.tool
def get_policy() -> dict:
    """Return stratigate's tool-call policy: the loop contract, the named
    patterns you may execute, global per-tool rules, ad-hoc plan constraints,
    and tool classification. Read this BEFORE opening a session.

    Call this ONCE. The policy does not change during a session, so if you
    already have it in context there is no need to call it again — reuse what
    you have."""
    engine = _engine()
    pol = engine.policy
    return {
        "description": pol.description,
        # Content-fingerprint version id (§17); sessions opened now pin it.
        "policy_version": engine.policy_version_id,
        "loop_contract": LOOP_CONTRACT,
        "tags": pol.tags,
        "patterns": [p.render() for p in pol.patterns],
        "rules": {k: r.model_dump(exclude_defaults=True)
                  for k, r in pol.rules.items()},
        "loop_guard": pol.loop_guard.model_dump(),
        "adhoc_plans": pol.adhoc_plans.model_dump(),
        "approvals": {k: a.model_dump(exclude_defaults=True)
                      for k, a in pol.approvals.items()},
        "http_checks": {k: _public_check(c)
                        for k, c in pol.http_checks.items()},
        "wait": pol.wait.model_dump(exclude_defaults=True),
        "linkages": [_public_linkage(l) for l in pol.linkages],
        "classification": pol.classification.model_dump(),
        "max_executions_per_session": pol.max_executions_per_session,
        **({"superflows": [f.render() for f in pol.superflows]}
           if pol.superflows else {}),
        **({"bootstrap": pol.bootstrap.as_pattern().render()}
           if pol.bootstrap else {}),
        **({"finalize": pol.finalize.as_pattern().render()}
           if pol.finalize else {}),
        **({"max_loop_depth": pol.max_loop_depth}
           if any(s.loop for p in pol.patterns for s in p.steps) else {}),
        "next_call_template": ('open_session(goal="<overall goal>", '
                               'reason="<why this work is needed>", '
                               f'policy_version="{engine.policy_version_id}")'),
    }


@surface.tool
async def open_session(goal: str, reason: str, policy_version: str = "",
                       superflow: str = "") -> dict:
    """Establish a stratigate session for an overall goal. Everything done
    toward the goal — every execution, every gated call, every recount — is
    recorded under this session for provenance and re-orientation.

    REQUIRED: call get_policy first and pass its `policy_version` here. The
    session runs under exactly that policy; a missing or out-of-date version
    is refused (re-read the policy and retry).

    `superflow` (optional) names one of the policy's superflows: the session
    then follows that graph of stages, and only the patterns its current
    position allows may run (see get_policy). Or omit it and call
    declare_superflow before the first iteration; without either the session
    is free — unless the policy defaults or requires a superflow."""
    _refuse_past_the_session_limit()
    return await _session_call(lambda g: g.open_session(
        goal, reason, policy_version, superflow or None))


DEFAULT_MAX_OPEN_SESSIONS = 200


def max_open_sessions() -> int:
    """How many sessions one gate (root, or one profile) may have open at
    once: STRATIGATE_MAX_OPEN_SESSIONS, 200 when unset, 0 for no limit.

    A session is kept in memory with all its calls, so without a limit a
    client, or a model caught in a loop, can open sessions until the gateway
    is out of memory (security review 2026-12-08, finding 27g). A value that
    is not a whole number is not taken to mean "no limit": the default
    applies and the mistake is reported on stderr."""
    raw = (os.environ.get("STRATIGATE_MAX_OPEN_SESSIONS") or "").strip()
    if not raw:
        return DEFAULT_MAX_OPEN_SESSIONS
    try:
        limit = int(raw)
        if limit < 0:
            raise ValueError
    except ValueError:
        print(f"stratigate: STRATIGATE_MAX_OPEN_SESSIONS={raw!r} is not a "
              f"whole number of 0 or more; using {DEFAULT_MAX_OPEN_SESSIONS}",
              file=sys.stderr)
        return DEFAULT_MAX_OPEN_SESSIONS
    return limit


def _refuse_past_the_session_limit() -> None:
    from gate import refuse
    limit = max_open_sessions()
    if not limit:
        return
    held = _engine().open_sessions()
    if held >= limit:
        raise refuse(
            "SESSION_LIMIT",
            f"this gateway has {held} sessions open, which is as many as it "
            f"allows ({limit}); no new session was opened",
            open_sessions=held, limit=limit)


@surface.tool
async def declare_superflow(gate_session_id: str, superflow: str,
                            reason: str) -> dict:
    """Bind this session to one of the policy's superflows (see get_policy)
    BEFORE its first iteration. From then on only the patterns the
    superflow's current stage allows may run; the choice cannot be changed.
    If the policy requires a superflow, execute_pattern and submit_plan are
    refused until this is called; if it sets a default, the default applies
    to a session that declares none."""
    return await _session_call(lambda g: g.declare_superflow(
        gate_session_id, superflow, reason), session=gate_session_id)


@surface.tool
async def execute_pattern(gate_session_id: str, pattern: str, reason: str,
                          intent: str = "", parent_execution_id: str = "",
                          stage: str = "") -> dict:
    """Start one iteration of the strategy loop using a NAMED pattern from
    the policy (see get_policy). Returns the execution_id that every gated
    upstream call must carry. `intent` states what this iteration is meant
    to accomplish; it is replayed in later recaps.

    `parent_execution_id` starts a NESTED iteration inside that execution's
    loop step (a step declaring `loop:`); while a loop is between iterations
    it is the default. `stage` picks the superflow stage when the pattern
    could run in more than one (the refusal says so)."""
    return await _session_call(lambda g: g.start_pattern(
        gate_session_id, pattern, reason, intent,
        parent_execution_id or None, stage or None), session=gate_session_id)


@surface.tool
async def plan_schema(gate_session_id: str) -> dict:
    """What an ad-hoc plan may contain in THIS session: a JSON Schema for a
    plan's steps under the session's policy, the limits a schema cannot
    express, and the `plan_token` submit_plan requires. Call this before
    writing a plan."""
    return await _session_call(lambda g: g.plan_schema(gate_session_id), session=gate_session_id)


@surface.tool
async def submit_plan(gate_session_id: str, steps: list[dict], reason: str,
                      intent: str = "", stage: str = "",
                      plan_token: str = "") -> dict:
    """Propose an AD-HOC tool-call pattern and start an execution with it.
    The plan is validated against policy (allowed tools, step limits, global
    rules still apply) and rejected with an explanation if unacceptable.

    REQUIRED: call plan_schema(gate_session_id) first and pass its
    `plan_token` here; a plan submitted without it is refused.

    Each step: {"tools": ["upstream__tool", ...], "name"?: str,
    "min_calls"?: int (default 1), "max_calls"?: int}. A step may not state
    its own `requires`: what must be true comes from the policy's rules on
    each tool, and those apply to a plan as they are.
    Steps execute in order; tools within a step may be called in any order.

    In a superflow session a plan runs only in a stage that allows ad-hoc
    plans (its `allowed_next` entry carries an `adhoc` block with guidance);
    `stage` picks the stage when more than one could take it."""
    return await _session_call(lambda g: g.submit_plan(
        gate_session_id, steps, reason, intent, stage or None, plan_token), session=gate_session_id)


@surface.tool
async def recount(execution_id: str, summary: str,
                  decision: Literal["continue", "close", "suspend"],
                  reason: str, resume_note: str = "") -> dict:
    """End (or PARK) the current iteration of the strategy loop. Report honestly
    what this execution accomplished (`summary` is replayed to future
    iterations) and decide:
      "continue" — more iterations are needed toward the goal;
      "close"    — the goal is met or should be abandoned;
      "suspend"  — park this iteration on an async wait (e.g. an out-of-band
                   approval) without ending it; resume_execution later picks it
                   up exactly where it left off (nothing is re-run, the pending
                   request is not re-issued). Use `resume_note` to record what
                   it is waiting on. Prefer this over "continue" for a long wait
                   so you free the connection instead of busy-polling.
    Returns a recap of the whole session so you can decide the next step from
    recorded fact rather than from a possibly-degraded context window."""
    return await _session_call(lambda g: g.recount(
        execution_id, summary, decision, reason, resume_note), execution=execution_id)


@surface.tool
async def resume_execution(execution_id: str, reason: str) -> dict:
    """Re-open a SUSPENDED execution and continue [ACT] exactly where it was
    parked — nothing is re-run and no pending request is re-issued. Use after
    the async dependency a recount(decision="suspend") was waiting on has
    resolved (e.g. an approval was granted). Refused if another execution is
    active (recount or suspend it first) or the target is not suspended."""
    return await _session_call(lambda g: g.resume(execution_id, reason), execution=execution_id)


@surface.tool
async def declare_actions(execution_id: str, actions: list[dict],
                          reason: str) -> dict:
    """Declare tool calls that need approval, WITH their arguments, before
    you make them. The arguments are FROZEN now and shown to whoever
    approves. Once approved you only TRIGGER each call by calling its tool:
    your arguments at trigger time are ignored and the declared ones are
    used, and a call you did not declare is refused.

    What needs declaring (execute_pattern / submit_plan list it as
    `needs_declaring`; an undeclared call is refused with NOT_IN_BUNDLE):
      - Steps under an approval, or grouped with approve_together: declare
        EVERY call you will make in those steps, in one declaration, before
        the first of them.
      - A step where only some tools need approval: declare just the calls
        of those tools. Call the step's other tools directly.

    Each call is its own entry: three calls of one tool are three entries,
    each with its arguments. A step is declared for ONCE; to make further
    calls that need approval there, recount and start again. One
    declaration may need more than one approval (the reply lists them);
    nothing runs until all are given, and one denial closes it. While a
    decision is awaited every tool call in the execution is refused with
    BUNDLE_UNAPPROVED.

    actions: [{"tool": "<name>", "args": {...}}, ...]"""
    return await _session_call(lambda g: g.declare_bundle(
        execution_id, actions, reason), execution=execution_id)


@surface.tool
async def wait(execution_id: str, reason: str,
               seconds: float | None = None) -> dict:
    """Park for up to the policy's wait.max_seconds, then return — so you have
    something to do while an out-of-band approval is granted, instead of
    busy-polling or ending the turn.

    This is a TIMER, not an approval signal. On return: trigger a declared
    call. If it runs, the approval was given; BUNDLE_UNAPPROVED means it is
    still pending, so call wait again; or recount(decision="suspend") if the wait may be long (parks the
    iteration and frees the connection). Pass `seconds` to wait less than the
    max (it is clamped to wait.max_seconds). Must run inside an active
    execution, and only if the policy enables `wait`."""
    plan = await _session_call(lambda g: g.prepare_wait(
        execution_id, reason, seconds), execution=execution_id)
    await asyncio.sleep(plan["seconds"])      # the gateway does the waiting
    return {
        "waited_seconds": plan["seconds"],
        "status": "max_wait_reached",
        "directive": "the wait elapsed — this is NOT an approval. Re-check the "
                     "approval; if granted, proceed/trigger; if still pending, "
                     'call wait again, or recount(decision="suspend") for a '
                     "long wait.",
        "execution_id": execution_id,
    }


@surface.tool
async def get_session(gate_session_id: str) -> dict:
    """Re-orient inside YOUR session: goal, iteration summaries, the active
    execution's exact position (current step, tools allowed now), and ledger
    counts — all from the durable server-side record. Use this whenever you
    are unsure where you are; never guess.

    Pass the gate_session_id you received from open_session. There is deliberately
    no way to enumerate sessions: a gate_session_id is a private capability held
    only by the context that opened it, so no other context can discover or
    drive your session."""
    return await _session_call(lambda g: g.session(gate_session_id), session=gate_session_id)


# NOTE: there is intentionally NO list_sessions tool. Enumerating sessions
# would let one LLM context discover another context's gate_session_id and take
# over (read/drive) its session. Session ids are unguessable capabilities;
# each context keeps its own and uses get_session(gate_session_id) to re-orient.


@surface.tool
async def get_ledger(gate_session_id: str, execution_id: str = "", tool: str = "",
               page: int = 1, page_size: int = 20) -> dict:
    """Read the provenance ledger for a session: every recorded call
    (control-plane, gated, logged) with its reason, arguments, result
    preview, and timing — recorded server-side, paginated, oldest first."""
    return await _session_call(lambda g: g.ledger(
        gate_session_id, execution_id or None, tool or None, page, page_size), session=gate_session_id)


@surface.tool
async def finalize_session(gate_session_id: str, reason: str) -> dict:
    """Open the session's finalize — only when the policy has a `finalize`
    (see get_policy). Call it once the last flow is recounted: it returns the
    finalize's execution_id, which its tools take. No flow may start after
    it; close_session completes it once its steps are met. Idempotent."""
    return await _session_call(lambda g: g.finalize_session(
        gate_session_id, reason), session=gate_session_id)


@surface.tool
async def close_session(gate_session_id: str, reason: str,
                        force: bool = False) -> dict:
    """Close a session once its goal is met or abandoned. Refuses while an
    execution is still active, or while the policy's finalize has not run,
    unless force=true (which records them as abandoned). Idempotent."""
    return await _session_call(lambda g: g.close_session(
        gate_session_id, reason, force), session=gate_session_id)
