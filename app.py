"""Shared FastMCP instance for stratigate.

stratigate is a stateful, policy-gated MCP proxy — a firewall between an LLM
and the upstream MCP servers it manages. It fronts one or more upstreams,
each in one of two modes (decided per-upstream at startup; see upstreams.py):

  * passthrough — the upstream is mounted and its tools are advertised
    directly, namespaced by FastMCP as "{name}_{tool_name}".

  * wrapped (lazy) — the upstream's tools are HIDDEN from the advertised list
    and re-exposed through stratigate's global dispatcher (find_tools /
    describe_tool / call_tool, see dispatcher.py), where they appear as
    "{name}__{tool_name}". This keeps the client's tool list small. Enabled
    with STRATIGATE_LAZY=1 (or per-upstream "lazy": true). Upstreams that
    already have their own dispatcher are detected and left in passthrough.

On top of the proxy sits the control gateway (policy.py / engine.py /
gate.py / gateway.py): a policy DSL declares allowed tool-call patterns,
prerequisites over remembered results, and per-tool rules; the engine
enforces a session -> execute-pattern -> gated-calls -> recount loop and
records every call with its reason in a durable provenance ledger.

stratigate can also decorate every advertised/lazy tool: append text to
descriptions and inject extra args (see inject.py), stripping the injected
args before forwarding upstream.
"""

import build
import upstreams
from authn import build_verifier_from_env

INSTRUCTIONS = """\
stratigate is a policy-gated MCP proxy that aggregates multiple upstream MCP
servers. Upstream tools are classified by policy: gated (most), logged, open,
or blocked.

GATED tools (most upstream tools) are callable ONLY inside an active
execution. You cannot call them directly — you must run the loop below.

The loop has named phases. Each tool response tells you which phase you are
in and which phase comes next — follow that.

[SETUP]  get_policy()   (REQUIRED once before opening a session — then reuse)
         Read the available patterns, the per-tool rules, the superflows, and
         which tools are gated/logged/open. The policy does not change during
         a session, so call this only the first time — afterward reuse it from
         context. Keep its policy_version: open_session requires it.

THE SESSION LOOP:

[OPEN]   open_session(goal, reason, policy_version)  (once per goal)
         Open ONE session for your overall goal, passing get_policy's
         policy_version (refused if missing or out of date — re-read the
         policy). Returns a gate_session_id that ties everything below
         together.

[BOOTSTRAP] Only when the policy has a `bootstrap`: open_session returns its
         execution_id; call its tools (step order, that execution_id +
         reason) to set the session up. No execute_pattern, no recount — it
         closes itself when the first flow starts (or a superflow is
         declared), and nothing may start before it is complete. Bootstrap
         tools are callable ONLY here.

[DECLARE] declare_superflow(gate_session_id, superflow, reason)
         Only when the policy has superflows: bind the session to one, once,
         before its first iteration (required if the policy says so).

  >>> The next three phases — PLAN -> ACT -> REFLECT — are THE LOOP. Repeat
      them over and over within this one session, once per iteration, until
      the goal is done. This repetition IS the point of a session. <<<

[PLAN]   execute_pattern(gate_session_id, pattern, reason, intent)
         Begin one iteration with a named pattern from the policy. (Or
         submit_plan(gate_session_id, steps, reason, intent) to propose your own.)
         Returns an execution_id. Only one execution is active at a time.

[ACT]    Call the upstream tools the chosen pattern allows, IN ORDER.
         Each gated call takes the tool's OWN arguments (read them from the
         tool's schema — do not guess) PLUS two stratigate arguments:
             execution_id = the id returned by [PLAN]
             reason       = one sentence on why this call serves the goal
         stratigate removes execution_id/reason before forwarding upstream.
         Steps unlock in order, and some calls require evidence from your
         earlier calls (e.g. you must inspect a thing before you may change
         it, sometimes including an approval earlier in the session).

[REFLECT] recount(execution_id, summary, decision, reason)
         End THIS iteration. You get back the authoritative ledger of
         everything done so far — treat it as ground truth and do NOT redo
         work it lists. Then:
             decision="continue" -> back to [PLAN] for the next iteration
             decision="close"    -> you are done; go to [FINALIZE] / [CLOSE]

[FINALIZE] finalize_session(gate_session_id, reason)
         Only when the policy has a `finalize`: the bootstrap's closing
         bracket. Once the last flow is recounted, open it, then call its
         tools (step order, its execution_id + reason) to finish the work.
         No recount, and no flow may start after it. close_session completes
         it and is refused until its steps are met. Finalize tools are
         callable ONLY here.

[CLOSE]  close_session(gate_session_id, reason)          (once, at the end)
         When the goal is met or abandoned. force=true closes past an
         active execution or an unmet finalize, recorded as abandoned.

ONE SESSION, MANY ITERATIONS: a session exists precisely to hold many
PLAN -> ACT -> REFLECT iterations driving toward a SINGLE goal, with the
accumulated server-side record keeping you oriented across them. Stay in the
same session and keep looping. Do NOT open a new session per iteration. Open
a second session only when you are pursuing a genuinely different goal — and
you should have a clear reason for it.

RULES OF THE LOOP:
  * If you lose track of where you are, call get_session(gate_session_id) with the
    id you got from open_session — it replays your position from the durable
    server record. Never guess. (Your gate_session_id is private to YOU; there is
    no way to list other contexts' sessions, and you cannot recover a session
    whose id you did not keep — just open a new one.)
  * Refusals are self-documenting: they say why and what to do next. Read
    them and correct course; don't retry blindly. (A repeated identical call
    is refused with its prior result echoed back — reuse that.)
  * Some arguments are managed by stratigate: they are absent from the tool
    schema and filled in server-side (the call status lists them as
    injected_args). Never supply these yourself — your value is discarded.
  * NESTED LOOPS: a pattern step may be a `loop:` over child patterns. Start
    each child iteration with execute_pattern(..., parent_execution_id=<the
    parent>); recount the child "continue" for another iteration or "close"
    to return to the parent.
  * SUPERFLOWS: open_session(..., superflow=<name>) links patterns into a
    graph of stages; only the patterns the current stage allows may run.
    Every response's `superflow` block names what may run next. Bind with
    declare_superflow(...) before the first iteration; a policy may default
    or require the superflow.

Two ways tools from upstreams reach you:

1. PASSTHROUGH upstreams advertise their tools directly, namespaced as
   "{upstream}__{tool}" (e.g. "myserver__search").

2. LAZY-WRAPPED upstreams do NOT put their tools in your tool list (to save
   context). Discover and call them through the dispatcher:
     - find_tools(query, limit) -> [{name, summary, tags, source, score}]
     - describe_tool(name)      -> full schema for one tool
     - call_tool(name, args)    -> invoke it
   Lazy tool names have the same form, "{upstream}__{tool}"; pass that
   exact name to describe_tool / call_tool.
"""

ROOT_INSTRUCTIONS = """\
This is the root address of a stratigate gateway. It serves no upstream tools
and holds no policy. What it lists are the gateway's own tools: `ping` and the
session-loop tools.

Upstream tools, and the policy that governs them, live in PROFILES. Each
profile has its own address on this gateway (/<profile>/mcp or
/<profile>/sse), its own policy and its own sessions. Connect to the profile
you were given and run the loop there; a session-loop call made here is
answered with that same direction.
"""

# --------------------------------------------------------------------------- #
# The ROOT gate (ROADMAP Epic K / K1, and M8: root is not where work happens).
#
# Root is the gateway's own address, `/`. It is built with NO policy and NO
# upstreams: nothing an upstream provides is listed, mounted or routable here,
# and a session-loop call made here is told to go to a profile. Policy and
# upstream tools exist only under a profile (`router.build_subgateway`).
#
# It is still a gate instance from the same factory as every profile, so it
# carries the process endpoints (`/healthz`, `/readyz`, `/admin/*`, registered
# on `mcp` by health.py and admin.py) and lists the gateway's own tools.
#
# `plain_proxy=True` binds "no engine" for requests arriving here, and
# `profile=ROOT` binds a profile name no selector matches, so even a tool that
# somehow reached this app would be refused as outside its surface.
#
# Bearer auth (authn.py): set STRATIGATE_AUTH_TOKEN[_FILE] to require a
# credential on this endpoint; unset means open.
import profiles as _profiles

ROOT = build.build_gate(
    policy=None,
    store=None,
    upstreams=upstreams.UpstreamView(select=[]),
    name="stratigate",
    instructions=ROOT_INSTRUCTIONS,
    auth=build_verifier_from_env(),
    plain_proxy=True,
    profile=_profiles.ROOT,
)

mcp = ROOT.mcp
