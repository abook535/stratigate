# stratigate

A stateful, policy-gated MCP proxy — a firewall between an LLM and the
upstream MCP servers it is allowed to touch.

stratigate fronts one or more upstream MCP servers and re-exposes their
tools, but wraps them in a control gateway: a **policy DSL** declares which
tool-call patterns are allowed (ordering, budgets, prerequisites over the
*remembered results* of earlier calls), and the gateway enforces a
**session → plan → execute → recount** strategy loop on the LLM. Every call
carries a `reason` and is recorded server-side in a durable provenance
ledger.

## Requires TMSPL

Stratigate has no policy language of its own. Its policies are written in
**TMSPL** (https://github.com/abook535/tmspl), and TMSPL's engine makes every decision
the gateway enforces: which tools a session may call, in what order, and on
what evidence. The gateway is the runtime around it: the MCP proxy, profiles,
upstreams, storage, approvals and the operator tools.

- How to write a policy: TMSPL's
  [POLICY-AUTHORING.md](https://github.com/abook535/tmspl/blob/main/POLICY-AUTHORING.md)
- A fully commented policy:
  [examples/policy.example.yaml](https://github.com/abook535/tmspl/blob/main/examples/policy.example.yaml)

`pyproject.toml` names TMSPL by its GitHub repository at a pinned commit, so
`uv sync` fetches it (git must be installed). Each gateway release says which
TMSPL version it is pinned to.

## Problems this solves

1. **Context spiral / doom looping.** On long multi-tool tasks an LLM
   forgets steps, repeats work, and summarizes away key facts. stratigate
   remembers the whole call chain server-side: an identical repeated call is
   refused **with the prior result echoed back**, each execution has a total
   call budget, and `recount` / `get_session` replay the goal, iteration
   summaries, and the authoritative ledger so the LLM re-orients from
   recorded fact ("treat this as ground truth — do not redo work it lists")
   instead of guessing.
2. **Rogue actions against real environments.** A tool that can touch an
   enterprise environment is gated: callable only inside an active
   execution, at a legal step of an approved pattern, with prerequisites
   checked against observed evidence (e.g. *no restart unless a prior
   `get_status` actually reported `health == degraded`*) — including
   **binding** prerequisites (*only restart a service whose name appeared in
   a result you actually inspected*). Destructive tools can be blocked
   outright. Hard limits (`max_calls_per_session`) are enforced from the
   ledger, not from LLM memory.
3. **No provenance.** Every gated call requires a `reason`; control-plane
   decisions (`open_session`, `execute_pattern`, `recount`) record theirs
   too — and so do **refused attempts** (verdict `blocked`), so rogue
   behavior is analyzable after the fact. The SQLite ledger reconstructs
   the full chain: what was called (or tried), why, with what arguments,
   what came back, in which iteration of which goal.
4. **Secrets the LLM should never hold.** The **value vault**
   (`redact_result` / `inject_args`) strips designated values (an approval
   id, a token) from everything the LLM sees, keeps them in session
   storage, and injects them server-side into the calls that need them —
   correlated by a visible key (e.g. ticket) when several exist. The model
   cannot fake a call with a value it never possessed; supplied values for
   managed args are discarded.

The guard logic lives in one place — the gateway — not sprinkled through
every tool. The LLM keeps its freedom to reason and choose (it can even
propose its own pattern via `submit_plan`), but only inside the rails the
policy defines.

```
LLM client ──MCP──▶ stratigate ──MCP client──▶ upstream A (ops, tickets, …)
                       │        ──MCP client──▶ upstream B (filesystem, search, …)
                       │
                  policy.yaml (the DSL)
                  stratigate.db (sessions, executions, provenance ledger)
```

## Quick start

```bash
uv sync
$EDITOR upstreams.json                  # point at your upstream MCP servers
export STRATIGATE_POLICY=/path/to/policy.yaml   # a policy (omit for plain proxy)
# Upstream tools are served only through a PROFILE. One profile, over one upstream:
export STRATIGATE_PROFILES='{"main": {"upstreams": ["<upstream name>"]}}'
uv run python server.py                 # agents connect to http://127.0.0.1:8082/main/sse
uv run pytest                           # in-memory end-to-end
```

The root address (`/sse`, `/mcp`) serves only the gateway's own tools: the
session-loop tools and `ping`. It has no upstream tools and no policy. Each
profile is its own address (`/<profile>/sse`), with its upstreams' tools, its
own policy and its own sessions. With no profile configured the gateway serves
only root.

For development, `STRATIGATE_DEV=1` runs sessions in an in-memory database —
same behavior, nothing written to disk, nothing survives a restart.

## The enforced loop

1. `get_policy()` — the allowed patterns, rules, and classification.
2. `open_session(goal, reason, policy_version)` — establish a session for the overall goal,
   passing the `policy_version` from `get_policy` (required).
3. `execute_pattern(gate_session_id, pattern, reason, intent)` — start one
   iteration with a named pattern, **or** `submit_plan(gate_session_id, steps,
   reason, intent)` to propose an ad-hoc pattern (validated against policy).
   Both return an `execution_id`. One active execution per session.
4. Gated upstream calls — every one must carry `execution_id` + `reason`
   (stratigate injects these args into the advertised schemas and strips
   them before forwarding). Steps unlock in order; tools within a step are
   callable in any order; prerequisites are checked against the remembered
   results of this execution. Loop guards refuse identical repeats (echoing
   the prior result) and cap total calls per execution. Refusals are
   self-documenting, tell the LLM how to recover, and are ledgered.
5. `recount(execution_id, summary, decision, reason)` — end the iteration.
   The LLM's own `summary` is captured for future iterations, and the
   response replays the authoritative ledger (every call, reason, result
   digest), step satisfaction, and blocked attempts. Decide `continue` or
   `close`.
6. Loop to 3, or finish. When the policy has a `finalize`, call
   `finalize_session(gate_session_id, reason)` and its tools first (no flow
   may start after it); then `close_session(gate_session_id, reason)`, which
   is refused until the finalize is met unless `force=true`.

Lost? `get_session(gate_session_id)` (with the id from `open_session`) re-orients
from the durable record. A `gate_session_id` is a private capability: sessions
**cannot be enumerated** (there is no `list_sessions` tool), so one LLM
context cannot discover or take over another context's session. Refusals and
errors never leak other sessions' ids either. The trade-off is that a context
which loses its `gate_session_id` cannot recover that session — it just opens a new
one.

## Policy DSL

**New to writing policies?** Start with
TMSPL's [POLICY-AUTHORING.md](https://github.com/abook535/tmspl/blob/main/POLICY-AUTHORING.md) — how to think about a policy, which
construct to reach for, and the mistakes that look right until production. Then
see [policy.example.yaml](https://github.com/abook535/tmspl/blob/main/examples/policy.example.yaml) for the fully commented
reference. Tool names are canonical `"{upstream}__{tool}"`; every tool-name
entry may be an fnmatch pattern.

A policy can be **split across files** — point `STRATIGATE_POLICY` at a
directory (every `*.yaml`/`*.yml`/`*.json` in it is merged, filename order),
use a `policy.d/` directory, or give any file an `includes: [paths/globs]`
list (relative, recursive, cycle-safe). List sections (`patterns`,
`classification.open/logged/blocked`) concatenate; mappings (`rules`,
`loop_guard`, …) merge key-by-key; two files setting the same scalar must
agree (a real disagreement is an error, never a silent override), and
pattern-name uniqueness holds across the merged whole. A typical layout:

```
policy.d/
  00-base.yaml          # version, classification, loop_guard, adhoc_plans
  10-rules.yaml         # rules: {…}  (vault/redaction, limits)
  patterns/diagnose.yaml  patterns/approve.yaml   # one pattern per file
```

```yaml
classification:            # how each upstream tool is fronted
  default: gated           # gated | logged | open
  open:    ["ops__ping"]   # pass-through, unrecorded
  logged:  ["ops__docs*"]  # pass-through, but recorded in the ledger
  blocked: ["ops__delete_*"]  # never callable through the gateway
  hide_blocked: false      # default: blocked tools stay ADVERTISED; calling
                           # one is refused and ledgered (provenance). true
                           # removes them from listings instead.

patterns:                  # named, ordered tool-call patterns
  - name: diagnose-then-remediate
    steps:
      - name: triage
        tools: [ops__get_status, ops__list_alerts]   # any order in a step
        min_calls: 1       # calls required before the next step unlocks
        max_calls: 8       # budget for this step
      - name: remediate
        tools: [ops__restart_service]
        min_calls: 0
        max_calls: 1
        requires:          # prerequisites over REMEMBERED results
          # The REQUIRED call is the earlier one whose result is the evidence;
          # the GATED call is the restart asking for permission now. Every
          # line below must hold on the SAME get_status result.
          - required_call: ops__get_status
            arg_binding:     # the restart's own `service` argument must be a
                             # value that result held: no acting on entities
                             # the model never inspected
              - {required_call_result_path: service, gated_call_arg: service}
            result_checks:   # and that same result said it was degraded
              - {required_call_result_path: health, equals: degraded}
        # also: `has_item: <value>` (a list with that item), `has_text: <text>`
        # (text holding that text), `exists: false`, a path alone
        # (= it is present), `min_count: N` (N results on which every line
        # holds), and "*" in a path, which fans out over list items / dict
        # values in a clause of one line. `one_entry_of: <path>` names a list
        # or dictionary of records in the result: every line must then hold
        # on the same ENTRY (`within_that_entry` for a collection inside
        # that entry). `since: last_mutation` counts only a reading
        # taken after the last change (required, with `since: ever` as the
        # other choice, on a value check for a mutating tool). Two clauses
        # are two independent facts; see tmspl/POLICY-AUTHORING.md, section 4.

rules:                     # global, enforced in every pattern AND ad-hoc plan
  ops__restart_service:
    max_calls_per_execution: 1
    max_calls_per_session: 3          # counted from the ledger — a hard stop
    mutating: true                    # a call of it puts earlier readings
                                      # out of date (`since: last_mutation`)
                                      # and resets identical-call repeat
                                      # counters, so rechecks are allowed
    requires: [...]

  # THE VALUE VAULT — keep sensitive values out of the LLM entirely:
  ops__request_approval:
    redact_result: ["approval_id"]    # STRIP: removed from every LLM-visible
                                      # view (result, recount, get_ledger,
                                      # repeat echo); full value stays in storage

  # ALIAS form: replace a value with a stand-in token the LLM can hold and
  # pass on. It is turned back into the real value only at the tool and
  # argument named in `redeem_at`; passed anywhere else the call is refused.
  ops__create_incident:
    redact_result:
      - path: sys_id
        alias: snow                    # LLM sees "snow-3f9a2b1c0d4e5f6a"
        redeem_at: [ops__update_incident.sys_id]
  ops__check_approval:
    inject_args:
      approval_id:                    # arg hidden from the advertised schema;
        tools: [ops__request_approval]    # resolved from stored results…
        path: approval_id
        match_arg: ticket             # …correlated by this call's ticket arg
        match_path: ticket            # against the stored result's ticket
        scope: session                # session (default) | execution
        select: latest                # latest (default) | earliest
        required: true                # unresolvable => call refused
    # LLM-supplied values for hidden args are ALWAYS discarded — the model
    # cannot fake the call with a value it obtained somewhere else.

  # CREATE_ONCE — a sticky session-singleton side effect (a change ticket /
  # approval request). Minted once; re-running the diagnosis reuses it instead
  # of opening a second ticket. on_repeat: return_stored (short-circuit, no
  # upstream call) | update (re-call upstream with the stored id injected).
  ops__open_change_ticket:
    create_once: { scope: session, on_repeat: update,
                   id_path: ticket_id, id_arg: ticket_id }
    redact_result: ["ticket_id"]

loop_guard:                # anti-doom-loop limits, per execution
  max_calls_per_execution: 30   # successful-call budget; exhausted -> recount
  max_repeat_identical: 1       # identical (tool, args) repeats; a repeat is
                                # refused with the prior result echoed back

adhoc_plans:               # constraints on LLM-proposed patterns
  enabled: true
  allowed_tools: ["ops__*"]
  max_steps: 8

max_executions_per_session: null      # optional cap on loop iterations
```

## Module map

| file | role |
|---|---|
| [server.py](server.py) | entry point; composes everything |
| [app.py](app.py) | shared FastMCP instance + client instructions |
| [upstreams.py](upstreams.py) | upstream config, probing, mount vs lazy-wrap |
| [dispatcher.py](dispatcher.py) | `find_tools` / `describe_tool` / `call_tool` for lazy-wrapped upstreams |
| [inject.py](inject.py) | generic schema decoration + call-time arg stripping |
| [policy.py](policy.py) | the DSL: patterns, steps, requires, rules, plan validation |
| TMSPL's engine ([TMSPL](https://github.com/abook535/tmspl)) | sessions, executions, the gate algorithm, recaps |
| [store.py](store.py) | SQLite: sessions, executions, the provenance ledger |
| [gate.py](gate.py) | GateTransform + GateMiddleware + lazy-path call helper |
| [gateway.py](gateway.py) | control-plane tools (the loop) |

Gating applies identically on both exposure paths: advertised
(mounted-proxy) via transform + middleware, and lazy-wrapped (via the
dispatcher) inside `call_tool`. A tool has ONE name on both, the one the
policy uses: `ops__get_status`, where the upstream is everything before the
first `__`. An upstream's name may therefore not contain `__` or end in `_`;
the gateway does not start with one that does.

## Configuration

| file / env | purpose |
|---|---|
| `upstreams.json` / `STRATIGATE_UPSTREAMS` | upstream MCP servers |
| `policy.yaml` / `STRATIGATE_POLICY` | the policy — a file **or a directory** (absent ⇒ plain proxy; `STRATIGATE_POLICY=""` forces off) |
| `STRATIGATE_DB` | SQLite path (default `stratigate.db` here). Holds real values, hidden ones included; created 0600 (see "The call record holds real values") |
| `STRATIGATE_DEV` | dev mode: in-memory sessions, nothing persisted to disk |
| `STRATIGATE_MAX_OPEN_SESSIONS` | how many sessions root, or any one profile, may have open at once (default 200; `0` = no limit). Past it `open_session` is refused with `SESSION_LIMIT` until one is closed. Closed sessions are not counted, and are still kept in memory until the gateway restarts |
| `inject.json` / `STRATIGATE_INJECT` | extra operator-defined schema decoration |
| `STRATIGATE_LAZY` | **default off** — upstreams are passthrough (tools advertised directly). Set truthy to lazy-wrap all upstreams (hide behind the dispatcher); override per upstream with `"lazy": true`/`false` in `upstreams.json` |
| `STRATIGATE_AUTH_TOKEN` | bearer credential required on the MCP endpoint (comma/newline-separated to accept several during rotation); unset ⇒ open endpoint (local dev) |
| `STRATIGATE_AUTH_TOKEN_FILE` | same, one token per line from a file (the k8s Secret-mount shape); wins over the inline var |

The gate also serves unauthenticated health probes: `GET /healthz` (liveness)
and `GET /readyz` (readiness — engine installed + store answering when gated).
See [deploy/k8s/](deploy/k8s/) for the containerized deployment that uses both.

## The call record holds real values

Hiding (`hide_params`, `inject_args`, `redact_result`, stand-ins) decides
what the **model** is shown. It does not change what is **recorded**. The
call record keeps every argument and result as the upstream saw them,
because injected arguments and `requires` are resolved from it. Treat it as
an audit log of real values:

- **Whoever can read the database file can read everything the policy
  hides.** The gateway creates `STRATIGATE_DB` readable by its own user only
  (mode 0600) and resets a looser mode when it opens the file. Keep its
  folder, volume and backups just as private.
- **The admin token grants the same.** `GET /admin/ledger` (and the
  per-profile form) returns the record unmasked. Hand the admin token only
  to people who may see vaulted values.
- **So does the control socket**, which is open to the gateway's own user
  and carries no credential.
- The model's own `get_ledger` is filtered and never shows these values.

## Approvals

A policy can hold calls until they are approved: steps under `approved_by`,
or any call of a tool whose rule names an `approval` (see TMSPL's
`POLICY-AUTHORING.md`). The model declares the calls with their arguments
(`declare_actions`); the gateway queues one **request** for each approval the
declaration needs, and nothing in it runs until every request is approved.
One denial closes the declaration and withdraws its other requests.

There are two ways to decide a request, and both are always available:

| who | endpoint | credential | recorded as |
|---|---|---|---|
| a person | `GET /admin/approvals`, `POST /admin/approvals/{id}/approve` or `/deny` (body: `by`, `comment`); per profile under `/admin/profiles/{name}/approvals…` | the admin token | `human` |
| a reviewing model | the MCP endpoint `/approve/mcp` (tools `list_requests`, `get_request`, `decide`) | a key with the approval role | `reviewer` |

What a reviewer's decision is worth is the policy's `approval_mode`:

| | reviewer approves | reviewer denies | person approves / denies |
|---|---|---|---|
| `hitl` (default) | not taken; still waiting | not taken; still waiting | final |
| `hotl` | approved | goes to a person; still waiting | final |

**The approval role.** A key has it when it is listed under `approve` in the
profiles config. `approve` is not a profile: it takes keys and nothing else.

```json
{
  "ops":     {"upstreams": ["ops"], "auth_token_file": "/secrets/ops-token"},
  "approve": {"auth_token_file": "/secrets/approve-keys"}
}
```

- With no `approve` entry, or no keys in it, `/approve/mcp` refuses every
  connection. It never runs open, even when the rest of the gateway does.
- A key that is also the admin token, the gateway-wide token or a profile's
  token does not carry the role: whoever can ask for a call must not be able
  to approve it with the same credential. Such a key is reported at startup
  (`approve.key_refused` in the admin log) and refused, and the check is made
  again on every request.
- A decision records a fingerprint of the key (`key:<12 hex>`), never the key.

**What a policy asks of a tool's arguments is shown to the model.** A rule's
`args` (TMSPL's `POLICY-AUTHORING.md`, "What the call may be given") is
written into the input schema the gateway advertises for the tool: an allowed
list as `enum`, a bound as `maximum` or `minimum`, a required argument under
`required`, and the rest, with the rule's `note`, as a sentence in the
argument's description marked `[policy]`. The schema is advice; a call that
ignores it is refused with `ARG_CONDITION_UNMET`. What the tool's own schema
shows about those conditions (an argument the tool does not have; a condition
that is skipped when the argument is left out) is recorded in the admin log
as `policy.arg_condition_warning`, once for each finding under each policy
version.

**Who is calling: a name beside the key.** A key file is a membership list,
one key per line, and a line may give the caller's name and may hold the
key's SHA-256 in place of the key:

```
alice: sha256:5e88...          # a name and a hashed key
ci-agent: 9b74...              # a name and a plain key
3f1a...                        # no name: the caller is recorded as "gate"
```

- The name is recorded on the session the caller opens and on every ledger
  entry it makes, and is shown on an approval request (`requested_by`).
- **A session belongs to the name that opened it.** Its id, or the id of one
  of its executions, presented under another name is refused
  (`NOT_YOUR_SESSION`). Keys with no name are all the one caller `gate`.
- **Whoever asks for a call does not approve it.** An approval key with the
  same name as the requester cannot decide that request (`OWN_REQUEST`).
- One name may have several keys (to rotate one). One key under two names
  does not load.
- **The file is re-read when it changes:** add a line to grant, delete it to
  revoke, no restart. A file that has become empty or malformed keeps the
  last good list and is logged (`auth.reload_refused`). Keys given in an
  environment variable cannot change while the gateway runs.
- To hash a key: `printf %s "$KEY" | sha256sum`.

The gateway has no users: a name is a label on a key. The policy never sees
it (dev-notes 0015 and 0019).

**Things to know.**

- A request's id is `<bundle id>.<n>`. A declaration that needs two approvals
  is two rows with the same `bundle_id`.
- A row's status is `pending`, `approved`, `denied`, `expired` or `withdrawn`.
  An approval's `expires` (seconds) is enforced: a request past its deadline
  is denied before anything is listed or decided.
- A reviewer's `list_requests` shows only what a reviewer can still decide.
  Requests waiting on a person carry `needs_person` and the reviewer's note.
- The queue is kept in memory: requests that are pending when the gateway
  restarts are lost.

## Caveats (v1)

- The injected gate args are literally `execution_id` and `reason`; an
  upstream tool with an arg of the same name will have it swallowed —
  rename upstream or classify that tool `open`/`logged`.
- Vault redaction applies to gated tools' JSON-shaped results; a plain-text
  result can't be path-redacted (classify such tools carefully). Don't write
  `requires` binding clauses against redacted paths: the model could not
  send a value it was never shown. (A refusal never repeats a recorded
  value.)
- A rehydrated result whose stored copy was truncated past the 32 KB cap
  can't be re-parsed; LLM-facing views of it are withheld when redaction
  rules apply.
- `required_call_result_path` is evaluated against the JSON-friendly serialization of
  the upstream result (fastmcp's single-key `{"result": ...}` envelope is
  unwrapped). Check `get_ledger` output when authoring clauses.
- Results stored in the ledger are capped at 32 KB; after a restart,
  prerequisite checks on a rehydrated execution evaluate the stored copy.
- Failed upstream calls are ledgered but do not advance steps or burn
  budgets.
- **A policy judges a call by the tool's name, not by what its arguments
  make it do.** A tool that picks its action from its arguments
  (`run_sql(query)`, `shell(command)`, an upstream's own
  `call_tool(name, arguments)`) is one name over many actions, and a rule
  on a narrower tool does not reach it. Nothing in MCP marks such a tool,
  so the gateway cannot find them for you. It recognises one case by name:
  an upstream that lists both `find_tools` and `call_tool` has those two
  tools hidden and refused (`UPSTREAM_DISPATCHER_BLOCKED`) unless its entry
  in `upstreams.json` sets `"allow_dispatcher": true`. A dispatcher under
  any other name, and every other broad tool, is yours to class `blocked`,
  put under an approval, or constrain by its arguments. See "Anti-patterns"
  in TMSPL's `POLICY-AUTHORING.md`.

## Sandbox policy testing

`sandbox.py` builds a fully-functional gate in memory — real engine, real
DSL, `:memory:` store, built-in mock upstreams (`mock__status`, `mock__fix`,
`mock__echo`, `mock__approve`, `mock__fail`) — for CI and dry-runs. No k8s,
no files, sub-second teardown:

```python
from fastmcp import Client
from sandbox import create_sandbox

sb = create_sandbox(POLICY_YAML)          # raises PolicyError if incoherent
async with Client(sb.mcp) as c:
    pv = (await c.call_tool("get_policy", {})).data["policy_version"]
    await c.call_tool("open_session", {"goal": "ci", "reason": "ci",
                                       "policy_version": pv})
    ...                                    # assert allow/refuse outcomes
rows, total = sb.store.fetch_calls()       # assert on the ledger
sb.close()
```

CI recipe: parametrize a pytest over your policy corpus, create a sandbox
per policy, drive the expected allow/refuse sequences, and fail the build on
drift — see [tests/test_sandbox.py](tests/test_sandbox.py) for the harness
patterns. `sandbox_host.py` serves the same sandboxes over HTTP for the
console playground.
