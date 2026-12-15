"""What the gateway holds for one gated profile.

The policy language and its engine are TMSPL (`tmspl.gate.Gate`). A `GateHost`
is everything the gateway keeps beside one: the policy now in force, the names
of the upstreams, the record it writes, and the approval requests waiting for
a person. `current.current_engine()` returns the GateHost serving the request.

RULE: the gateway uses a Gate's published surface and nothing under it.
`host.gate.engine` is not to be touched from gateway code. If the gateway needs
something the surface does not offer, the surface is changed, in tmspl/.
"""

from __future__ import annotations

import sys
import time
from typing import Any, Callable, Iterable

from tmspl.gate import Gate
from tmspl.model import Policy

import adminlog
import toolnames


class Approvals:
    """Approval requests a policy has asked for, waiting to be decided.

    TMSPL hands each request to its host as a due call of kind "approval"
    and takes the decision back through `gate.report_approval`. One
    declaration can need several approvals; each is its own request, with
    its own row here. Keeping the requests, listing them, saying who decided
    and timing them out is the host's part.

    A row's status is pending, approved, denied, expired (its time ran out;
    reported to the gate as denied) or withdrawn (another request of the
    same declaration was denied, so this one is no longer needed).
    """

    def __init__(self, gate: Gate, clock: Callable[[], float] = time.time,
                 owners: dict[str, str] | None = None):
        self._gate = gate
        self._clock = clock
        # session id -> the caller that opened it (callers.py)
        self._owners = owners if owners is not None else {}
        self._rows: dict[str, dict] = {}        # by id, in the order asked

    def add(self, due: Any) -> dict:
        payload = dict(due.arguments or {})
        now = self._clock()
        expires = payload.get("expires")
        row = {
            "id": due.id,
            "bundle_id": payload.get("bundle_id"),
            "name": due.linkage,
            "status": "pending",
            "mode": payload.get("mode", "hitl"),
            # a reviewer refused it (hotl): only a person can decide it now
            "needs_person": False,
            "reviewer_note": None,
            "session_id": due.session_id,
            "execution_id": due.execution_id,
            # Who asked: the name the session was opened under, when the
            # caller had one (dev-note 0019). The gateway adds it; the
            # policy engine built the request and never saw a name.
            "requested_by": self._owners.get(due.session_id),
            "payload": payload,
            "created_at": now,
            "expires_at": (now + expires) if expires else None,
            "decided_at": None,
            "decided_by": None,
            "decided_as": None,                 # "human" | "reviewer"
            "note": None,
        }
        self._rows.setdefault(due.id, row)
        return self._rows[due.id]

    def _withdraw(self, ids: Iterable[str]) -> None:
        for other in ids or ():
            row = self._rows.get(other)
            if row is not None and row["status"] == "pending":
                row.update(status="withdrawn", decided_at=self._clock())

    def sweep(self) -> list[str]:
        """Deny every pending request whose time has run out. Run before
        anything is listed or decided, so a stale request cannot be approved
        after its deadline. Returns the ids that lapsed."""
        now = self._clock()
        lapsed = []
        for row in list(self._rows.values()):
            if row["status"] != "pending" or row["expires_at"] is None \
                    or now < row["expires_at"]:
                continue
            note = "the request expired before it was decided"
            try:
                verdict = self._gate.report_approval(
                    row["id"], False, "expiry", note)
            except Exception as exc:        # the gate no longer awaits it
                verdict = {}
                note = f"{note} ({exc})"
            row.update(status="expired", decided_at=now, decided_by="expiry",
                       note=note)
            self._withdraw(verdict.get("withdrawn"))
            lapsed.append(row["id"])
        return lapsed

    def list(self, status: str | None = None) -> list[dict]:
        self.sweep()
        return [dict(r) for r in self._rows.values()
                if status is None or r["status"] == status]

    def get(self, approval_id: str) -> dict | None:
        self.sweep()
        row = self._rows.get(approval_id)
        return dict(row) if row else None

    def decide(self, approval_id: str, approved: bool, by: str = "",
               note: str = "", who: str = "human") -> dict:
        """Give one decision to the gate and record what came of it. `who`
        is "human" (a person) or "reviewer" (a reviewing model); the
        policy's approval_mode says what a reviewer's word is worth, and the
        gate applies it. Raises KeyError for an id that was never asked for,
        ValueError for one that is no longer pending.

        The row returned carries "verdict", what the gate made of it:
        approved, denied, needs_person (a reviewer refused; it waits on a
        person) or refused (a reviewer's decision was not taken)."""
        self.sweep()
        row = self._rows.get(approval_id)
        if row is None:
            raise KeyError(approval_id)
        if row["status"] != "pending":
            raise ValueError(f"approval {approval_id} is already "
                             f"{row['status']}")
        verdict = self._gate.report_approval(approval_id, approved, by, note,
                                             who)
        outcome = verdict["verdict"]
        if outcome == "needs_person":
            row.update(needs_person=True, reviewer_note=note or None)
        elif outcome in ("approved", "denied"):
            row.update(status=outcome, decided_at=self._clock(),
                       decided_by=by or None, decided_as=who,
                       note=note or None)
            self._withdraw(verdict.get("withdrawn"))
        return {**dict(row), "verdict": verdict}


class GateHost:
    def __init__(self, policy: Policy, memory: Any = None, *,
                 upstream_names: Callable[[], Iterable[str]] | None = None,
                 view: Any = None,
                 extra_tools: dict[str, Iterable[str]] | None = None):
        """`view` is this profile's slice of the upstream pool (None = the
        whole pool). `extra_tools` are tools registered in-process under a
        namespace and not through an upstream: {namespace: [tool names]}."""
        self.policy = policy
        self.store = memory
        # session id -> the caller that opened it (callers.py). The store
        # keeps the same map, so what it writes down agrees with what is
        # enforced.
        self.owners: dict[str, str] = (
            memory.owners if hasattr(memory, "owners") else {})
        self._upstream_names = upstream_names or (lambda: [])
        self._view = view
        self._extra = {ns: frozenset(f"{ns}__{t}" for t in names)
                       for ns, names in (extra_tools or {}).items()}
        # Nothing registered yet: until sync_tools() has run, no tool exists.
        self.gate = Gate(policy, memory, tools=[])
        self._registered: dict[str, tuple[str, frozenset[str]]] = {}
        self.approvals = Approvals(self.gate, owners=self.owners)
        self._schema_findings_logged: set[tuple] = set()
        self.sync_tools()

    # ---- the real tools ------------------------------------------------------

    def sync_tools(self) -> None:
        """Tell the gate which real tools exist, as the gateway knows it NOW.

        Called when the host is built and before every tool call, so an
        upstream that was added, changed its tools, went down or came back is
        reflected on the next call. It compares what it would register with
        what it last did and touches the gate only for what changed.
        """
        import upstreams
        wanted = dict(upstreams.tool_sources(self._view))
        for ns, names in self._extra.items():
            wanted[ns] = ("complete", names)
        if wanted == self._registered:
            return
        operator = self.gate.operator
        for prefix in set(self._registered) - set(wanted):
            operator.forget_prefix(prefix)
        applied = {}
        for prefix, (status, names) in wanted.items():
            if self._registered.get(prefix) != (status, names):
                try:
                    operator.register_prefix(prefix, sorted(names), status)
                except Exception as exc:
                    print(f"stratigate: cannot register upstream {prefix!r} "
                          f"with the policy engine: {exc}", file=sys.stderr)
                    continue
            applied[prefix] = (status, names)
        self._registered = applied

    def tool_report(self) -> dict:
        """How the tool names the policy uses match the tools that exist."""
        self.sync_tools()
        return self.gate.operator.tool_report()

    # ---- the policy in force ------------------------------------------------

    @property
    def policy_version_id(self) -> str:
        return self.gate.policy_version

    def set_policy(self, policy: Policy, source: str | None = None,
                   reason: str | None = None) -> dict:
        out = self.gate.operator.load_policy(policy, source, reason)
        self.policy = policy
        # What the policy's author is probably not expecting, such as a
        # step whose limit on an argument reaches outside a rule's. The
        # policy is in force; whoever runs the gateway is told.
        for warning in out.get("warnings", ()):
            adminlog.record("policy.warning", message=warning,
                            policy_version=out.get("version_id"), source=source)
        return out

    # ---- names and how a tool is shown --------------------------------------

    def canonicalize(self, name: str) -> str | None:
        return toolnames.canonicalize(name, self._upstream_names())

    def classify(self, canonical: str) -> str:
        return self.gate.describe_tool(canonical).classification

    def hidden(self, canonical: str) -> bool:
        """Blocked, and the policy says blocked tools are not to be shown."""
        return not self.gate.describe_tool(canonical).visible

    def hidden_params_for(self, canonical: str) -> set[str]:
        return set(self.gate.describe_tool(canonical).hidden_params)

    def shown_schema(self, canonical: str, schema: dict | None) -> dict:
        """A gated tool's input schema as the model is shown it: hidden
        parameters removed, and the policy's conditions on its arguments
        written in (dev-note 0020). What the tool's own schema says about
        those conditions is put in the admin log, once for each finding
        under each policy version."""
        for finding in self.gate.schema_findings(canonical, schema):
            seen = (self.gate.policy_version, canonical, finding.message)
            if seen not in self._schema_findings_logged:
                self._schema_findings_logged.add(seen)
                adminlog.record("policy.arg_condition_warning", tool=canonical,
                                code=finding.code, message=finding.message,
                                policy_version=self.gate.policy_version)
        return self.gate.shown_schema(canonical, schema)

    # ---- for whoever runs the gateway, never for the model ------------------

    def probe_store(self) -> None:
        """Ask the store one cheap question, so a store that will not answer
        shows up as a status. The gate itself decides nothing from the store;
        what a wedged store costs is the record."""
        if self.store is not None:
            self.store.probe()

    def open_sessions(self) -> int:
        """How many sessions are open on this gate now."""
        return len(self.gate.operator.sessions(include_closed=False))

    def list_sessions(self, include_closed: bool = False) -> list[dict]:
        return self.gate.operator.sessions(include_closed)

    def repin_session(self, session_id: str):
        return self.gate.operator.repin_session(session_id)
