"""The approval queue per request, and the reviewer's endpoint `/approve/mcp`.

Decided in dev-notes/0012-approvals-on-rules.md: two ways to decide (the
admin API, a person; `/approve/mcp`, a reviewing model), a key that carries
the approval role and nothing else, an endpoint that never runs open, and an
expiry the gateway enforces.
"""

import json

import pytest
import yaml
from fastmcp import Client
from fastmcp.exceptions import ToolError
from fastmcp.server.auth.auth import AccessToken
from starlette.testclient import TestClient

import approve
import build
import profiles
import router
import upstreams
from host import Approvals
from store import Store
from tmspl.gate import Gate
from tmspl.model import Policy

POLICY = """
classification: {default: gated}
approvals:
  change: {expires: 60}
  security: {}
patterns:
  - name: fix
    steps:
      - approved_by: change
        steps: [{name: act, tools: [ops__drain, ops__restart]}]
rules:
  ops__drain: {approval: security}
"""

DRAIN = {"tool": "ops__drain", "args": {"node": "n7"}}
RESTART = {"tool": "ops__restart", "args": {}}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _queue(mode: str = "hitl", actions=(DRAIN,)):
    policy = Policy.model_validate(yaml.safe_load(
        POLICY + f"approval_mode: {mode}\n"))
    gate = Gate(policy, None, tools=["ops__drain", "ops__restart"])
    clock = Clock()
    queue = Approvals(gate, clock)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    eid = gate.start_pattern(sid, "fix", "r")["execution_id"]
    declared = gate.declare_bundle(eid, list(actions), "r")
    for due in declared.due:
        queue.add(due)
    return gate, queue, clock, eid, declared


def _refused(gate, eid, tool="ops__drain"):
    from tmspl.gate import CallContext
    refusal = gate.begin_call(tool, {}, CallContext(eid, "r")).refusal
    return refusal.code if refusal else None


# ---- the queue ------------------------------------------------------------------

def test_each_approval_a_declaration_needs_is_its_own_row():
    _, queue, _, _, declared = _queue()
    rows = queue.list("pending")
    assert [r["name"] for r in rows] == ["change", "security"]
    assert {r["bundle_id"] for r in rows} == {declared["bundle_id"]}
    assert [r["id"] for r in rows] == [
        a["request_id"] for a in declared["approvals"]]
    assert all(r["mode"] == "hitl" and not r["needs_person"] for r in rows)


def test_a_denial_withdraws_the_declaration_s_other_requests():
    gate, queue, _, eid, _ = _queue()
    change, security = queue.list("pending")
    out = queue.decide(security["id"], False, by="sam", note="no")
    assert out["status"] == "denied" and out["decided_as"] == "human"
    assert queue.get(change["id"])["status"] == "withdrawn"
    assert queue.list("pending") == []
    with pytest.raises(ValueError, match="already withdrawn"):
        queue.decide(change["id"], True)
    assert _refused(gate, eid) == "APPROVAL_DENIED"


def test_a_request_past_its_deadline_cannot_be_approved():
    """Finding 23: the expiry was shown and never enforced."""
    gate, queue, clock, eid, _ = _queue(actions=(RESTART,))
    [row] = queue.list("pending")
    assert row["expires_at"] == clock.now + 60
    clock.now += 61
    with pytest.raises(ValueError, match="already expired"):
        queue.decide(row["id"], True, by="sam")
    lapsed = queue.get(row["id"])
    assert (lapsed["status"], lapsed["decided_by"]) == ("expired", "expiry")
    assert queue.list("pending") == []
    assert _refused(gate, eid, "ops__restart") == "APPROVAL_DENIED"


def test_an_expiry_withdraws_the_other_requests_too():
    _, queue, clock, _, _ = _queue()
    change, security = queue.list("pending")      # only `change` has a deadline
    assert security["expires_at"] is None
    clock.now += 61
    assert queue.sweep() == [change["id"]]
    assert queue.get(security["id"])["status"] == "withdrawn"


def test_a_reviewer_s_word_under_each_mode():
    _, queue, _, _, _ = _queue("hitl", actions=(RESTART,))
    [row] = queue.list("pending")
    out = queue.decide(row["id"], True, by="key:abc", who="reviewer")
    assert out["verdict"]["verdict"] == "refused" and out["status"] == "pending"

    gate, queue, _, eid, _ = _queue("hotl", actions=(RESTART,))
    [row] = queue.list("pending")
    out = queue.decide(row["id"], False, by="key:abc", note="risky",
                       who="reviewer")
    assert out["verdict"]["verdict"] == "needs_person"
    waiting = queue.get(row["id"])
    assert (waiting["status"], waiting["needs_person"],
            waiting["reviewer_note"]) == ("pending", True, "risky")
    out = queue.decide(row["id"], True, by="sam")          # a person: final
    assert (out["status"], out["decided_as"]) == ("approved", "human")
    assert _refused(gate, eid, "ops__restart") is None


# ---- who carries the approval role -------------------------------------------------

@pytest.fixture
def keys(monkeypatch):
    """Configure the gateway's credentials for one test."""
    def configure(approve_keys, *, profile=(), admin="", gate_wide=""):
        config = {"ops": {"upstreams": ["toy"], "policy": None,
                          "auth_tokens": list(profile) or ["ops-only"]}}
        if approve_keys is not None:
            config["approve"] = {"auth_tokens": list(approve_keys)}
        monkeypatch.setattr(profiles, "PROFILES", profiles._build(config))
        monkeypatch.setattr(profiles, "APPROVE_DEF", profiles.approve_def(config))
        monkeypatch.delenv("STRATIGATE_ADMIN_TOKEN_FILE", raising=False)
        monkeypatch.delenv("STRATIGATE_AUTH_TOKEN_FILE", raising=False)
        monkeypatch.setenv("STRATIGATE_ADMIN_TOKEN", admin)
        monkeypatch.setenv("STRATIGATE_AUTH_TOKEN", gate_wide)
    return configure


async def _accepts(token: str) -> bool:
    return await approve.ApproverVerifier().verify_token(token) is not None


async def test_with_no_keys_the_endpoint_accepts_nobody(keys):
    keys(None)
    assert not await _accepts("") and not await _accepts("anything")
    assert approve.report_keys() == {"keys": 0, "refused": {}}


async def test_a_listed_key_is_accepted_and_no_other(keys):
    keys(["rev-1", "rev-2"])
    assert await _accepts("rev-1") and await _accepts("rev-2")
    assert not await _accepts("rev-3") and not await _accepts("ops-only")
    token = await approve.ApproverVerifier().verify_token("rev-1")
    assert token.client_id == "approver:" + approve.fingerprint("rev-1")
    assert "rev-1" not in token.client_id


@pytest.mark.parametrize("shared,where", [
    ({"profile": ["both"]}, "profile 'ops'"),
    ({"admin": "both"}, "the admin token"),
    ({"gate_wide": "both"}, "the gateway-wide token"),
])
async def test_a_key_that_opens_anything_else_does_not_carry_the_role(
        keys, shared, where):
    keys(["both", "rev-1"], **shared)
    assert not await _accepts("both")
    assert await _accepts("rev-1")              # the other key is unaffected
    report = approve.report_keys()
    assert report == {"keys": 1,
                      "refused": {approve.fingerprint("both"): [where]}}


async def test_the_role_is_checked_again_when_other_tokens_change(keys):
    keys(["rev-1"])
    assert await _accepts("rev-1")
    keys(["rev-1"], profile=["rev-1"])          # the same key now opens `ops`
    assert not await _accepts("rev-1")


def test_the_approve_entry_takes_keys_and_nothing_else():
    with pytest.raises(ValueError, match="only auth_token_file and"):
        profiles.approve_def({"approve": {"upstreams": ["toy"]}})
    assert profiles.approve_def({}) is None
    assert "approve" not in profiles._build({"approve": {"auth_tokens": ["k"]}})


# ---- over HTTP: it is mounted, and closed without a key -----------------------------

@pytest.fixture
def root_gate(tmp_path, test_policy):
    gate = build.build_gate(policy=test_policy,
                            store=Store(tmp_path / "root.db"),
                            upstreams=upstreams.ROOT_VIEW, name="stratigate")
    yield gate
    gate.close()


@pytest.mark.parametrize("configured", [None, ["rev-1"]])
def test_approve_mcp_refuses_a_connection_without_a_key_that_has_the_role(
        keys, root_gate, configured):
    keys(configured)
    subs = router.build_all(root_gate, auth=None)     # the rest runs open
    client = TestClient(router.build_router(subs, "streamable-http"))
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert client.post("/approve/mcp", json=body).status_code == 401
    for token in ("wrong", "ops-only"):
        r = client.post("/approve/mcp", json=body,
                        headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401


# ---- the reviewer's tools ----------------------------------------------------------

@pytest.fixture
def reviewing(keys, monkeypatch):
    """A reviewer connected with the key `rev-1`, and one profile's queue."""
    keys(["rev-1"])
    made = {}

    def start(mode="hotl", key="rev-1"):
        gate, queue, clock, eid, declared = _queue(mode, actions=(RESTART,))
        made.update(gate=gate, queue=queue, eid=eid)
        monkeypatch.setattr(approve, "_queues", lambda: {"ops": queue})
        monkeypatch.setattr(approve, "get_access_token", lambda: AccessToken(
            token=key, client_id="x", scopes=[]) if key else None)
        return made
    return start


async def _tool(name, **args):
    async with Client(approve.mcp) as client:
        return (await client.call_tool(name, args)).data


async def test_a_reviewer_sees_what_is_waiting_and_approves_it(reviewing):
    made = reviewing("hotl")
    [row] = await _tool("list_requests")
    assert (row["profile"], row["name"], row["mode"]) == ("ops", "change", "hotl")
    assert row["payload"]["actions"][0]["tool"] == "ops__restart"
    out = await _tool("decide", profile="ops", request_id=row["id"], approve=True)
    assert (out["verdict"], out["status"]) == ("approved", "approved")
    decided = made["queue"].get(row["id"])
    # a fingerprint of the key is recorded, never the key
    assert decided["decided_by"] == "key:" + approve.fingerprint("rev-1")
    assert decided["decided_as"] == "reviewer" and "rev-1" not in str(decided)
    assert _refused(made["gate"], made["eid"], "ops__restart") is None


async def test_a_reviewer_s_denial_sends_the_request_to_a_person(reviewing):
    made = reviewing("hotl")
    [row] = await _tool("list_requests")
    out = await _tool("decide", profile="ops", request_id=row["id"],
                      approve=False, note="too broad")
    assert (out["verdict"], out["status"]) == ("needs_person", "pending")
    assert made["queue"].get(row["id"])["needs_person"] is True
    assert _refused(made["gate"], made["eid"], "ops__restart") == "BUNDLE_UNAPPROVED"


async def test_a_reviewer_is_listed_only_what_it_can_decide(reviewing):
    reviewing("hitl")
    assert await _tool("list_requests") == []
    [row] = await _tool("list_requests", include_waiting_on_a_person=True)
    assert row["reviewable"] is False

    reviewing("hotl")
    [row] = await _tool("list_requests")
    assert row["reviewable"] is True
    await _tool("decide", profile="ops", request_id=row["id"], approve=False)
    assert await _tool("list_requests") == []          # it waits on a person now
    [row] = await _tool("list_requests", include_waiting_on_a_person=True)
    assert (row["reviewable"], row["needs_person"]) == (False, True)
    seen = await _tool("get_request", profile="ops", request_id=row["id"])
    assert seen["reviewable"] is False


async def test_with_a_person_in_the_loop_a_reviewer_decides_nothing(reviewing):
    made = reviewing("hitl")
    [row] = await _tool("list_requests", include_waiting_on_a_person=True)
    out = await _tool("decide", profile="ops", request_id=row["id"], approve=True)
    assert out["verdict"] == "refused" and "hitl" in out["message"]
    assert made["queue"].get(row["id"])["status"] == "pending"


@pytest.mark.parametrize("key", [None, "ops-only", "stale"])
async def test_a_decision_needs_the_role_at_the_moment_it_is_made(reviewing, key):
    reviewing("hotl", key=key)
    for name, args in (("list_requests", {}),
                       ("decide", {"profile": "ops", "request_id": "x",
                                   "approve": True})):
        with pytest.raises(ToolError, match="NOT_AN_APPROVER"):
            await _tool(name, **args)


async def test_an_unknown_request_and_a_decided_one_are_refused(reviewing):
    reviewing("hotl")
    with pytest.raises(ToolError, match="UNKNOWN_APPROVAL"):
        await _tool("decide", profile="ops", request_id="nope", approve=True)
    with pytest.raises(ToolError, match="UNKNOWN_PROFILE"):
        await _tool("decide", profile="other", request_id="x", approve=True)
    [row] = await _tool("list_requests")
    await _tool("decide", profile="ops", request_id=row["id"], approve=True)
    with pytest.raises(ToolError, match="APPROVAL_DECIDED"):
        await _tool("decide", profile="ops", request_id=row["id"], approve=True)


# ---- a reviewer connected over HTTP, through the router -----------------------------

def _rpc(client, key, body, session=None):
    headers = {"Authorization": f"Bearer {key}",
               "Accept": "application/json, text/event-stream"}
    if session:
        headers["mcp-session-id"] = session
    r = client.post("/approve/mcp", json=body, headers=headers)
    assert r.status_code in (200, 202), (r.status_code, r.text)
    payload = None
    for line in r.text.splitlines():            # a JSON body, or one SSE event
        if line.startswith("data:"):
            payload = json.loads(line[5:])
    if payload is None and r.text.strip():
        payload = r.json()
    return r, payload


def test_a_reviewer_connects_with_its_key_and_decides_a_request(
        keys, root_gate, monkeypatch):
    """The whole way in: the router's mount, its lifespan, the key check and
    the fingerprint taken from the connection's own key."""
    keys(["rev-1"])
    gate, queue, _, eid, _ = _queue("hotl", actions=(RESTART,))
    monkeypatch.setattr(approve, "_queues", lambda: {"ops": queue})
    subs = router.build_all(root_gate, auth=None)
    try:
        with TestClient(router.build_router(subs, "streamable-http")) as client:
            r, hello = _rpc(client, "rev-1", {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "0"}}})
            assert hello["result"]["serverInfo"]["name"] == "stratigate-approve"
            session = r.headers.get("mcp-session-id")
            _rpc(client, "rev-1", {"jsonrpc": "2.0",
                                   "method": "notifications/initialized"}, session)

            def call(name, args, id_):
                _, out = _rpc(client, "rev-1", {
                    "jsonrpc": "2.0", "id": id_, "method": "tools/call",
                    "params": {"name": name, "arguments": args}}, session)
                assert not out["result"].get("isError"), out
                return out["result"]["structuredContent"]

            [row] = call("list_requests", {}, 2)["result"]
            assert (row["profile"], row["name"]) == ("ops", "change")
            done = call("decide", {"profile": "ops", "request_id": row["id"],
                                   "approve": True, "note": "fine"}, 3)
            assert done["verdict"] == "approved"
    finally:
        for sub in subs.values():
            if sub.name != "root":
                sub.close()
    decided = queue.get(row["id"])
    assert decided["decided_by"] == "key:" + approve.fingerprint("rev-1")
    assert decided["decided_as"] == "reviewer"
    assert _refused(gate, eid, "ops__restart") is None


# ---- named and hashed approver keys (dev-notes 0015 phase 1, 0019) ------------------

import hashlib


def _sha(key: str) -> str:
    return "sha256:" + hashlib.sha256(key.encode()).hexdigest()


async def test_an_approver_key_may_be_named_and_hashed(keys):
    keys(["sam: " + _sha("rev-1"), "rev-2"])
    assert await _accepts("rev-1") and await _accepts("rev-2")
    assert not await _accepts(_sha("rev-1")) and not await _accepts("sam")
    assert approve.report_keys() == {"keys": 2, "refused": {}}


@pytest.mark.parametrize("approver,caller", [
    ("both", _sha("both")),              # the caller's copy is hashed
    (_sha("both"), "both"),              # the approver's copy is hashed
    ("sam: " + _sha("both"), "alice: both"),
])
async def test_a_shared_key_is_found_however_each_copy_is_written(keys, approver, caller):
    keys([approver, "rev-1"], profile=[caller])
    assert not await _accepts("both")
    assert await _accepts("rev-1")
    assert approve.report_keys()["refused"] == {approve.fingerprint("both"): ["profile 'ops'"]}


async def test_a_named_approver_is_recorded_by_name_and_fingerprint(reviewing, keys):
    keys(["sam: " + _sha("rev-1")])
    made = reviewing("hotl")
    [row] = await _tool("list_requests")
    await _tool("decide", profile="ops", request_id=row["id"], approve=True)
    decided = made["queue"].get(row["id"])
    assert decided["decided_by"] == f"sam (key:{approve.fingerprint('rev-1')})"
    assert "rev-1" not in str(decided)


# ---- whoever asks for a call does not approve it (dev-note 0019) -------------------

def _asked_by(made, name):
    """Say the session behind the waiting request was opened under `name`,
    as the gateway records when a named caller opens one."""
    for row in made["queue"].list("pending"):
        made["queue"]._rows[row["id"]]["requested_by"] = name


def test_a_stored_request_carries_the_name_the_session_was_opened_under():
    policy = Policy.model_validate(yaml.safe_load(POLICY + "approval_mode: hotl\n"))
    gate = Gate(policy, None, tools=["ops__drain", "ops__restart"])
    owners = {}
    queue = Approvals(gate, Clock(), owners=owners)
    sid = gate.open_session("g", "r", gate.policy_version)["gate_session_id"]
    owners[sid] = "alice"
    eid = gate.start_pattern(sid, "fix", "r")["execution_id"]
    for due in gate.declare_bundle(eid, [DRAIN], "r").due:
        queue.add(due)
    assert {r["requested_by"] for r in queue.list("pending")} == {"alice"}
    # the policy engine's own request never held the name
    assert all("alice" not in str(r["payload"]) for r in queue.list("pending"))
    # with no named caller there is nothing to carry
    _, plain, _, _, _ = _queue()
    assert {r["requested_by"] for r in plain.list("pending")} == {None}


async def test_a_key_with_the_requester_s_name_cannot_decide_the_request(reviewing, keys):
    keys(["alice: " + _sha("rev-1"), "sam: rev-2"])
    made = reviewing("hotl")
    _asked_by(made, "alice")
    [row] = await _tool("list_requests")
    assert row["requested_by"] == "alice"                       # the reviewer is shown who asked
    for approve_it in (True, False):
        with pytest.raises(ToolError, match="OWN_REQUEST.*made under the name 'alice'"):
            await _tool("decide", profile="ops", request_id=row["id"], approve=approve_it)
    assert made["queue"].get(row["id"])["status"] == "pending"  # nothing was decided
    assert _refused(made["gate"], made["eid"], "ops__restart") == "BUNDLE_UNAPPROVED"


async def test_another_name_decides_it_and_is_recorded(reviewing, keys):
    keys(["alice: rev-0", "sam: " + _sha("rev-1")])
    made = reviewing("hotl")
    _asked_by(made, "alice")
    [row] = await _tool("list_requests")
    out = await _tool("decide", profile="ops", request_id=row["id"], approve=True)
    assert out["verdict"] == "approved"
    decided = made["queue"].get(row["id"])
    assert decided["decided_by"] == f"sam (key:{approve.fingerprint('rev-1')})"
    assert decided["requested_by"] == "alice"


async def test_an_approver_key_with_no_name_is_held_to_the_key_rule_only(reviewing, keys):
    """An unnamed approver key has no name to compare, and "gate" (every
    unnamed caller) is not a person: the rule that a key cannot both ask and
    approve is what holds there, as before."""
    made = reviewing("hotl")                                    # the key rev-1, no name
    _asked_by(made, "gate")
    [row] = await _tool("list_requests")
    out = await _tool("decide", profile="ops", request_id=row["id"], approve=True)
    assert out["verdict"] == "approved"
