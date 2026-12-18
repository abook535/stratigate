"""The reviewer's endpoint: `/approve/mcp`.

A policy's approval requests can be decided two ways, and both are kept:

  /admin/approvals   plain HTTP, the admin token. A person. Recorded `human`.
  /approve/mcp       this module: an MCP server for a reviewing model.
                     Recorded `reviewer`.

What a reviewer's word is worth is the policy's `approval_mode`, applied by
TMSPL: under `hitl` it is not taken; under `hotl` its approval stands and its
refusal sends the request on to a person.

Who may connect: only a key with the approval role, which for now means a key
listed under `approve` in the profiles config:

    {"approve": {"auth_token_file": "/secrets/approve-keys"}, ...}

  - With no keys configured the endpoint refuses every connection. It never
    runs open, whatever the rest of the gateway does.
  - A key that is also another profile's token, the gateway-wide token or the
    admin token does not carry the role: whoever asks for a call must not be
    able to approve it with the same credential. Such a key is reported at
    startup and refused, and the check is made again on every request, so it
    also holds for tokens that change while the gateway runs.
  - A decision records a fingerprint of the key that made it, never the key,
    and the name beside the key when it has one.
  - A request shows the name it was made under (`requested_by`), and a key
    with that same name cannot decide it: whoever asks for a call does not
    approve it (dev-note 0019).
"""

from __future__ import annotations

import hmac
import os
from pathlib import Path

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import TokenVerifier
from fastmcp.server.auth.auth import AccessToken
from fastmcp.server.dependencies import get_access_token

import adminlog
import authn
import profiles
from current import current_engine


def fingerprint(key: str) -> str:
    """What is recorded in place of a key: enough to tell two keys apart,
    nothing that helps to guess one."""
    return authn.digest_of(key)[:12]


def _keys_in(raw: str) -> list[authn.Key]:
    """The keys in a key list. A list that cannot be read as one grants
    nothing."""
    try:
        return authn.parse_keys(raw)
    except ValueError:
        return []


def _tokens_of(profile) -> list[authn.Key]:
    if profile is None:
        return []
    out = _keys_in("\n".join(profile.auth_tokens))
    if profile.auth_token_file:
        try:
            out += _keys_in(Path(profile.auth_token_file).read_text())
        except OSError:
            pass                        # unreadable = it grants nothing
    return out


def configured_keys() -> list[authn.Key]:
    """The keys listed under `approve`, read now."""
    return _tokens_of(profiles.APPROVE_DEF)


def _env_tokens(file_var: str, var: str) -> list[authn.Key]:
    path = os.environ.get(file_var)
    try:
        raw = Path(path).read_text() if path else os.environ.get(var, "")
    except OSError:
        raw = ""
    return _keys_in(raw)


def other_credentials() -> dict[str, list[authn.Key]]:
    """Every other credential this gateway accepts, by what it opens."""
    out = {
        "the admin token": _env_tokens("STRATIGATE_ADMIN_TOKEN_FILE",
                                       "STRATIGATE_ADMIN_TOKEN"),
        "the gateway-wide token": _env_tokens("STRATIGATE_AUTH_TOKEN_FILE",
                                              "STRATIGATE_AUTH_TOKEN"),
    }
    for name, profile in profiles.PROFILES.items():
        out[f"profile {name!r}"] = _tokens_of(profile)
    return out


def shared_with(key: authn.Key) -> list[str]:
    """What else the key opens. Every credential is compared, in constant
    time, so the answer does not leak which one matched first. Keys are
    compared by their hashes, so it makes no difference which of them was
    written hashed."""
    hits = []
    for label, others in other_credentials().items():
        matched = False
        for other in others:
            if hmac.compare_digest(key.digest, other.digest):
                matched = True
        if matched:
            hits.append(label)
    return hits


def usable_keys() -> list[authn.Key]:
    return [k for k in configured_keys() if not shared_with(k)]


def report_keys() -> dict:
    """Say, once at startup, what the endpoint will accept and what it will
    not. Returns the same facts for the caller to show."""
    keys = configured_keys()
    refused = {k.fingerprint: shared_with(k) for k in keys if shared_with(k)}
    for print_, where in refused.items():
        adminlog.record("approve.key_refused", key=print_,
                        reason="it is also " + ", ".join(where)
                               + ": a key that can ask for a call cannot "
                                 "also approve it")
    usable = len(keys) - len(refused)
    adminlog.record(
        "approve.ready" if usable else "approve.closed",
        path="/approve/mcp", keys=usable,
        detail="" if usable else
        "no key carries the approval role; every connection is refused")
    return {"keys": usable, "refused": refused}


def _approver_key(token: str) -> authn.Key | None:
    """The approval key a presented credential is, if it carries the role
    now. Every configured key is compared."""
    presented = authn.digest_of(token)
    found = None
    for key in configured_keys():
        if hmac.compare_digest(presented, key.digest):
            found = key
    if found is None or shared_with(found):
        return None
    return found


class ApproverVerifier(TokenVerifier):
    """Accept only a key that carries the approval role NOW: listed under
    `approve`, and not also a credential for anything else. With no such key
    nothing is accepted."""

    async def verify_token(self, token: str) -> AccessToken | None:
        key = _approver_key(token)
        if key is None:
            return None
        return AccessToken(token=token,
                           client_id=f"approver:{key.fingerprint}",
                           scopes=["approve"])


def _queues() -> dict[str, object]:
    """Each profile's approval queue, by profile name."""
    import router
    out = {}
    for name, sub in router.SUBGATEWAYS.items():
        engine = sub.engine
        if engine is not None and getattr(engine, "approvals", None) is not None:
            out[name] = engine.approvals
    if not out:
        engine = current_engine()
        if engine is not None and getattr(engine, "approvals", None) is not None:
            out[profiles.ROOT] = engine.approvals
    return out


def _queue(profile: str):
    queue = _queues().get(profile)
    if queue is None:
        raise ToolError(f"UNKNOWN_PROFILE: no profile {profile!r} has "
                        "approval requests")
    return queue


def _shown(profile: str, row: dict) -> dict:
    return {"profile": profile,
            **{k: row[k] for k in (
                "id", "bundle_id", "name", "status", "mode", "needs_person",
                "session_id", "execution_id", "created_at", "expires_at",
                "payload")},
            # who asked for the calls, when the gateway knows a name
            "requested_by": row.get("requested_by")}


def _reviewer() -> authn.Key:
    """The key this request came in on, checked again: the role is needed
    at the moment of the decision, not only when the connection was made."""
    access = get_access_token()
    presented = access.token if access is not None else ""
    key = _approver_key(presented) if presented else None
    if key is None:
        raise ToolError("NOT_AN_APPROVER: this key does not carry the "
                        "approval role")
    return key


mcp = FastMCP(
    "stratigate-approve", auth=ApproverVerifier(),
    instructions=(
        "You review requests to run tool calls that a policy holds for "
        "approval. list_requests shows what is waiting. Each request shows "
        "the exact calls and arguments that will run, why they were asked "
        "for, and what was done before. Approve only what you would stand "
        "behind; deny what you would not, and say why. What your decision "
        "does depends on the request's mode: under `hotl` your approval "
        "lets the calls run and your denial sends the request to a person; "
        "under `hitl` only a person decides, and you cannot."))


def _reviewable(row: dict) -> bool:
    """Whether a reviewer's decision on this request would be taken: the
    policy lets a reviewer decide, and no reviewer has refused it yet."""
    return row["mode"] == "hotl" and not row["needs_person"]


@mcp.tool
def list_requests(include_waiting_on_a_person: bool = False) -> list[dict]:
    """The approval requests you can decide, for every profile. Requests
    only a person can decide (the policy keeps a person in the loop, or a
    reviewer has already refused them) are left out unless you ask for
    them; each row's `reviewable` says which it is."""
    _reviewer()
    return [{**_shown(profile, row), "reviewable": _reviewable(row)}
            for profile, queue in _queues().items()
            for row in queue.list("pending")
            if include_waiting_on_a_person or _reviewable(row)]


@mcp.tool
def get_request(profile: str, request_id: str) -> dict:
    """One approval request, with everything whoever decides it is shown."""
    _reviewer()
    row = _queue(profile).get(request_id)
    if row is None:
        raise ToolError(f"UNKNOWN_APPROVAL: no approval {request_id!r}")
    return {**_shown(profile, row),
            "reviewable": row["status"] == "pending" and _reviewable(row)}


@mcp.tool
def decide(profile: str, request_id: str, approve: bool, note: str = "") -> dict:
    """Approve or deny one request. `note` is kept with the decision; give
    one when you deny. The reply's `verdict` says what came of it: approved,
    denied, needs_person (your denial sent it to a person) or refused (this
    policy takes a decision only from a person; see `message`)."""
    reviewer = _reviewer()
    # Whoever asked for a call does not approve it. Keys already cannot be
    # shared between the two roles; with names, neither can a person
    # (dev-note 0019). Checked before anything is decided.
    try:
        asked_by = (_queue(profile).get(request_id) or {}).get("requested_by")
    except ToolError:
        asked_by = None
    if reviewer.name and asked_by == reviewer.name:
        adminlog.record("approve.own_request_refused", profile=profile,
                        request=request_id, name=reviewer.name,
                        key=reviewer.fingerprint)
        raise ToolError(
            "OWN_REQUEST: this request was made under the name "
            f"{reviewer.name!r}, the same name as this approval key. "
            "Whoever asks for a call does not approve it; someone else has "
            "to decide this one.")
    # the key's fingerprint always; the name beside it when the key has one
    by = (f"{reviewer.name} (key:{reviewer.fingerprint})" if reviewer.name
          else "key:" + reviewer.fingerprint)
    try:
        row = _queue(profile).decide(request_id, approve, by=by, note=note,
                                     who="reviewer")
    except KeyError:
        raise ToolError(f"UNKNOWN_APPROVAL: no approval {request_id!r}")
    except ValueError as exc:
        raise ToolError(f"APPROVAL_DECIDED: {exc}")
    verdict = row["verdict"]
    adminlog.record("approve.decision", profile=profile, request=request_id,
                    key=by, asked="approve" if approve else "deny",
                    verdict=verdict["verdict"])
    return {"profile": profile, "request_id": request_id,
            "status": row["status"], **verdict}
