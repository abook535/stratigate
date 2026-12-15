"""Who is calling, and whose a session is (dev-note 0015, phase 2).

The gateway knows a NAME for the caller: the label beside the key the
connection came in on (authn.py). It has no users. The name is put on the
session when it is opened and on every ledger entry the caller makes, and a
session belongs to the name that opened it: its id presented under another
name is refused.

The policy engine never sees the name. Everything here is the gateway's.

  - A gate that runs open has no caller, and nothing is recorded or checked.
  - Every key with no name is the one caller "gate", so such keys share
    sessions with each other, as they always did.
"""

from __future__ import annotations

import json

from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_access_token

from gwrefusals import GATEWAY_REFUSALS


def current_caller() -> str | None:
    """The name this request came in under, or None: an open gate, or
    something the gateway did itself outside any request."""
    try:
        access = get_access_token()
    except Exception:
        return None
    name = getattr(access, "client_id", None) if access is not None else None
    return name or None


def remember(host, session_id: str | None) -> None:
    """The caller that opened a session is its owner."""
    caller = current_caller()
    if session_id and caller is not None:
        host.owners.setdefault(session_id, caller)


def require_owner(host, *, session_id: str | None = None,
                  execution_id: str | None = None) -> None:
    """Refuse a call that names a session, or an execution of one, opened
    under another name. A session the gateway has no owner for (opened while
    the gate ran open, or unknown to it) is left to the engine to judge."""
    caller = current_caller()
    if caller is None:
        return
    if session_id is None and isinstance(execution_id, str):
        session_id = host.gate.session_of(execution_id)
    owner = host.owners.get(session_id) if isinstance(session_id, str) else None
    if owner is None or owner == caller:
        return
    refusal = GATEWAY_REFUSALS["NOT_YOUR_SESSION"]
    # Who the owner is, is not said: a name is not the asker's to learn.
    raise ToolError(json.dumps({
        "stratigate_refusal": "NOT_YOUR_SESSION",
        "message": refusal.meaning,
        "recovery": refusal.recovery}))
