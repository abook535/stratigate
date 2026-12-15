"""Refusal codes that only the gateway raises.

The policy language's catalogue (tmspl.refusals) holds what its engine can
raise. These are decided by the gateway before the engine is asked anything.
"""

from tmspl.refusals import Refusal

GATEWAY_REFUSALS: dict[str, Refusal] = {
    "TOOL_NOT_IN_PROFILE": Refusal(
        "The tool exists but is not exposed on this connection's profile.",
        "Use a connection whose profile includes it; profiles are chosen "
        "by URL and cannot be changed mid-conversation."),
    "SESSION_LIMIT": Refusal(
        "This gateway already has as many sessions open as it allows.",
        "Close a session you have finished with (close_session), or carry "
        "on in one you already hold. Do not retry open_session in a loop. "
        "An operator can raise the limit (STRATIGATE_MAX_OPEN_SESSIONS)."),
    "NOT_YOUR_SESSION": Refusal(
        "This session was opened by another caller. A session belongs to "
        "the caller that opened it, and so do its executions.",
        "Use a session you opened (open_session), or connect with the key "
        "that opened this one. Its id cannot be used from another key."),
    "UPSTREAM_DISPATCHER_BLOCKED": Refusal(
        "The tool is an upstream's own dispatcher: it runs whichever "
        "operation its arguments name, so the policy cannot judge the call.",
        "Use the tools that are listed. An operator can allow the "
        "dispatcher for that upstream (allow_dispatcher)."),
}
