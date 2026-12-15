"""Outbound caller substrate (ROADMAP C1 / PLAN §13.3).

The FIRST place stratigate calls out beyond its MCP upstreams. Deliberately
tiny and paranoid:

  * the caller (engine) must have checked the policy's outbound allowlist —
    this module still refuses a non-allowlisted URL as defense in depth;
  * timeouts are bounded (the DSL caps at 60s);
  * every call is ledgered by the engine (kind="validation" / later
    "approval") — this module just transports.

`via: http` is the only transport today; `command` and `mcp_tool` join later
on the same seam (PLAN §13 family).

Tests inject an httpx.MockTransport via set_transport(); pass None to reset.
"""

from typing import Any

import httpx

_transport_override: httpx.AsyncBaseTransport | None = None


def set_transport(transport: httpx.AsyncBaseTransport | None) -> None:
    """Test seam: route outbound calls through a mock transport."""
    global _transport_override
    _transport_override = transport


class OutboundError(Exception):
    """The outbound call failed (network, timeout, non-2xx, non-JSON)."""


async def post_json(url: str, payload: dict, *, timeout: float,
                    allowlist_check) -> Any:
    """POST a JSON payload; return the parsed JSON response.

    `allowlist_check(url) -> bool` is required, not optional — every caller
    must present its policy's allowlist, so a code path can never forget it.
    """
    if not allowlist_check(url):
        raise OutboundError(f"endpoint {url!r} is not in the outbound allowlist")
    try:
        async with httpx.AsyncClient(transport=_transport_override,
                                     timeout=timeout) as client:
            response = await client.post(url, json=payload)
    except httpx.HTTPError as exc:
        raise OutboundError(f"{type(exc).__name__}: {exc}") from exc
    if not _answered(response):
        raise OutboundError(
            f"validator answered HTTP {response.status_code}: "
            f"{response.text[:200]}")
    try:
        return response.json()
    except ValueError as exc:
        raise OutboundError(f"validator response is not JSON: "
                            f"{response.text[:200]}") from exc


def _answered(response: Any) -> bool:
    """Only a 2xx reply is the receiver's answer. A redirect is not followed,
    and its body is not the receiver's verdict either: it is whatever stands
    in front of the receiver (a proxy, a login page). A check judged on that
    could pass without the checker ever being asked (security review
    2026-12-08, finding 28)."""
    return 200 <= response.status_code < 300


async def request(req: dict, arguments: dict) -> Any:
    """Make one outside HTTP request for the policy engine and return the
    reply as data.

    `req` is what TMSPL hands over on a due call: method, url (already
    filled in and already checked against the policy's allowlist), headers,
    send ("json" | "query"), timeout, and `id`, which is passed on as an
    idempotency key so a receiver can ignore a repeat.
    """
    headers = dict(req.get("headers") or {})
    if req.get("id"):
        headers.setdefault("Idempotency-Key", str(req["id"]))
    kwargs: dict[str, Any] = {"headers": headers}
    if req.get("send") == "query":
        kwargs["params"] = arguments
    else:
        kwargs["json"] = arguments
    try:
        async with httpx.AsyncClient(transport=_transport_override,
                                     timeout=req.get("timeout") or 10) as client:
            response = await client.request(req.get("method") or "POST",
                                            req["url"], **kwargs)
    except httpx.HTTPError as exc:
        raise OutboundError(f"{type(exc).__name__}: {exc}") from exc
    if not _answered(response):
        raise OutboundError(
            f"HTTP {response.status_code}: {response.text[:200]}")
    try:
        return response.json()
    except ValueError:
        return {"status_code": response.status_code,
                "text": response.text[:2000]}
