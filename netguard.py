"""Whether a credential may be sent to an address.

Over https it may. Over plain http it may only to this machine: to any other
it would cross the network in clear, where whoever is on the path can read
it and can change what comes back.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit


def truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


def this_machine(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def cleartext_to_another_machine(url: str) -> bool:
    """True for an address that is not https and is not this machine. An
    address with no scheme, or another scheme, counts: it is not known to be
    protected."""
    parts = urlsplit(url)
    if parts.scheme == "https":
        return False
    return not (parts.scheme == "http" and this_machine(parts.hostname))
