"""HTTP client for sgctl — Unix socket or TCP admin URL."""

from __future__ import annotations

import ipaddress
import json
import os
import sys
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

DEFAULT_SOCKET = "/var/run/stratigate/ctl.sock"


class CtlError(Exception):
    """Request failed or the control surface answered an error."""

    def __init__(self, message: str, *, status: int | None = None,
                 body: Any = None):
        super().__init__(message)
        self.status = status
        self.body = body


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


def _this_machine(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def token_may_travel(base_url: str, insecure: bool = False) -> str | None:
    """Why the admin token must not be sent to this address, or None when it
    may be. It may over https, and over plain http to this machine. Over
    plain http to anywhere else it would cross the network in clear, so
    that is refused unless the operator has said `insecure`."""
    parts = urlsplit(base_url)
    if parts.scheme == "https":
        return None
    if parts.scheme != "http":
        return (f"{base_url!r} is not an http or https address; the admin "
                "token is not sent to it")
    if _this_machine(parts.hostname) or insecure:
        return None
    return (f"{base_url!r} is plain http to another machine: the admin token "
            "would cross the network unencrypted, where anyone on the path "
            "can read it. Use an https address, or the control socket on "
            "the gateway's own machine. If the connection is encrypted some "
            "other way (a mesh, a tunnel), pass --insecure or set "
            "STRATIGATE_CTL_INSECURE=1 to send it anyway")


@dataclass(frozen=True)
class CtlClient:
    """Read-only HTTP client.

    Exactly one of ``socket`` or ``base_url`` must be set.

    The admin token goes only where it is needed and safe:

    - over the control socket it is NEVER sent, and one given is dropped.
      The socket needs none, and whoever holds the other end of a socket
      would otherwise be handed a token that is good for changes over TCP;
    - to ``base_url`` it is sent as Bearer over https, or over http to this
      machine. Over plain http to another machine the client is refused
      unless ``insecure`` is set (see ``token_may_travel``).

    ``transport`` is for tests (inject a fake httpx transport).
    """

    socket: str | None = None
    base_url: str | None = None
    token: str | None = None
    timeout: float = 10.0
    transport: Any = None  # httpx.BaseTransport | None; Any avoids import cycle noise
    insecure: bool = False

    def __post_init__(self) -> None:
        if bool(self.socket) == bool(self.base_url):
            raise ValueError("set exactly one of socket or base_url")
        if self.socket:
            object.__setattr__(self, "token", None)
        elif self.token:
            refused = token_may_travel(self.base_url, self.insecure)
            if refused:
                raise ValueError(refused)
            if self.insecure and token_may_travel(self.base_url) is not None:
                print(f"sgctl: WARNING: sending the admin token over plain "
                      f"http to {self.base_url} (insecure was asked for)",
                      file=sys.stderr)

    @classmethod
    def from_env(
        cls,
        *,
        socket: str | None = None,
        base_url: str | None = None,
        token: str | None = None,
        transport: Any = None,
        insecure: bool | None = None,
    ) -> "CtlClient":
        sock = socket
        url = base_url
        tok = token
        if sock is None and url is None:
            env_url = os.environ.get("STRATIGATE_CTL_URL", "").strip()
            env_sock = os.environ.get("STRATIGATE_CTL_SOCKET", "").strip()
            if env_url:
                url = env_url
            elif env_sock:
                sock = env_sock
            else:
                sock = DEFAULT_SOCKET
        if sock:
            tok = None          # not read, not sent: the socket needs none
        elif tok is None:
            tok = os.environ.get("STRATIGATE_ADMIN_TOKEN") or None
            path = os.environ.get("STRATIGATE_ADMIN_TOKEN_FILE")
            if path:
                tok = open(path, encoding="utf-8").read().strip() or tok
        if insecure is None:
            insecure = _truthy(os.environ.get("STRATIGATE_CTL_INSECURE"))
        return cls(socket=sock or None, base_url=url or None, token=tok,
                   transport=transport, insecure=bool(insecure))

    def _client(self) -> httpx.Client:
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if self.transport is not None:
            base = (self.base_url or "http://stratigate.ctl").rstrip("/")
            return httpx.Client(
                transport=self.transport,
                base_url=base,
                headers=headers,
                timeout=self.timeout,
            )
        if self.socket:
            transport = httpx.HTTPTransport(uds=self.socket)
            # Host is ignored for UDS; httpx still wants an absolute URL.
            return httpx.Client(
                transport=transport,
                base_url="http://stratigate.ctl",
                headers=headers,
                timeout=self.timeout,
            )
        assert self.base_url is not None
        return httpx.Client(
            base_url=self.base_url.rstrip("/"),
            headers=headers,
            timeout=self.timeout,
        )

    def get(self, path: str) -> Any:
        """GET ``path``; return parsed JSON (or raw text for non-JSON)."""
        if not path.startswith("/"):
            path = "/" + path
        with self._client() as client:
            try:
                resp = client.get(path)
            except httpx.ConnectError as exc:
                where = self.socket or self.base_url
                raise CtlError(f"cannot connect to control surface at {where}: "
                               f"{exc}") from exc
        return self._decode(resp)

    def _decode(self, resp: httpx.Response) -> Any:
        ctype = resp.headers.get("content-type", "")
        body: Any
        if "json" in ctype:
            try:
                body = resp.json()
            except json.JSONDecodeError:
                body = resp.text
        else:
            text = resp.text
            if text and (text[:1] in "{["):
                try:
                    body = json.loads(text)
                except json.JSONDecodeError:
                    body = text
            else:
                body = text
        if resp.status_code >= 400:
            msg = _error_message(body) or resp.reason_phrase or "request failed"
            raise CtlError(msg, status=resp.status_code, body=body)
        return body


def _error_message(body: Any) -> str:
    if isinstance(body, dict):
        for key in ("message", "detail", "error"):
            val = body.get(key)
            if isinstance(val, str) and val:
                return val
            if val is not None and key == "error":
                return str(val)
    if isinstance(body, str) and body.strip():
        return body.strip()[:200]
    return ""


# --- command-level helpers (paths match Epic N / existing /admin GETs) --- #

def ping(client: CtlClient) -> Any:
    """Prefer a dedicated ctl ping; fall back to profiles list."""
    try:
        return client.get("/ctl/ping")
    except CtlError as exc:
        if exc.status != 404:
            raise
        return {"ok": True, "via": "profiles", "profiles": profiles_list(client)}


def profiles_list(client: CtlClient) -> list[dict]:
    data = client.get("/admin/profiles")
    if isinstance(data, dict) and "profiles" in data:
        return list(data["profiles"])
    if isinstance(data, list):
        return data
    raise CtlError("unexpected /admin/profiles shape", body=data)


def profile_status(client: CtlClient, name: str) -> Any:
    return client.get(f"/admin/profiles/{name}/status")


def profile_policy(client: CtlClient, name: str) -> Any:
    """Return the policy dump; prefer a YAML string for human rendering."""
    return client.get(f"/admin/profiles/{name}/policy")


def profile_policy_versions(client: CtlClient, name: str) -> Any:
    return client.get(f"/admin/profiles/{name}/policy/versions")


def profile_policy_meta(client: CtlClient, name: str) -> dict:
    """Join status + versions into a compact metadata object (N2)."""
    status = profile_status(client, name)
    versions: Any = None
    versions_error: str | None = None
    try:
        versions = profile_policy_versions(client, name)
    except CtlError as exc:
        versions_error = str(exc)
    meta: dict[str, Any] = {"profile": name}
    if isinstance(status, dict):
        for key in (
            "name", "healthy", "gated", "state", "reason",
            "policy_version", "policy_source", "source_sha256",
            "reload_error", "store_error", "error",
            "active_sessions", "pending_approvals", "inherits_root_policy",
        ):
            if key in status:
                meta[key] = status[key]
    else:
        meta["status"] = status
    if isinstance(versions, dict):
        meta["current"] = versions.get("current")
        # Head of the ladder only — full list via --json on policy versions
        # is not a separate command; keep meta compact.
        vers = versions.get("versions") or []
        if isinstance(vers, list) and vers:
            meta["versions_head"] = vers[:5]
            meta["versions_count"] = len(vers)
    elif versions is not None:
        meta["versions"] = versions
    if versions_error:
        meta["versions_error"] = versions_error
    return meta


def profile_upstreams(client: CtlClient, name: str) -> Any:
    """Per-profile upstreams from the gate's UpstreamView (N3)."""
    data = client.get(f"/admin/profiles/{name}/upstreams")
    if isinstance(data, dict) and "upstreams" in data:
        return data
    raise CtlError("unexpected upstreams shape", body=data)


def cp_status(client: CtlClient) -> Any:
    """Enrollment / heartbeat view (N4)."""
    return client.get("/admin/cp")


def join_url(base: str, path: str) -> str:
    return urljoin(base.rstrip("/") + "/", path.lstrip("/"))
