"""Control-plane transport for the gateway (ROADMAP I2/I4).

The gate DIALS OUT. Nothing here accepts a connection, and the control plane
is never required for the gate to serve traffic — every call is best-effort,
bounded, and a failure means "try again next tick", never "stop gating".

Sync `httpx` on purpose: the caller is a daemon thread (see `enrollment.py`),
mirroring `watch.py`'s poll thread rather than entangling policy delivery with
the serving event loop.

AUTHENTICATED since ROADMAP M3 (2026-09-13), which closed I1's deferral. Two
credentials, two blast radii:

  `sgj_…`  TENANT JOIN — presented ONCE, to `join()`, by a gateway that has
           no identity yet. It can create gates, so it is the dangerous one.
  `sge_…`  GATE ENROLL — issued by the control plane in the join response and
           used for every call afterwards. It reads one gate's policy and
           reports that gate's state; it can do nothing else, to nothing else.

A gate that already knows who it is never touches the join credential again,
which is why losing it costs nothing and rotating it takes no gate offline.
"""

import hashlib
import hmac
import os
from typing import Callable

import httpx

import netguard

DEFAULT_TIMEOUT = 10.0
INSECURE_ENV = "STRATIGATE_CP_INSECURE"


def cleartext_problem(base_url: str) -> str | None:
    """Why this gateway will not talk to a control plane at this address, or
    None when it will.

    Over plain http to another machine, whoever is on the path reads the
    join and enrolment credentials, and can hand this gateway ANY policy:
    the hash a policy is checked against arrives over the same connection,
    so it proves nothing about who sent it. That is refused unless the
    operator has said the connection is protected some other way
    (STRATIGATE_CP_INSECURE=1). Security review 2026-12-08, finding 10."""
    if not netguard.cleartext_to_another_machine(base_url):
        return None
    if netguard.truthy(os.environ.get(INSECURE_ENV)):
        return None
    return (f"the control plane address {base_url!r} is not https and is not "
            "this machine. Over it, the credentials this gateway holds would "
            "cross the network unencrypted, and whoever can change the "
            "traffic could give this gateway any policy. Use an https "
            f"address. If the connection is encrypted some other way (a "
            f"mesh, a tunnel), set {INSECURE_ENV}=1 to use it as it is")


def _refuse_cleartext(base_url: str) -> None:
    problem = cleartext_problem(base_url)
    if problem:
        raise CPError(problem, code="CP_CLEARTEXT")


def join(base_url: str, credential: str, *, gate_key: str, name: str = "",
         gate_version: str = "", timeout: float = DEFAULT_TIMEOUT,
         transport: httpx.BaseTransport | None = None) -> dict:
    """Enroll this gateway with the control plane it is pointed at.

    Module-level rather than a method, because there is no gate id yet — that
    is the whole point of this call, and a `ControlPlaneClient` cannot be
    constructed without one.

    Returns the control plane's answer: `gate_id`, the `credential` to use
    from now on, and whether this created a gate or recognised one coming
    back (`joined`). The CALLER persists it — see `enrollment.save_identity`.
    """
    _refuse_cleartext(base_url)
    url = base_url.rstrip("/") + "/v1/gateway/join"
    try:
        with httpx.Client(transport=transport, timeout=timeout) as http:
            r = http.post(url, json={"gate_key": gate_key, "name": name,
                                     "gate_version": gate_version},
                          headers={"Authorization": f"Bearer {credential}"})
    except httpx.HTTPError as exc:
        raise CPError(f"control plane unreachable: {exc}")
    if r.status_code >= 400:
        code, message = None, r.text
        try:
            detail = r.json().get("detail")
            if isinstance(detail, dict):
                code = detail.get("code")
                message = detail.get("message", message)
        except ValueError:
            pass
        raise CPError(f"join -> {r.status_code}: {message}",
                      code=code, status=r.status_code)
    try:
        return r.json()
    except ValueError:
        raise CPError("join returned non-JSON")


class CPError(Exception):
    """A control-plane call failed. `code` carries the control plane's error
    code when it sent one (e.g. INSTANCE_NOT_FOUND), else None."""

    def __init__(self, message: str, *, code: str | None = None,
                 status: int | None = None):
        super().__init__(message)
        self.code = code
        self.status = status


def content_sha256(policy_yaml: str) -> str:
    """Hash of the EXACT bytes, matching the control plane's
    `versioning.content_sha256`. No normalization: the point is to detect a
    transfer that changed them."""
    return hashlib.sha256(policy_yaml.encode("utf-8")).hexdigest()


def possession_proof(nonce: str, policy_yaml: str) -> str:
    """M7: the answer to a control-plane challenge — HMAC-SHA256 keyed by the
    nonce over the exact bytes this process HOLDS. Matches the control
    plane's `registry.possession_proof`. Keyed by the nonce so that a digest
    remembered from an earlier pull cannot answer: only a process with the
    bytes in hand can."""
    return hmac.new(nonce.encode("utf-8"), policy_yaml.encode("utf-8"),
                    hashlib.sha256).hexdigest()


class ControlPlaneClient:
    def __init__(self, base_url: str, gate_id: str, *,
                 timeout: float = DEFAULT_TIMEOUT,
                 auth_token: "str | Callable[[], str]" = "",
                 transport: httpx.BaseTransport | None = None):
        self.base = base_url.rstrip("/")
        self.gate_id = gate_id
        self.timeout = timeout
        self.auth_token = auth_token
        self._transport = transport

    # -- plumbing ------------------------------------------------------- #

    def _url(self, path: str) -> str:
        return f"{self.base}/v1/gateway/{self.gate_id}/{path.lstrip('/')}"

    def _headers(self) -> dict:
        # M4: resolved PER CALL, not captured at construction. `auth_token`
        # may be a callable that re-reads the mounted Secret, so ROTATING a
        # gate's credential lands on the next heartbeat instead of bricking
        # the control link until someone restarts the pod.
        #
        # Found live, not in tests: rotating `demo`'s credential left the
        # running gate presenting the old one, every call 401'd, and because
        # `check_once` maps any CPError to "unreachable" it did so in total
        # silence — the gate looked dead to the control plane and healthy to
        # everyone else. Same shape as `admin.py`'s per-request token read.
        token = self.auth_token() if callable(self.auth_token) \
            else self.auth_token
        if token:
            return {"Authorization": f"Bearer {token}"}
        return {}

    def _request(self, method: str, path: str, **kw) -> dict:
        _refuse_cleartext(self.base)       # nothing is sent, credential or not
        try:
            with httpx.Client(transport=self._transport,
                              timeout=self.timeout) as http:
                r = http.request(method, self._url(path),
                                 headers=self._headers(), **kw)
        except httpx.HTTPError as exc:
            raise CPError(f"control plane unreachable: {exc}")
        if r.status_code >= 400:
            code, message = None, r.text
            try:                       # FastAPI wraps ours in {"detail": {...}}
                detail = r.json().get("detail")
                if isinstance(detail, dict):
                    code = detail.get("code")
                    message = detail.get("message", message)
            except ValueError:
                pass
            raise CPError(f"{method} {path} -> {r.status_code}: {message}",
                          code=code, status=r.status_code)
        try:
            return r.json()
        except ValueError:
            raise CPError(f"{method} {path} returned non-JSON")

    # -- the four calls -------------------------------------------------- #

    def register(self, instance_id: str, *, gate_version: str = "",
                 active_version: str = "", content_hash: str = "",
                 policy_version: str = "") -> dict:
        return self._request("POST", "register", json={
            "instance_id": instance_id, "gate_version": gate_version,
            "active_version": active_version, "content_sha256": content_hash,
            "policy_version": policy_version})

    def heartbeat(self, instance_id: str, *, active_version: str = "",
                  content_hash: str = "", policy_version: str = "",
                  profiles: list[dict] | None = None,
                  proof: dict | None = None) -> dict:
        """Liveness, ground truth, and the poll in one call — the response
        carries the published metadata, so this IS the poll. Reporting
        `active_version` here is what lets a LOST ACK heal itself. K9b:
        `profiles` reports the same ground truth per profile. M7: `proof` is
        the answer to the previous response's `challenge`, when we have
        one — an older control plane ignores the field."""
        body = {"instance_id": instance_id, "active_version": active_version,
                "content_sha256": content_hash,
                "policy_version": policy_version,
                "profiles": profiles or []}
        if proof:
            body["proof"] = proof
        return self._request("POST", "heartbeat", json=body)

    def fetch_published(self, *, body: bool = False) -> dict:
        params = {"body": "true"} if body else None
        return self._request("GET", "policy/published", params=params)

    def ack(self, instance_id: str, *, version: str, status: str,
            content_hash: str = "", policy_version: str = "",
            phase: str = "", error: str = "", profile: str = "root") -> dict:
        return self._request("POST", "policy/ack", json={
            "instance_id": instance_id, "version": version, "status": status,
            "content_sha256": content_hash, "policy_version": policy_version,
            "phase": phase, "error": error, "profile": profile})
