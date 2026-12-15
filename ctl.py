"""Local control socket for ``sgctl`` (ROADMAP Epic N).

Binds an HTTP-over-Unix-domain-socket surface that is **read-only** (GET/HEAD
only) and **locally trusted** (no admin bearer). TCP ``/admin`` stays as it
is — this is an additional path for ``kubectl exec`` / host-shell
interrogation, not a replacement.

Enabled when ``STRATIGATE_CTL_SOCKET`` is set to a filesystem path. Empty /
unset = disabled (local ``python server.py`` unchanged). The gate image sets
the default path under ``/var/run/stratigate/``.
"""

from __future__ import annotations

import os
import socket
import stat
import sys
import threading
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

# Imported for side-effect-free handler reuse (admin registers on mcp too).
import admin as admin_mod

_DEFAULT_OFF = ""
_server_thread: threading.Thread | None = None


class _CtlGuardMiddleware:
    """Mark the request as UDS-trusted and refuse anything but safe methods."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            scope = dict(scope)
            scope["stratigate_ctl_trusted"] = True
            method = scope.get("method", "GET").upper()
            if method not in ("GET", "HEAD", "OPTIONS"):
                response = JSONResponse(
                    {"error": "METHOD_NOT_ALLOWED",
                     "message": "control socket is read-only (GET only)"},
                    status_code=405,
                    headers={"Allow": "GET, HEAD, OPTIONS"},
                )
                await response(scope, receive, send)
                return
            await self.app(scope, receive, send)
            return
        await self.app(scope, receive, send)


async def ctl_ping(request: Request) -> Response:
    return JSONResponse({"ok": True, "service": "stratigate-ctl",
                         "read_only": True})


def build_ctl_app() -> Starlette:
    """ASGI app exposing read-only admin GETs + ``/ctl/ping``."""
    routes = [
        Route("/ctl/ping", ctl_ping, methods=["GET", "HEAD"]),
        Route("/admin/profiles", admin_mod.admin_profiles, methods=["GET"]),
        Route("/admin/profiles/{name}/{rest:path}",
              admin_mod.admin_profile_surface, methods=["GET"]),
        Route("/admin/status", admin_mod.admin_status, methods=["GET"]),
        Route("/admin/policy", admin_mod.admin_policy, methods=["GET"]),
        Route("/admin/policy/versions", admin_mod.admin_policy_versions,
              methods=["GET"]),
        Route("/admin/upstreams", admin_mod.admin_upstreams, methods=["GET"]),
        Route("/admin/cp", admin_mod.admin_cp, methods=["GET"]),
        Route("/admin/sessions", admin_mod.admin_sessions, methods=["GET"]),
        Route("/admin/ledger", admin_mod.admin_ledger, methods=["GET"]),
    ]
    app = Starlette(routes=routes)
    return _CtlGuardMiddleware(app)  # type: ignore[return-value]


def socket_path() -> str | None:
    """Configured socket path, or None if the control surface is off."""
    raw = os.environ.get("STRATIGATE_CTL_SOCKET", _DEFAULT_OFF)
    path = (raw or "").strip()
    return path or None


def prepare_socket(path: str) -> Path:
    """Make the place the socket goes safe to bind in, and clear a socket a
    previous run left there. Raises OSError when it is not safe.

    Requests over the socket carry no credential, so the socket file is the
    whole of its protection (see `bind_socket`). The folder matters for one
    thing: whoever can write to it can swap the socket for their own. So:

      - a folder this call creates is made private (0700);
      - a folder that already exists is left as it is, and never has its
        mode changed: it is not this process's to alter. It is refused if
        every user can write to it, unless it is sticky (as /tmp is), where
        only the owner of a file can replace it. (A folder its GROUP can
        write to is accepted: who is in the group is the owner's choice.)
      - what is already at the path is removed only if it is a socket this
        user owns. Anything else is somebody's file, and is left alone.
    """
    sock = Path(path)
    parent = sock.parent
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o700)
        parent.chmod(0o700)             # mkdir's mode is cut down by the umask
    info = parent.stat()
    if info.st_mode & 0o002 and not info.st_mode & stat.S_ISVTX:
        raise PermissionError(
            f"{parent} can be written by other users: the control socket "
            "would not be safe there. Put it in a folder only the gateway "
            "can write to")
    try:
        there = sock.lstat()
    except FileNotFoundError:
        return sock
    if not stat.S_ISSOCK(there.st_mode) or there.st_uid != os.geteuid():
        raise PermissionError(
            f"{sock} exists and is not a socket this user left behind; it "
            "was not removed")
    sock.unlink()
    return sock


def bind_socket(sock: Path) -> socket.socket:
    """Bind the control socket so that only this user can connect: mode 0600,
    set before the socket starts listening, so there is no moment when
    another local user could get in. (Left to itself the server gives a Unix
    socket mode 0666; security review 2026-12-08, finding 5.)"""
    bound = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        bound.bind(str(sock))
        os.chmod(sock, 0o600)
        if stat.S_IMODE(sock.lstat().st_mode) != 0o600:
            raise PermissionError(f"{sock} could not be made private")
        # Only now may anyone connect; a connection made before the server
        # is up waits for it.
        bound.listen(100)
    except BaseException:
        bound.close()
        sock.unlink(missing_ok=True)
        raise
    return bound


def start_ctl_server() -> threading.Thread | None:
    """Bind the control socket in a daemon thread. No-op if unset.

    Never raises into the caller — a bind failure must not take the gate
    offline (same rule as enrollment / watch). A socket that cannot be made
    private is not started at all.
    """
    global _server_thread
    path = socket_path()
    if path is None:
        return None
    if _server_thread is not None and _server_thread.is_alive():
        return _server_thread

    try:
        sock = prepare_socket(path)
        bound = bind_socket(sock)
    except OSError as exc:
        print(f"stratigate: ctl socket NOT started ({path}): {exc}",
              file=sys.stderr)
        return None

    app = build_ctl_app()

    def _run() -> None:
        try:
            import uvicorn
            # Handed the socket already bound and private: given a path,
            # the server would bind it itself and open it to everyone.
            uvicorn.Server(uvicorn.Config(
                app, log_level="warning", access_log=False,
            )).run(sockets=[bound])
        except Exception as exc:  # noqa: BLE001 — never kill the gate
            print(f"stratigate: ctl socket exited ({sock}): {exc}",
                  file=sys.stderr)

    thread = threading.Thread(target=_run, name="stratigate-ctl", daemon=True)
    thread.start()
    _server_thread = thread
    print(f"stratigate: ctl socket at {sock} (sgctl; read-only)",
          file=sys.stderr)
    return thread
