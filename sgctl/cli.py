"""sgctl — read-only gateway control CLI (ROADMAP Epic N).

Examples:
  sgctl --socket /var/run/stratigate/ctl.sock profiles list
  sgctl --url http://127.0.0.1:8794 --token local-admin profile status root
  sgctl profile policy-meta ops
  sgctl cp status --json
"""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from sgctl import __version__
from sgctl import client as api
from sgctl.format import emit


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sgctl",
        description="Read-only interrogation of a local stratigate gateway "
                    "(Unix socket preferred; TCP /admin for interim use).",
    )
    p.add_argument("--version", action="version",
                   version=f"sgctl {__version__}")
    p.add_argument(
        "--socket",
        default=None,
        help=f"Unix control socket (default: $STRATIGATE_CTL_SOCKET or "
             f"{api.DEFAULT_SOCKET})",
    )
    p.add_argument(
        "--url",
        default=None,
        help="TCP base URL of the gate (interim: talk to /admin over the "
             "network). Sets transport instead of --socket. "
             "Also $STRATIGATE_CTL_URL.",
    )
    p.add_argument(
        "--token",
        default=None,
        help="Admin bearer for --url mode ($STRATIGATE_ADMIN_TOKEN[_FILE]). "
             "Never sent over the Unix socket, which needs none. Sent over "
             "https, or over http to this machine only.",
    )
    p.add_argument(
        "--insecure",
        action="store_true",
        default=None,
        help="Send the admin token over plain http to another machine. "
             "Only when the connection is encrypted some other way (a mesh, "
             "a tunnel). Also $STRATIGATE_CTL_INSECURE=1.",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON",
    )

    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ping", help="Check the control surface is reachable")

    profiles = sub.add_parser("profiles", help="Profile commands")
    p_sub = profiles.add_subparsers(dest="profiles_cmd", required=True)
    p_sub.add_parser("list", help="List profiles on this gateway")

    profile = sub.add_parser("profile", help="Inspect one profile")
    pr_sub = profile.add_subparsers(dest="profile_cmd", required=True)

    def _add_name(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "name",
            nargs="?",
            default="root",
            help="Profile name (default: root)",
        )

    _add_name(pr_sub.add_parser("status", help="Profile health / live status"))
    _add_name(pr_sub.add_parser(
        "upstreams", help="Upstreams visible under this profile"))
    _add_name(pr_sub.add_parser(
        "policy", help="Dump the policy document in force"))
    _add_name(pr_sub.add_parser(
        "policy-meta",
        help="Policy fingerprint, source hash, versions head"))

    cp = sub.add_parser("cp", help="Control-plane enrollment view")
    cp_sub = cp.add_subparsers(dest="cp_cmd", required=True)
    cp_sub.add_parser("status", help="Enrollment / heartbeat connectivity")

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        ctl = api.CtlClient.from_env(
            socket=args.socket,
            base_url=args.url,
            token=args.token,
            insecure=args.insecure,
        )
    except ValueError as exc:
        parser.error(str(exc))

    try:
        data = _dispatch(ctl, args)
    except api.CtlError as exc:
        msg = str(exc)
        if exc.status is not None:
            msg = f"[{exc.status}] {msg}"
        print(msg, file=sys.stderr)
        return 1

    emit(data, as_json=args.json)
    return 0


def _dispatch(ctl: api.CtlClient, args: argparse.Namespace):
    if args.cmd == "ping":
        return api.ping(ctl)
    if args.cmd == "profiles" and args.profiles_cmd == "list":
        return api.profiles_list(ctl)
    if args.cmd == "profile":
        name = args.name
        if args.profile_cmd == "status":
            return api.profile_status(ctl, name)
        if args.profile_cmd == "upstreams":
            return api.profile_upstreams(ctl, name)
        if args.profile_cmd == "policy":
            return api.profile_policy(ctl, name)
        if args.profile_cmd == "policy-meta":
            return api.profile_policy_meta(ctl, name)
    if args.cmd == "cp" and args.cp_cmd == "status":
        return api.cp_status(ctl)
    raise AssertionError(f"unhandled command: {args}")


if __name__ == "__main__":
    raise SystemExit(main())
